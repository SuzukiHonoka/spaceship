package transport

import (
	"context"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Flow tracker bounds. The tracker is off unless a config enables it.
const (
	DefaultTrackerMaxActive = 4096
	MaxTrackerMaxActive     = 65536
	DefaultTrackerRecent    = 512
	MaxTrackerRecent        = 4096
)

// Inbound names recorded on a flow.
const (
	InboundSOCKS5   = "socks5"
	InboundHTTP     = "http"
	InboundRedirect = "redirect"
	InboundTPROXY   = "tproxy"
	InboundTUN      = "tun"
)

// FlowMeta is what a front end knows when a flow starts.
type FlowMeta struct {
	Inbound string
	Network string
	Source  string
	Target  string
}

// FlowRecord is a point-in-time copy of one flow.
type FlowRecord struct {
	ID           uint64     `json:"id"`
	Inbound      string     `json:"inbound"`
	Network      string     `json:"network"`
	Source       string     `json:"source,omitempty"`
	Target       string     `json:"target"`
	SniffedHost  string     `json:"sniffed_host,omitempty"`
	SniffedProto string     `json:"sniffed_proto,omitempty"`
	MatchedRule  string     `json:"matched_rule,omitempty"`
	Egress       string     `json:"egress,omitempty"`
	PoolConnID   *int       `json:"pool_conn_id,omitempty"`
	StartTime    time.Time  `json:"start_time"`
	EndTime      *time.Time `json:"end_time,omitempty"`
	TxBytes      uint64     `json:"tx_bytes"`
	RxBytes      uint64     `json:"rx_bytes"`
	Active       bool       `json:"active"`
	// seq orders closed flows for incremental readers.
	seq uint64
}

// Flow is one tracked session. A nil *Flow is valid and does nothing, so a
// front end can call its methods without checking whether tracking is on.
type Flow struct {
	id      uint64
	inbound string
	network string
	source  string
	start   time.Time
	tracker *Tracker

	tx atomic.Uint64
	rx atomic.Uint64

	cancel   context.CancelFunc
	finished atomic.Bool

	mu           sync.Mutex
	target       string
	sniffedHost  string
	sniffedProto string
	rule         string
	egress       string
	poolConn     int
	hasPoolConn  bool
	closer       io.Closer
	killed       bool
}

type flowKey struct{}

var (
	currentTracker atomic.Pointer[Tracker]
	// liveFlows counts flows that have not finished on any tracker. When it is
	// zero, FlowFromContext returns without walking the context chain.
	liveFlows atomic.Int64
)

// Tracker is a bounded registry of active flows and a ring of recently closed
// ones. Byte counters are atomics updated by the copy loops; the registry lock
// is taken only when a flow starts, finishes, or is read.
type Tracker struct {
	maxActive int
	recentCap int
	nextID    atomic.Uint64
	untracked atomic.Uint64

	mu      sync.Mutex
	active  map[uint64]*Flow
	ring    []FlowRecord
	head    int // next write position
	size    int
	closed  uint64 // closed flows recorded so far; the seq of the newest
	started uint64
}

// NewTracker returns a tracker. Zero selects a default; values above the
// ceiling are clamped.
func NewTracker(maxActive, recent int) *Tracker {
	maxActive = clampTracker(maxActive, DefaultTrackerMaxActive, MaxTrackerMaxActive)
	recent = clampTracker(recent, DefaultTrackerRecent, MaxTrackerRecent)
	return &Tracker{
		maxActive: maxActive,
		recentCap: recent,
		active:    make(map[uint64]*Flow),
		ring:      make([]FlowRecord, recent),
	}
}

func clampTracker(v, def, ceiling int) int {
	if v <= 0 {
		return def
	}
	return min(v, ceiling)
}

// ConfigureTracker installs, keeps, or removes the process tracker. An
// unchanged size keeps the running tracker and its history. A new size starts
// an empty tracker; flows already running finish on the old one.
func ConfigureTracker(enabled bool, maxActive, recent int) {
	if !enabled {
		currentTracker.Store(nil)
		return
	}
	maxActive = clampTracker(maxActive, DefaultTrackerMaxActive, MaxTrackerMaxActive)
	recent = clampTracker(recent, DefaultTrackerRecent, MaxTrackerRecent)
	if cur := currentTracker.Load(); cur != nil && cur.maxActive == maxActive && cur.recentCap == recent {
		return
	}
	currentTracker.Store(NewTracker(maxActive, recent))
}

// CurrentTracker is the installed tracker, or nil when tracking is off.
func CurrentTracker() *Tracker { return currentTracker.Load() }

// SetTracker installs t (nil disables tracking) and returns the previous one.
// Tests use it to restore state.
func SetTracker(t *Tracker) *Tracker { return currentTracker.Swap(t) }

// StartFlow registers a flow on the installed tracker. It returns ctx
// unchanged and a nil flow when tracking is off or the active table is full;
// otherwise the returned context is canceled when the flow is killed or
// finished, and carries the flow for the copy loops. closer, when non-nil, is
// closed by Kill so a session blocked in a read ends promptly. The caller must
// call Finish.
func StartFlow(ctx context.Context, meta FlowMeta, closer io.Closer) (context.Context, *Flow) {
	t := currentTracker.Load()
	if t == nil {
		return ctx, nil
	}
	return t.Start(ctx, meta, closer)
}

// Start registers a flow on t. See StartFlow.
func (t *Tracker) Start(ctx context.Context, meta FlowMeta, closer io.Closer) (context.Context, *Flow) {
	if t == nil {
		return ctx, nil
	}
	f := &Flow{
		inbound: meta.Inbound,
		network: meta.Network,
		source:  meta.Source,
		target:  meta.Target,
		start:   time.Now(),
		tracker: t,
		closer:  closer,
	}
	// The cancel func is set before the flow is visible so a concurrent Kill
	// always sees it.
	fctx, cancel := context.WithCancel(ctx)
	f.cancel = cancel
	t.mu.Lock()
	if len(t.active) >= t.maxActive {
		t.mu.Unlock()
		cancel()
		t.untracked.Add(1)
		return ctx, nil
	}
	f.id = t.nextID.Add(1)
	t.active[f.id] = f
	t.started++
	liveFlows.Add(1)
	t.mu.Unlock()
	return context.WithValue(fctx, flowKey{}, f), f
}

// FlowFromContext returns the flow StartFlow attached to ctx, or nil.
func FlowFromContext(ctx context.Context) *Flow {
	if ctx == nil || liveFlows.Load() == 0 {
		return nil
	}
	f, _ := ctx.Value(flowKey{}).(*Flow)
	return f
}

// ID is the flow's registry id; zero for a nil flow.
func (f *Flow) ID() uint64 {
	if f == nil {
		return 0
	}
	return f.id
}

// AddTx counts bytes sent toward the target.
func (f *Flow) AddTx(n uint64) {
	if f != nil && n > 0 {
		f.tx.Add(n)
	}
}

// AddRx counts bytes received from the target.
func (f *Flow) AddRx(n uint64) {
	if f != nil && n > 0 {
		f.rx.Add(n)
	}
}

func (f *Flow) add(direction Direction, n int64) {
	if f == nil || n <= 0 {
		return
	}
	switch direction {
	case DirectionOut:
		f.tx.Add(uint64(n))
	case DirectionIn:
		f.rx.Add(uint64(n))
	}
}

// SetTarget replaces the target, for example after a name is recovered.
func (f *Flow) SetTarget(target string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.target = target
	f.mu.Unlock()
}

// SetSniffed records a name and protocol recovered from the first flight.
func (f *Flow) SetSniffed(host, proto string) {
	if f == nil || (host == "" && proto == "") {
		return
	}
	f.mu.Lock()
	f.sniffedHost = host
	f.sniffedProto = proto
	f.mu.Unlock()
}

// SetRoute records the egress and the rule that selected it.
func (f *Flow) SetRoute(egress, rule string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.egress = egress
	f.rule = rule
	f.mu.Unlock()
}

// SetPoolConn records the pooled tunnel connection carrying the flow.
func (f *Flow) SetPoolConn(id int) {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.poolConn = id
	f.hasPoolConn = true
	f.mu.Unlock()
}

// SetCloser sets what Kill closes. A flow already killed closes c now.
func (f *Flow) SetCloser(c io.Closer) {
	if f == nil || c == nil {
		return
	}
	f.mu.Lock()
	killed := f.killed
	if !killed {
		f.closer = c
	}
	f.mu.Unlock()
	if killed {
		_ = c.Close()
	}
}

// Kill cancels the flow's context and closes its client connection. The
// front end still calls Finish when its handler returns.
func (f *Flow) Kill() {
	if f == nil {
		return
	}
	f.mu.Lock()
	if f.killed {
		f.mu.Unlock()
		return
	}
	f.killed = true
	cancel, closer := f.cancel, f.closer
	f.closer = nil
	f.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if closer != nil {
		_ = closer.Close()
	}
}

// Finish removes the flow from the active table and records it in the ring
// of closed flows. It is idempotent.
func (f *Flow) Finish() {
	if f == nil || !f.finished.CompareAndSwap(false, true) {
		return
	}
	end := time.Now()
	f.mu.Lock()
	cancel := f.cancel
	f.closer = nil
	f.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	rec := f.record(false)
	rec.EndTime = &end
	t := f.tracker
	t.mu.Lock()
	delete(t.active, f.id)
	t.closed++
	rec.seq = t.closed
	t.ring[t.head] = rec
	t.head = (t.head + 1) % len(t.ring)
	if t.size < len(t.ring) {
		t.size++
	}
	t.mu.Unlock()
	liveFlows.Add(-1)
}

func (f *Flow) record(active bool) FlowRecord {
	f.mu.Lock()
	rec := FlowRecord{
		ID:           f.id,
		Inbound:      f.inbound,
		Network:      f.network,
		Source:       f.source,
		Target:       f.target,
		SniffedHost:  f.sniffedHost,
		SniffedProto: f.sniffedProto,
		MatchedRule:  f.rule,
		Egress:       f.egress,
		StartTime:    f.start,
		Active:       active,
	}
	if f.hasPoolConn {
		id := f.poolConn
		rec.PoolConnID = &id
	}
	f.mu.Unlock()
	rec.TxBytes = f.tx.Load()
	rec.RxBytes = f.rx.Load()
	return rec
}

// FlowFilter narrows a snapshot. Empty fields match everything. Host matches
// a case-insensitive substring of the target or the sniffed host.
type FlowFilter struct {
	Egress  string
	Host    string
	Inbound string
	Network string
	// Limit caps each of the active and closed lists; zero means no cap.
	Limit int
}

func (q FlowFilter) match(r *FlowRecord) bool {
	if q.Egress != "" && !strings.EqualFold(q.Egress, r.Egress) {
		return false
	}
	if q.Inbound != "" && !strings.EqualFold(q.Inbound, r.Inbound) {
		return false
	}
	if q.Network != "" && !strings.EqualFold(q.Network, r.Network) {
		return false
	}
	if q.Host != "" {
		h := strings.ToLower(q.Host)
		if !strings.Contains(strings.ToLower(r.Target), h) && !strings.Contains(strings.ToLower(r.SniffedHost), h) {
			return false
		}
	}
	return true
}

// FlowSnapshot is the tracker state a reader sees.
type FlowSnapshot struct {
	Enabled     bool         `json:"enabled"`
	MaxActive   int          `json:"max_active,omitempty"`
	RecentLimit int          `json:"recent_limit,omitempty"`
	ActiveCount int          `json:"active_count"`
	Started     uint64       `json:"started_total"`
	ClosedTotal uint64       `json:"closed_total"`
	Untracked   uint64       `json:"untracked_total"`
	Active      []FlowRecord `json:"active"`
	Closed      []FlowRecord `json:"closed"`
}

// Snapshot copies matching active flows (oldest first) and recently closed
// flows (newest first). A nil tracker reports Enabled false.
func (t *Tracker) Snapshot(q FlowFilter) FlowSnapshot {
	snap := FlowSnapshot{Active: []FlowRecord{}, Closed: []FlowRecord{}}
	if t == nil {
		return snap
	}
	snap.Enabled = true
	snap.MaxActive = t.maxActive
	snap.RecentLimit = t.recentCap
	snap.Untracked = t.untracked.Load()

	t.mu.Lock()
	flows := make([]*Flow, 0, len(t.active))
	for _, f := range t.active {
		flows = append(flows, f)
	}
	snap.ActiveCount = len(t.active)
	snap.Started = t.started
	snap.ClosedTotal = t.closed
	closed := t.recentLocked(0, q)
	t.mu.Unlock()

	slices.SortFunc(flows, func(a, b *Flow) int { return compareID(a.id, b.id) })
	for _, f := range flows {
		rec := f.record(true)
		if !q.match(&rec) {
			continue
		}
		snap.Active = append(snap.Active, rec)
		if q.Limit > 0 && len(snap.Active) >= q.Limit {
			break
		}
	}
	snap.Closed = closed
	return snap
}

func compareID(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// recentLocked returns closed flows with seq > after, newest first.
func (t *Tracker) recentLocked(after uint64, q FlowFilter) []FlowRecord {
	out := []FlowRecord{}
	for i := 0; i < t.size; i++ {
		idx := (t.head - 1 - i + len(t.ring)) % len(t.ring)
		rec := t.ring[idx]
		if rec.seq <= after {
			break
		}
		if !q.match(&rec) {
			continue
		}
		out = append(out, rec)
		if q.Limit > 0 && len(out) >= q.Limit {
			break
		}
	}
	return out
}

// FlowDelta is what changed since a cursor: flows opened after AfterID that
// are still active, flows closed after AfterSeq, and the next cursor.
type FlowDelta struct {
	Opened      []FlowRecord `json:"opened"`
	Closed      []FlowRecord `json:"closed"`
	ActiveCount int          `json:"active_count"`
	// Missed counts closed flows that left the ring before this reader saw them.
	Missed  uint64 `json:"missed,omitempty"`
	LastID  uint64 `json:"-"`
	LastSeq uint64 `json:"-"`
}

// Cursor is the position a new incremental reader starts from.
func (t *Tracker) Cursor() (lastID, lastSeq uint64) {
	if t == nil {
		return 0, 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.nextID.Load(), t.closed
}

// Delta reports flows opened and closed since a cursor. Output is bounded by
// the active cap and the ring size.
func (t *Tracker) Delta(afterID, afterSeq uint64) FlowDelta {
	d := FlowDelta{Opened: []FlowRecord{}, Closed: []FlowRecord{}, LastID: afterID, LastSeq: afterSeq}
	if t == nil {
		return d
	}
	t.mu.Lock()
	var opened []*Flow
	for id, f := range t.active {
		if id > afterID {
			opened = append(opened, f)
		}
	}
	d.ActiveCount = len(t.active)
	d.LastID = t.nextID.Load()
	if t.closed > afterSeq {
		d.Closed = t.recentLocked(afterSeq, FlowFilter{})
		if missed := t.closed - afterSeq; missed > uint64(len(d.Closed)) {
			d.Missed = missed - uint64(len(d.Closed))
		}
	}
	d.LastSeq = t.closed
	t.mu.Unlock()
	slices.SortFunc(opened, func(a, b *Flow) int { return compareID(a.id, b.id) })
	for _, f := range opened {
		d.Opened = append(d.Opened, f.record(true))
	}
	// Oldest first reads naturally in an event stream.
	slices.Reverse(d.Closed)
	return d
}

// Kill ends an active flow by id. It reports false when no such flow is
// active.
func (t *Tracker) Kill(id uint64) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	f := t.active[id]
	t.mu.Unlock()
	if f == nil {
		return false
	}
	f.Kill()
	return true
}

// ActiveCount is the number of active flows.
func (t *Tracker) ActiveCount() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.active)
}
