package client

import (
	"context"
	"fmt"
	"log"
	"math"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
)

// ConnectionDetail holds individual connection information for web display
type ConnectionDetail struct {
	Tag               string  `json:"tag,omitempty"`
	Transport         string  `json:"transport,omitempty"` // "quic" for QUIC outbounds; empty for gRPC
	ID                int     `json:"id"`
	Load              uint32  `json:"load"`
	Status            string  `json:"status"`             // active/idle based on load
	ConnectivityState string  `json:"connectivity_state"` // gRPC connectivity state
	HealthStatus      string  `json:"health_status"`      // derived health status
	AgeSeconds        int64   `json:"age_seconds,omitempty"`
	BytesTx           uint64  `json:"bytes_tx,omitempty"`
	BytesRx           uint64  `json:"bytes_rx,omitempty"`
	RTTMs             float64 `json:"rtt_ms,omitempty"`
	RetransRate       float64 `json:"retrans_rate,omitempty"`
	Draining          bool    `json:"draining,omitempty"`
}

type ConnWrapper struct {
	*grpc.ClientConn
	// Set before publication and immutable thereafter. Warm wrappers need no
	// idle-retirement bookkeeping on the hot release path.
	surplus bool
	ID      int           // Connection ID for display
	InUse   atomic.Uint32 // How many external connections are currently using this gRPC connection

	// lastActive is when the connection last became unused (Unix nanos), so
	// the keep-warm loop can tell configured channel idleness from a lost
	// transport. Only that moment matters: while a reservation is held the
	// connection is not idle. Checkouts and releases that leave it in use
	// never read the clock.
	lastActive atomic.Int64

	// warmMu guards stopWarm so graceful draining can stop keepWarm before Close.
	warmMu   sync.Mutex
	stopWarm context.CancelFunc

	// tracker observes the active underlying TCP socket (bytes, write stall,
	// TCP_INFO) and Proxy admission header RTT for this wrapper.
	tracker *connTracker

	// draining marks a wrapper that has been swapped out of the active pool and
	// is waiting for in-flight streams to finish before closing.
	draining  atomic.Bool
	onDrained func(*ConnWrapper) // set before publication when adopted by ConnQueue

	// Proactive jittered rotation targets assigned on pool adoption.
	maxAge   time.Duration
	maxBytes uint64

	// Health telemetry cached by the monitor loop for stats and admission checks.
	degradedStrikes atomic.Int32
	lastRetransBits atomic.Uint64 // math.Float64bits(rate)
	probing         atomic.Bool   // a probeSuspect run is in flight

	closeOnce sync.Once
	closeErr  error

	cachedClient atomic.Pointer[cachedDynamicClient]
}

type cachedDynamicClient struct {
	epoch  uint64
	client *DynamicProxyClient
}

func (w *ConnWrapper) proxyClient() *DynamicProxyClient {
	epoch, dnsResolve, dnsExchange, proxy := rpc.ServiceMethods()
	if cur := w.cachedClient.Load(); cur != nil && cur.epoch == epoch {
		return cur.client
	}
	built := &cachedDynamicClient{
		epoch: epoch,
		client: &DynamicProxyClient{
			conn:                  w,
			dnsResolveName:        dnsResolve,
			dnsExchangeName:       dnsExchange,
			proxyMethodName:       proxy,
			proxyPacketMethodName: rpc.GetProxyPacketMethodName(),
			pingMethodName:        rpc.GetPingMethodName(),
		},
	}
	w.cachedClient.Store(built)
	return built.client
}

type wrapperRelease struct {
	w    *ConnWrapper
	q    *ConnQueue
	mu   sync.Mutex
	done bool
	err  error
}

func (r *wrapperRelease) call() error {
	r.mu.Lock()
	if !r.done {
		r.done = true
		if r.q != nil {
			r.err = r.q.release(r.w)
		} else {
			r.err = r.w.Done()
		}
	}
	err := r.err
	r.mu.Unlock()
	return err
}

func NewConnWrapper(p *Params) (*ConnWrapper, error) {
	return newConnWrapper(p, false)
}

func newConnWrapper(p *Params, freshTLS bool) (*ConnWrapper, error) {
	if p == nil {
		return nil, fmt.Errorf("rpc client: nil connection parameters")
	}
	target, err := controlTarget(p.Addr)
	if err != nil {
		return nil, err
	}

	tracker := newConnTracker()
	opts := make([]grpc.DialOption, 0, len(p.Opts)+2)
	opts = append(opts, p.Opts...)
	if p.Dialer != nil {
		opts = append(opts, grpc.WithContextDialer(tracker.wrapDialer(p.Dialer)))
	}
	if p.CredentialsFactory != nil {
		opts = append(opts, grpc.WithTransportCredentials(p.CredentialsFactory(freshTLS)))
	}

	conn, err := grpc.NewClient(target, opts...)
	if err != nil {
		return nil, err
	}
	wrapper := &ConnWrapper{
		ClientConn: conn,
		tracker:    tracker,
		// ID will be set by the queue when adding to pool
	}
	return wrapper, nil
}

// controlTarget forces grpc-go to pass the configured host:port unchanged to
// our context dialer. Using grpc-go's default DNS resolver would resolve the
// control-plane hostname through net.DefaultResolver before dialContext runs,
// bypassing both the configured resolver and Linux SO_MARK policy.
func controlTarget(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", fmt.Errorf("rpc client: invalid server address %q: %w", address, err)
	}
	if host == "" {
		return "", fmt.Errorf("rpc client: invalid server address %q: empty host", address)
	}
	if port == "" {
		return "", fmt.Errorf("rpc client: invalid server address %q: empty port", address)
	}

	return (&url.URL{Scheme: "passthrough", Path: "/" + address}).String(), nil
}

func (w *ConnWrapper) Use() {
	w.InUse.Add(1)
}

func (w *ConnWrapper) touch() {
	w.lastActive.Store(time.Now().UnixNano())
}

func (w *ConnWrapper) isSuspectedDegraded() bool {
	if w == nil {
		return false
	}
	return w.draining.Load() || w.degradedStrikes.Load() > 0
}

func (w *ConnWrapper) Done() error {
	for {
		current := w.InUse.Load()
		if current == 0 {
			return fmt.Errorf("rpc connection %d has no reserved usage", w.ID)
		}
		if w.InUse.CompareAndSwap(current, current-1) {
			if current == 1 {
				w.touch()
				if w.draining.Load() && w.onDrained != nil {
					w.onDrained(w)
				}
			}
			return nil
		}
	}
}

// GetCurrentLoad returns the current number of external connections using this gRPC connection
func (w *ConnWrapper) GetCurrentLoad() uint32 {
	return w.InUse.Load()
}

func (w *ConnWrapper) getState() connectivity.State {
	if w == nil || w.ClientConn == nil {
		return connectivity.Shutdown
	}
	return w.GetState()
}

func (w *ConnWrapper) Close() error {
	if w == nil {
		return nil
	}
	w.closeOnce.Do(func() {
		w.stopKeepWarm()
		if w.ClientConn != nil {
			w.closeErr = w.ClientConn.Close()
		}
	})
	return w.closeErr
}

func (w *ConnWrapper) snapshot() tcpSnapshot {
	if w == nil || w.tracker == nil {
		return tcpSnapshot{}
	}
	return w.tracker.snapshot()
}

type ConnWrappers []*ConnWrapper

// PickLeastLoaded returns the least-loaded usable connection, preferring
// ready transports. See pick.
func (w ConnWrappers) PickLeastLoaded() *ConnWrapper {
	return w.pick(math.MaxUint32)
}

// pickTier orders connectivity states by how soon a new stream can start: a
// ready transport at once, an idle or connecting one only after a TCP, TLS and
// HTTP/2 handshake, and one in transient failure not at all (a fail-fast RPC
// fails immediately). A shut-down connection is never usable.
func pickTier(state connectivity.State) int {
	switch state {
	case connectivity.Ready:
		return 0
	case connectivity.Idle, connectivity.Connecting:
		return 1
	case connectivity.TransientFailure:
		return 2
	default:
		return -1
	}
}

// pick returns the connection a new stream should use. See picker.
func (w ConnWrappers) pick(limit uint32) *ConnWrapper {
	p := picker{limit: limit}
	for _, c := range w {
		if c != nil && !c.draining.Load() {
			p.consider(c, c.getState(), c.InUse.Load())
		}
	}
	return p.choice()
}

// picker chooses, in order:
//
//  1. the least-loaded ready connection with stream capacity below limit;
//  2. the least-loaded idle or connecting one with capacity, which costs a
//     handshake but no new connection, or a ready one under suspicion;
//  3. the least-loaded live connection, even at limit, so the caller grows
//     the pool rather than fail the session;
//  4. only when no live connection exists, the least-loaded one in transient
//     failure, as before.
//
// Load alone would favour a connection whose transport was just reset: its
// sessions died with it, so it reads as the emptiest, and the next session
// would pay its reconnect while warm connections sit unused.
//
// A ready connection is under suspicion from its first bad health sample.
// Replacing it takes several, and until then new sessions would stall on it.
// The health monitor pings it meanwhile (probeSuspect).
//
// It keeps only the best connection per tier, so a checkout allocates nothing
// whatever the pool size. Ties keep the earlier connection.
type picker struct {
	limit                 uint32
	withCapacity, anyLoad [3]pickChoice // indexed by pickTier
}

type pickChoice struct {
	conn *ConnWrapper
	load uint32
}

func (p *picker) consider(conn *ConnWrapper, state connectivity.State, load uint32) {
	if conn != nil && conn.draining.Load() {
		return
	}
	tier := pickTier(state)
	if tier < 0 {
		return
	}
	if tier == 0 && conn.isSuspectedDegraded() {
		tier = 1
	}
	if best := &p.anyLoad[tier]; best.conn == nil || load < best.load {
		*best = pickChoice{conn, load}
	}
	if load >= p.limit {
		return
	}
	if best := &p.withCapacity[tier]; best.conn == nil || load < best.load {
		*best = pickChoice{conn, load}
	}
}

func (p *picker) choice() *ConnWrapper {
	for _, c := range [...]pickChoice{
		p.withCapacity[0], p.withCapacity[1], // 1, 2
		p.anyLoad[0], p.anyLoad[1], // 3
		p.withCapacity[2], p.anyLoad[2], // 4
	} {
		if c.conn != nil {
			return c.conn
		}
	}
	return nil
}

func (w ConnWrappers) LogStatus() {
	inuse := make([]uint32, 0, len(w))
	for _, wrapper := range w {
		if wrapper != nil {
			inuse = append(inuse, wrapper.InUse.Load())
		}
	}
	log.Printf("Inuse status: %v", inuse)
}

// GetDetailedStatus returns comprehensive status string like "1(10) 2(11) 3(5)"
func (w ConnWrappers) GetDetailedStatus() string {
	if len(w) == 0 {
		return "No connections"
	}

	var sb strings.Builder
	sb.Grow(len(w) * 10) // estimate ~10 chars per connection
	written := 0
	for _, wrapper := range w {
		if wrapper == nil {
			continue
		}
		if written > 0 {
			sb.WriteByte(' ')
		}
		currentLoad := wrapper.GetCurrentLoad()
		_, _ = fmt.Fprintf(&sb, "%d(%d)", wrapper.ID, currentLoad)
		written++
	}
	if written == 0 {
		return "No connections"
	}
	return sb.String()
}

// GetSummaryStats returns pool summary statistics
func (w ConnWrappers) GetSummaryStats() (total int, active int, totalLoad uint32) {
	for _, wrapper := range w {
		if wrapper == nil {
			continue
		}
		total++
		currentLoad := wrapper.GetCurrentLoad()
		if currentLoad > 0 {
			active++
		}
		totalLoad += currentLoad
	}
	return
}

// GetConnectionDetails returns individual connection information for web display
func (w ConnWrappers) GetConnectionDetails() []ConnectionDetail {
	details := make([]ConnectionDetail, 0, len(w))
	for _, wrapper := range w {
		if wrapper == nil {
			continue
		}
		load := wrapper.GetCurrentLoad()

		// Activity status based on load
		status := "idle"
		if load > 0 {
			status = "active"
		}

		// Get real gRPC connectivity state
		grpcState := wrapper.getState()
		connectivityState := grpcStateToString(grpcState)

		// Derive health status from gRPC state, degradation state, and load
		healthStatus := deriveHealthStatus(grpcState, load)
		draining := wrapper.draining.Load()
		if draining {
			healthStatus = "draining"
		} else if grpcState == connectivity.Ready && wrapper.degradedStrikes.Load() > 0 {
			healthStatus = "degraded"
		}

		detail := ConnectionDetail{
			ID:                wrapper.ID,
			Load:              load,
			Status:            status,
			ConnectivityState: connectivityState,
			HealthStatus:      healthStatus,
			Draining:          draining,
		}
		if snap := wrapper.snapshot(); snap.Connected {
			detail.AgeSeconds = int64(snap.Age / time.Second)
			detail.BytesTx = snap.BytesTx
			detail.BytesRx = snap.BytesRx
			if rtt := effectiveSnapshotRTT(snap); rtt > 0 {
				detail.RTTMs = math.Round(float64(rtt)/float64(time.Millisecond)*100) / 100
			}
			if rate := math.Float64frombits(wrapper.lastRetransBits.Load()); rate > 0 {
				detail.RetransRate = math.Round(rate*10000) / 10000
			}
		}

		details = append(details, detail)
	}
	return details
}

// grpcStateToString converts gRPC connectivity state to human-readable string
func grpcStateToString(state connectivity.State) string {
	switch state {
	case connectivity.Idle:
		return "IDLE"
	case connectivity.Connecting:
		return "CONNECTING"
	case connectivity.Ready:
		return "READY"
	case connectivity.TransientFailure:
		return "TRANSIENT_FAILURE"
	case connectivity.Shutdown:
		return "SHUTDOWN"
	default:
		return "UNKNOWN"
	}
}

// deriveHealthStatus determines overall health from gRPC state and current load
func deriveHealthStatus(state connectivity.State, load uint32) string {
	switch state {
	case connectivity.Ready:
		if load > 0 {
			return "healthy_active"
		}
		return "healthy_ready"
	case connectivity.Idle:
		return "healthy_idle"
	case connectivity.Connecting:
		return "connecting"
	case connectivity.TransientFailure:
		return "unhealthy"
	case connectivity.Shutdown:
		return "shutdown"
	default:
		return "unknown"
	}
}
