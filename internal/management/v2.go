package management

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/api"
	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	rpcClient "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
)

const (
	// maxEventStreams bounds concurrent GET /api/events clients.
	maxEventStreams = 8
	// statsEventInterval and activityEventInterval pace the event stream.
	statsEventInterval    = time.Second
	activityEventInterval = 500 * time.Millisecond
	// maxActivityBatch caps the opened and closed lists in one activity event.
	maxActivityBatch = 256
	// maxConnectionsLimit caps the limit query parameter.
	maxConnectionsLimit = transport.MaxTrackerMaxActive
	// probeTimeout bounds POST /api/outbounds/probe.
	probeTimeout = 8 * time.Second
	// readyTimeout bounds GET /api/ready (stays below the 10s server writeTimeout).
	readyTimeout = 5 * time.Second
	// reloadTimeout bounds POST /api/routes/reload.
	reloadTimeout = 60 * time.Second
)

type server struct {
	ctrl   Controller
	events *eventHub
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("management: encode response error: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// decodeBody reads a bounded JSON object and rejects unknown fields.
func decodeBody(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// GET /api/connections?state=active|closed|all&egress=&host=&inbound=&network=&limit=
func (s *server) handleConnections(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := api.ConnectionFilter{
		Egress:  q.Get("egress"),
		Host:    q.Get("host"),
		Inbound: q.Get("inbound"),
		Network: q.Get("network"),
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "limit must be a non-negative integer")
			return
		}
		filter.Limit = min(n, maxConnectionsLimit)
	}
	snap := s.ctrl.SnapshotConnections(filter)
	switch q.Get("state") {
	case "", "all":
	case "active":
		snap.Closed = []transport.FlowRecord{}
	case "closed":
		snap.Active = []transport.FlowRecord{}
	default:
		writeError(w, http.StatusBadRequest, "state must be active, closed, or all")
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

// DELETE /api/connections/{id}
func (s *server) handleCloseConnection(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || id == 0 {
		writeError(w, http.StatusBadRequest, "invalid connection id")
		return
	}
	switch err := s.ctrl.CloseConnection(id); {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, api.ErrFlowTrackerDisabled):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, api.ErrConnectionNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

type modeBody struct {
	Mode string `json:"mode"`
}

// GET /api/mode
func (s *server) handleGetMode(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, modeBody{Mode: s.ctrl.OutboundMode()})
}

// PUT /api/mode {"mode":"rule|global|direct"}
func (s *server) handlePutMode(w http.ResponseWriter, r *http.Request) {
	var body modeBody
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "bad request")
		return
	}
	if err := s.ctrl.SetOutboundMode(body.Mode); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, modeBody{Mode: s.ctrl.OutboundMode()})
}

// POST /api/routes/reload
func (s *server) handleReloadRoutes(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), reloadTimeout)
	defer cancel()
	n, err := s.ctrl.ReloadRoutes(ctx)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]int{"reloaded": n})
	case errors.Is(err, router.ErrRuleSetsChanged):
		writeError(w, http.StatusConflict, err.Error())
	default:
		writeError(w, http.StatusBadGateway, err.Error())
	}
}

// POST /api/dns/flush
func (s *server) handleFlushDNS(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.ctrl.FlushDNS())
}

// OutboundsResponse is the payload of GET /api/outbounds.
type OutboundsResponse struct {
	Pools  []rpcClient.OutboundSummary `json:"pools"`
	Groups []router.GroupInfo          `json:"groups"`
}

// GET /api/outbounds
func (s *server) handleOutbounds(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, OutboundsResponse{
		Pools:  rpcClient.OutboundSummaries(),
		Groups: s.ctrl.OutboundGroups(),
	})
}

// PUT /api/outbounds/{group} {"member":"tag"} switches a selector group.
func (s *server) handleSelectOutbound(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Member string `json:"member"`
	}
	if err := decodeBody(r, &body); err != nil || body.Member == "" {
		writeError(w, http.StatusBadRequest, "bad request")
		return
	}
	group := r.PathValue("group")
	if err := s.ctrl.SelectOutbound(group, body.Member); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	for _, g := range s.ctrl.OutboundGroups() {
		if g.Tag == group {
			writeJSON(w, http.StatusOK, g)
			return
		}
	}
	writeError(w, http.StatusNotFound, fmt.Sprintf("group %q is gone", group))
}

// POST /api/outbounds/probe
func (s *server) handleProbeOutbounds(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), probeTimeout)
	defer cancel()
	writeJSON(w, http.StatusOK, s.ctrl.ProbeOutbounds(ctx))
}

// GET /api/ready[?outbound=<tag>]
func (s *server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), readyTimeout)
	defer cancel()
	outbound := r.URL.Query().Get("outbound")
	res := s.ctrl.CheckReady(ctx, outbound)
	status := http.StatusOK
	if !res.Ready {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, res)
}

// eventHub bounds the number of event streams and lets the server wait for
// them to end at shutdown.
type eventHub struct {
	ctx   context.Context
	slots chan struct{}

	// mu orders acquire against close: once closed is set, no acquire adds
	// to wg, so a request still being dispatched while the server stops
	// cannot race wg.Add with wait's wg.Wait.
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func newEventHub(ctx context.Context) *eventHub {
	return &eventHub{ctx: ctx, slots: make(chan struct{}, maxEventStreams)}
}

// acquire reserves a stream slot. It fails when every slot is taken or the
// hub is closed.
func (h *eventHub) acquire() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return false
	}
	select {
	case h.slots <- struct{}{}:
		h.wg.Add(1)
		return true
	default:
		return false
	}
}

func (h *eventHub) release() {
	<-h.slots
	h.wg.Done()
}

// close refuses new streams. Streams already acquired still release.
func (h *eventHub) close() {
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
}

// wait closes the hub and waits for every acquired stream to release.
func (h *eventHub) wait() {
	h.close()
	h.wg.Wait()
}

// StatsEvent is the payload of the "stats" event.
type StatsEvent struct {
	TxTotalBytes uint64  `json:"tx_total_bytes"`
	RxTotalBytes uint64  `json:"rx_total_bytes"`
	TxSpeedBps   float64 `json:"tx_speed_bps"`
	RxSpeedBps   float64 `json:"rx_speed_bps"`
	PoolTotal    int     `json:"pool_total"`
	PoolActive   int     `json:"pool_active"`
	Mode         string  `json:"mode"`
	ActiveFlows  *int    `json:"active_flows,omitempty"`
}

// ActivityEvent is the payload of the "activity" event.
type ActivityEvent struct {
	transport.FlowDelta
	// Truncated reports that a list was cut to the batch cap; read
	// GET /api/connections to resynchronize.
	Truncated bool `json:"truncated,omitempty"`
}

func statsEvent() StatsEvent {
	tx, rx := transport.GlobalStats.Total()
	txSpeed, rxSpeed := transport.GlobalStats.CalculateSpeed()
	total, active, _ := rpcClient.GetConnectionSummary()
	ev := StatsEvent{
		TxTotalBytes: tx,
		RxTotalBytes: rx,
		TxSpeedBps:   txSpeed,
		RxSpeedBps:   rxSpeed,
		PoolTotal:    total,
		PoolActive:   active,
		Mode:         router.OutboundMode().String(),
	}
	if t := transport.CurrentTracker(); t != nil {
		n := t.ActiveCount()
		ev.ActiveFlows = &n
	}
	return ev
}

// GET /api/events streams Server-Sent Events: "stats" once a second and
// "activity" at most every 500 ms when flows opened or closed. The stream
// ends when the client goes away or the server stops.
func (s *server) handleEvents(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	if !s.events.acquire() {
		writeError(w, http.StatusServiceUnavailable, "too many event streams, or the server is stopping")
		return
	}
	defer s.events.release()

	ctx := r.Context()
	// The server read timeout would end a long-lived stream: once it passes,
	// the connection's background read fails and cancels the request. An
	// event stream sends nothing after its request line.
	_ = rc.SetReadDeadline(time.Time{})
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	send := func(event string, v any) bool {
		data, err := json.Marshal(v)
		if err != nil {
			return false
		}
		// Each write gets its own deadline: the server's write timeout would
		// otherwise end the stream after ten seconds, and a stalled client
		// is dropped instead of holding the handler.
		_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data); err != nil {
			return false
		}
		return rc.Flush() == nil
	}

	tracker := transport.CurrentTracker()
	lastID, lastSeq := tracker.Cursor()
	if !send("stats", statsEvent()) {
		return
	}
	statsTick := time.NewTicker(statsEventInterval)
	defer statsTick.Stop()
	activityTick := time.NewTicker(activityEventInterval)
	defer activityTick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.events.ctx.Done():
			return
		case <-statsTick.C:
			if !send("stats", statsEvent()) {
				return
			}
		case <-activityTick.C:
			cur := transport.CurrentTracker()
			if cur != tracker {
				// Reconfigured: the new tracker has its own ids.
				tracker = cur
				lastID, lastSeq = 0, 0
			}
			if tracker == nil {
				continue
			}
			delta := tracker.Delta(lastID, lastSeq)
			lastID, lastSeq = delta.LastID, delta.LastSeq
			if len(delta.Opened) == 0 && len(delta.Closed) == 0 && delta.Missed == 0 {
				continue
			}
			ev := ActivityEvent{FlowDelta: delta}
			if len(ev.Opened) > maxActivityBatch {
				ev.Opened = ev.Opened[len(ev.Opened)-maxActivityBatch:]
				ev.Truncated = true
			}
			if len(ev.Closed) > maxActivityBatch {
				ev.Closed = ev.Closed[len(ev.Closed)-maxActivityBatch:]
				ev.Truncated = true
			}
			if !send("activity", ev) {
				return
			}
		}
	}
}
