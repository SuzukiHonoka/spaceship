// Package management provides a lightweight HTTP management API for the spaceship proxy.
// It is intentionally bound to loopback-only addresses for security.
package management

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/api"
	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/tproxy"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	rpcClient "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
	rpcServer "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/server"
)

// Server timeouts guard against slow-client (Slowloris) resource exhaustion.
const (
	readHeaderTimeout = 5 * time.Second
	writeTimeout      = 10 * time.Second
	idleTimeout       = 60 * time.Second
	shutdownTimeout   = 5 * time.Second
	// maxBodyBytes bounds every JSON request body.
	maxBodyBytes = 1 << 16
)

// readTimeout bounds reading a request. A variable so a test can prove an
// event stream outlives it.
var readTimeout = 10 * time.Second

// Controller is the runtime the management API drives. *api.Launcher
// implements it.
type Controller interface {
	SnapshotConnections(api.ConnectionFilter) api.ConnectionSnapshot
	CloseConnection(id uint64) error
	SetOutboundMode(mode string) error
	OutboundMode() string
	FlushDNS() api.DNSFlushResult
	ReloadRoutes(ctx context.Context) (int, error)
	ProbeOutbounds(ctx context.Context) []api.OutboundProbe
	SelectOutbound(group, member string) error
	OutboundGroups() []router.GroupInfo
	CheckReady(ctx context.Context, outbound string) api.ReadinessResult
}

// Options configures the management server.
type Options struct {
	// Token, when non-empty, must be sent as "Authorization: Bearer <token>"
	// on every POST, PUT, PATCH, and DELETE request.
	Token string
	// Controller runs mode switches, DNS flushes, and connection kills.
	// Nil uses a detached api.Launcher: process-wide calls work, and FlushDNS
	// finds no resolver to flush.
	Controller Controller
}

// StatsResponse is the JSON payload returned by GET /api/stats.
type StatsResponse struct {
	TxTotalBytes  uint64                       `json:"tx_total_bytes"`
	RxTotalBytes  uint64                       `json:"rx_total_bytes"`
	TxSpeedBps    float64                      `json:"tx_speed_bps"`
	RxSpeedBps    float64                      `json:"rx_speed_bps"`
	PoolTotal     int                          `json:"pool_total"`
	PoolActive    int                          `json:"pool_active"`
	PoolLoad      uint32                       `json:"pool_load"`
	PoolDraining  int                          `json:"pool_draining,omitempty"`
	Connections   []rpcClient.ConnectionDetail `json:"connections"`
	DNSExchange   rpcServer.DNSExchangeStats   `json:"dns_exchange"`
	ProxySessions rpcServer.ProxySessionStats  `json:"proxy_sessions"`
	// Outbounds breaks the pool summary down per named outbound.
	Outbounds []rpcClient.OutboundSummary `json:"outbounds"`
	// Mode is the outbound mode: rule, global, or direct.
	Mode string `json:"mode"`
	// ActiveFlows is the tracked active flow count; omitted when tracking is off.
	ActiveFlows *int `json:"active_flows,omitempty"`
	// TPROXY reports transparent proxy TCP/UDP session usage and limit events
	// when a TPROXY listener is active.
	TPROXY *tproxy.Stats `json:"tproxy,omitempty"`
}

// ipIsLoopback reports whether a "host:port" (or bare "host") string refers to a
// loopback IP literal. It correctly handles IPv6 ("[::1]:port") via SplitHostPort.
// Hostnames (including "localhost") are not accepted — use hostHeaderAllowed for
// the client-supplied Host header, where "localhost" is permitted for usability.
func ipIsLoopback(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// hostHeaderAllowed validates the client-supplied Host header to prevent
// DNS-rebinding attacks. It accepts loopback IP literals and the literal
// "localhost" (which a browser cannot forge into a cross-origin request).
func hostHeaderAllowed(host string) bool {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// loopbackGuard rejects any request that does not originate from loopback or
// carries a non-loopback Host header. Applied uniformly to every endpoint as a
// defense-in-depth layer on top of the loopback-only listener bind.
func loopbackGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ipIsLoopback(r.RemoteAddr) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !hostHeaderAllowed(r.Host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// isMutating reports a method that can change state.
func isMutating(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// mutationGuard protects state-changing requests from local web pages and
// other unauthorized local callers. A browser request from another origin is
// refused whether it identifies itself by Origin or by Sec-Fetch-Site, so a
// page cannot reach these endpoints with a "simple" no-preflight POST. When a
// token is configured it is required as a bearer credential. Reads pass
// through: the loopback guard and the absence of CORS headers keep their
// responses from other origins.
func mutationGuard(token string, next http.Handler) http.Handler {
	want := []byte(token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isMutating(r.Method) {
			next.ServeHTTP(w, r)
			return
		}
		if crossOrigin(r) || crossSiteFetch(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if len(want) > 0 && !bearerMatches(r.Header.Get("Authorization"), want) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="spaceship"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func bearerMatches(header string, want []byte) bool {
	scheme, got, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(got)), want) == 1
}

// crossSiteFetch reports a browser that labels the request as coming from
// another origin. Absent (a non-browser client), "same-origin", and "none"
// (typed by the user) are allowed.
func crossSiteFetch(r *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))) {
	case "", "same-origin", "none":
		return false
	}
	return true
}

// securityHeaders marks every response as uncacheable JSON or text that a
// browser must not sniff into something else.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// newHandler builds the routes behind the loopback and mutation guards.
// events, when non-nil, bounds and stops SSE streams.
func newHandler(opts Options, events *eventHub) http.Handler {
	ctrl := opts.Controller
	if ctrl == nil {
		ctrl = api.NewLauncher()
	}
	if events == nil {
		events = newEventHub(context.Background())
	}
	s := &server{ctrl: ctrl, events: events}
	mux := http.NewServeMux()
	// v1 endpoints keep their own method checks and 405 bodies.
	mux.HandleFunc("/api/stats", handleStats)
	mux.HandleFunc("/api/health", handleHealth)
	mux.HandleFunc("/api/routes/test", handleRouteTest)
	// v2 endpoints.
	mux.HandleFunc("GET /api/connections", s.handleConnections)
	mux.HandleFunc("DELETE /api/connections/{id}", s.handleCloseConnection)
	mux.HandleFunc("GET /api/mode", s.handleGetMode)
	mux.HandleFunc("PUT /api/mode", s.handlePutMode)
	mux.HandleFunc("POST /api/routes/reload", s.handleReloadRoutes)
	mux.HandleFunc("POST /api/dns/flush", s.handleFlushDNS)
	mux.HandleFunc("GET /api/outbounds", s.handleOutbounds)
	mux.HandleFunc("PUT /api/outbounds/{group}", s.handleSelectOutbound)
	mux.HandleFunc("POST /api/outbounds/probe", s.handleProbeOutbounds)
	mux.HandleFunc("GET /api/ready", s.handleReady)
	mux.HandleFunc("GET /api/events", s.handleEvents)
	return loopbackGuard(mutationGuard(opts.Token, securityHeaders(mux)))
}

// Start starts the HTTP management server on addr (must be a loopback address).
// It blocks until ctx is canceled or a fatal listen error occurs.
func Start(ctx context.Context, addr string) error {
	return StartWithOptions(ctx, addr, Options{})
}

// Listen validates addr is loopback-only and binds the management TCP listener
// without entering Serve. Callers use Listen followed by ServeWithOptions when
// they need startup readiness synchronization.
func Listen(addr string) (net.Listener, error) {
	if !ipIsLoopback(addr) {
		return nil, fmt.Errorf("management server must be bound to a loopback address, got: %s", addr)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("management server listen: %w", err)
	}
	return ln, nil
}

// StartWithOptions is Start with a token and a controller.
func StartWithOptions(ctx context.Context, addr string, opts Options) error {
	ln, err := Listen(addr)
	if err != nil {
		return err
	}
	return ServeWithOptions(ctx, ln, opts)
}

// ServeWithOptions serves the management API on an already-bound listener until
// ctx is canceled.
func ServeWithOptions(ctx context.Context, ln net.Listener, opts Options) error {
	log.Printf("management server listening on http://%s", ln.Addr())
	if opts.Token == "" {
		log.Printf("management server: no token set; state-changing endpoints rely on the loopback and origin checks")
	}
	return serveWithOptions(ctx, ln, opts)
}

// serve runs the management server on an existing listener until ctx is canceled.
func serve(ctx context.Context, ln net.Listener) error {
	return serveWithOptions(ctx, ln, Options{})
}

func serveWithOptions(ctx context.Context, ln net.Listener, opts Options) error {
	// The hub's own context also ends event streams when Serve fails for a
	// reason other than shutdown, so the wait below cannot hang.
	hubCtx, stopHub := context.WithCancel(ctx)
	defer stopHub()
	events := newEventHub(hubCtx)
	fresh := newFreshConns()
	srv := &http.Server{
		Handler:           newHandler(opts, events),
		ConnState:         fresh.note,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		// Request contexts end with ctx, so a long-lived event stream does
		// not hold Shutdown for its whole timeout.
		BaseContext: func(net.Listener) context.Context { return ctx },
	}

	// Stop the server when the context is canceled.
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		// Preserve request-scoped values while deliberately detaching from the
		// canceled parent so Shutdown has its own bounded cleanup window.
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("management server shutdown error: %v", err)
		}
	}()

	err := srv.Serve(ln)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		_ = srv.Close()
	}
	// End open streams first: Shutdown waits for active handlers, and a
	// stream ends on the hub context or its own client disconnect.
	stopHub()
	events.close()
	if ctx.Err() != nil {
		// Serve returns as soon as Shutdown closes the listener, while
		// keep-alive connections may still dispatch requests. A
		// connection that never sent a request stays StateNew, which
		// Shutdown leaves alone for five seconds, so close those.
		fresh.closeAll()
		<-shutdownDone
	}
	events.wait()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("management server error: %w", err)
	}
	return nil
}

func handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	tx, rx := transport.GlobalStats.Total()
	txSpeed, rxSpeed := transport.GlobalStats.CalculateSpeed()
	total, active, load := rpcClient.GetConnectionSummary()
	details := rpcClient.GetConnectionDetails()

	resp := StatsResponse{
		TxTotalBytes:  tx,
		RxTotalBytes:  rx,
		TxSpeedBps:    txSpeed,
		RxSpeedBps:    rxSpeed,
		PoolTotal:     total,
		PoolActive:    active,
		PoolLoad:      load,
		PoolDraining:  rpcClient.GetDrainingCount(),
		Connections:   details,
		DNSExchange:   rpcServer.DNSExchangeStatistics(),
		ProxySessions: rpcServer.ProxySessionStatistics(),
		Outbounds:     rpcClient.OutboundSummaries(),
		Mode:          router.OutboundMode().String(),
		TPROXY:        tproxy.Statistics(),
	}
	if t := transport.CurrentTracker(); t != nil {
		n := t.ActiveCount()
		resp.ActiveFlows = &n
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("management: encode stats error: %v", err)
	}
}

func handleRouteTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if crossOrigin(r) || crossSiteFetch(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var req struct {
		Target string `json:"target"`
		IP     string `json:"ip"`
		Name   string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var (
		result router.MatchResult
		err    error
	)
	if req.IP != "" || req.Name != "" {
		result, err = router.ExplainObserved(req.IP, req.Name)
	} else {
		result, err = router.Explain(req.Target)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(result); err != nil {
		log.Printf("management: encode route test error: %v", err)
	}
}

// crossOrigin reports a browser Origin that is not this management host.
// An empty Origin is a non-browser client and is allowed. "null" (a sandboxed
// or file: page) is cross-origin.
func crossOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return false
	}
	if strings.EqualFold(origin, "http://"+r.Host) || strings.EqualFold(origin, "https://"+r.Host) {
		return false
	}
	return true
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// freshConns tracks accepted connections that have not started a request.
type freshConns struct {
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func newFreshConns() *freshConns {
	return &freshConns{conns: make(map[net.Conn]struct{})}
}

func (f *freshConns) note(c net.Conn, st http.ConnState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if st == http.StateNew {
		f.conns[c] = struct{}{}
		return
	}
	delete(f.conns, c)
}

func (f *freshConns) closeAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for c := range f.conns {
		_ = c.Close()
		delete(f.conns, c)
	}
}
