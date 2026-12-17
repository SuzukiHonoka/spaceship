// Package management provides a lightweight HTTP management API for the spaceship proxy.
// It is intentionally bound to loopback-only addresses for security.
package management

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	rpcClient "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
	rpcServer "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/server"
)

// Server timeouts guard against slow-client (Slowloris) resource exhaustion.
const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 10 * time.Second
	writeTimeout      = 10 * time.Second
	idleTimeout       = 60 * time.Second
	shutdownTimeout   = 5 * time.Second
)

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

// handler builds the management HTTP handler with all routes and the loopback guard.
func handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/stats", handleStats)
	mux.HandleFunc("/api/health", handleHealth)
	mux.HandleFunc("/api/routes/test", handleRouteTest)
	return loopbackGuard(mux)
}

// Start starts the HTTP management server on addr (must be a loopback address).
// It blocks until ctx is canceled or a fatal listen error occurs.
func Start(ctx context.Context, addr string) error {
	if !ipIsLoopback(addr) {
		return fmt.Errorf("management server must be bound to a loopback address, got: %s", addr)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("management server listen: %w", err)
	}
	log.Printf("management server listening on http://%s", ln.Addr())
	return serve(ctx, ln)
}

// serve runs the management server on an existing listener until ctx is canceled.
func serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           handler(),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
	}

	// Stop the server when the context is canceled.
	go func() {
		<-ctx.Done()
		// Preserve request-scoped values while deliberately detaching from the
		// canceled parent so Shutdown has its own bounded cleanup window.
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("management server shutdown error: %v", err)
		}
	}()

	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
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
	if crossOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var req struct {
		Target string `json:"target"`
		IP     string `json:"ip"`
		Name   string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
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
// An empty Origin is a non-browser client and is allowed.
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
