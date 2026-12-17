package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
	"github.com/SuzukiHonoka/spaceship/v2/internal/utils"
	config "github.com/SuzukiHonoka/spaceship/v2/pkg/config/server"
)

func buildFallbackTLSConfig(certFile, keyFile string, minVersion uint16) (*tls.Config, error) {
	cfg, err := buildTLSConfig(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	if minVersion == 0 {
		minVersion = tls.VersionTLS12
	}
	cfg.MinVersion = minVersion
	cfg.MaxVersion = tls.VersionTLS13
	cfg.NextProtos = []string{"h2", "http/1.1"}
	return cfg, nil
}

// serveDemux terminates TLS once, then serves ordinary HTTP as the decoy.
// Authenticated gRPC is passed to the existing server through ServeHTTP.
// Native mode never calls this.
func (s *Server) serveDemux(ln net.Listener) error {
	if s.fallback == nil || s.outerTLS == nil {
		return errors.New("rpc: fallback demux is not configured")
	}
	defer utils.Close(ln)
	log.Printf("rpc: listening at %s with tls fallback", ln.Addr())

	proxy, err := newFallbackProxy(s.fallback)
	if err != nil {
		return err
	}
	slots := make(chan struct{}, s.fallback.MaxConcurrent)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.dispatchFallback(w, r, proxy, slots)
		}),
		Protocols:         protocols,
		ReadHeaderTimeout: s.fallback.HandshakeTimeout(),
		IdleTimeout:       60 * time.Second,
	}

	ready := newQueueListener(ln.Addr(), s.fallback.MaxConcurrent)
	serveErr := make(chan error, 1)
	go func() {
		err := httpSrv.Serve(ready)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
			return
		}
		serveErr <- nil
	}()

	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		s.acceptFallback(ln, ready)
	}()

	if s.Ctx == nil {
		return errors.New("rpc: nil server context")
	}
	var runErr error
	select {
	case <-s.Ctx.Done():
		runErr = s.Ctx.Err()
	case err := <-serveErr:
		runErr = err
	}

	utils.Close(ln)
	utils.Close(ready)
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("rpc: fallback http shutdown: %v", err)
	}
	s.srv.GracefulStop()
	<-acceptDone
	return runErr
}

func (s *Server) acceptFallback(ln net.Listener, ready *queueListener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go s.handshakeFallback(conn, ready)
	}
}

func (s *Server) handshakeFallback(conn net.Conn, ready *queueListener) {
	tlsConn := tls.Server(conn, s.outerTLS)
	_ = tlsConn.SetDeadline(time.Now().Add(s.fallback.HandshakeTimeout()))
	if err := tlsConn.Handshake(); err != nil {
		utils.Close(conn)
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
	if err := ready.Add(tlsConn); err != nil {
		utils.Close(tlsConn)
	}
}

func (s *Server) dispatchFallback(w http.ResponseWriter, r *http.Request, proxy http.Handler, slots chan struct{}) {
	if r.ProtoMajor == 2 && grpcRequest(r) && s.authorizedGRPC(r) {
		s.srv.ServeHTTP(w, r)
		return
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	proxy.ServeHTTP(w, r)
}

func grpcRequest(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
		return false
	}
	prefix := "/" + rpc.GetServiceName()
	return r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/")
}

// authorizedGRPC reports whether the request carries a user id the server
// already accepts. A miss is a decoy response, not a gRPC Unauthenticated
// status, so a probe of the service path looks like the fallback site.
func (s *Server) authorizedGRPC(r *http.Request) bool {
	if s.matchUser == nil {
		return false
	}
	if id := strings.TrimSpace(r.Header.Get(rpc.MetadataKeyUserID)); id != "" && s.matchUser(id) {
		return true
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		return s.matchUser(strings.TrimSpace(auth[7:]))
	}
	return false
}

func newFallbackProxy(fb *config.Fallback) (http.Handler, error) {
	if fb == nil || fb.Addr == "" {
		return nil, errors.New("rpc: fallback address is empty")
	}
	scheme := "http"
	if fb.TLS {
		scheme = "https"
	}
	target, err := url.Parse(scheme + "://" + fb.Addr)
	if err != nil {
		return nil, fmt.Errorf("rpc: parse fallback address: %w", err)
	}
	timeout := fb.DialTimeout()
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: timeout}).DialContext,
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          fb.MaxConcurrent,
		TLSHandshakeTimeout:   timeout,
	}
	if fb.TLS {
		serverName := fb.ServerName
		if serverName == "" {
			serverName = target.Hostname()
		}
		transport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: serverName,
		}
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
			// The decoy should not learn it is behind Spaceship, and a
			// grpc-status header must not leak back to a probe.
			pr.Out.Header.Del("X-Forwarded-For")
			pr.Out.Header.Del("Grpc-Status")
			pr.Out.Header.Del("Grpc-Message")
		},
		Transport: transport,
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Grpc-Status")
			resp.Header.Del("Grpc-Message")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
	return proxy, nil
}

// queueListener is the handoff from the TLS accept loop to http.Server.
type queueListener struct {
	addr net.Addr
	max  int
	mu   sync.Mutex
	cond *sync.Cond
	q    []net.Conn
	done bool
}

func newQueueListener(addr net.Addr, max int) *queueListener {
	if max < 1 {
		max = 1
	}
	ln := &queueListener{addr: addr, max: max}
	ln.cond = sync.NewCond(&ln.mu)
	return ln
}

func (l *queueListener) Add(conn net.Conn) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.done {
		return net.ErrClosed
	}
	if len(l.q) >= l.max {
		return errors.New("rpc: fallback handshake queue is full")
	}
	l.q = append(l.q, conn)
	l.cond.Signal()
	return nil
}

func (l *queueListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for len(l.q) == 0 && !l.done {
		l.cond.Wait()
	}
	if len(l.q) == 0 {
		return nil, net.ErrClosed
	}
	conn := l.q[0]
	l.q[0] = nil
	l.q = l.q[1:]
	return conn, nil
}

func (l *queueListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.done {
		return nil
	}
	l.done = true
	for _, conn := range l.q {
		utils.Close(conn)
	}
	l.q = nil
	l.cond.Broadcast()
	return nil
}

func (l *queueListener) Addr() net.Addr {
	return l.addr
}
