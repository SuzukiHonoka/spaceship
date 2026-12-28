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
	if s.Ctx == nil {
		return errors.New("rpc: nil server context")
	}
	// demuxCtx ends on server cancel and on an http.Serve failure, so a
	// handshake and an in-flight decoy request stop in both cases.
	demuxCtx, demuxCancel := context.WithCancel(s.Ctx)
	defer demuxCancel()
	defer utils.Close(ln)
	log.Printf("rpc: listening at %s with tls fallback", ln.Addr())

	proxy, err := newFallbackProxy(s.fallback)
	if err != nil {
		return err
	}
	limit := s.fallback.MaxConcurrent
	if limit < 1 {
		limit = 1
	}
	decoySlots := make(chan struct{}, limit)
	handshakeSlots := make(chan struct{}, limit)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.dispatchFallback(w, r, proxy, decoySlots)
		}),
		BaseContext: func(net.Listener) context.Context { return demuxCtx },
		Protocols:   protocols,
		// Advertise the same stream cap as grpc.Server. A zero IdleTimeout
		// leaves mux connections to the gRPC keepalive instead of closing
		// them after a minute of quiet.
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: int(rpc.MaxConcurrentStreams),
			// net/http defaults to 1 MiB for both, which would cap uploads
			// far below the native gRPC listener on a long path.
			MaxReceiveBufferPerStream:     rpc.InitialStreamWindow,
			MaxReceiveBufferPerConnection: rpc.InitialConnWindow,
		},
		ReadHeaderTimeout: s.fallback.HandshakeTimeout(),
	}

	ready := newQueueListener(ln.Addr(), limit)
	serveErr := make(chan error, 1)
	go func() {
		err := httpSrv.Serve(ready)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
			return
		}
		serveErr <- nil
	}()

	stop := make(chan struct{})
	var handshakes sync.WaitGroup
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		s.acceptFallback(ln, ready, handshakeSlots, &handshakes, stop, demuxCtx)
	}()

	var runErr error
	select {
	case <-s.Ctx.Done():
		runErr = s.Ctx.Err()
	case err := <-serveErr:
		runErr = err
	}

	// Cancel before the accept loop observes stop, so a handshake already
	// running does not sit out the full handshake deadline.
	demuxCancel()
	close(stop)
	utils.Close(ln)
	// acceptFallback may be between taking a slot and wg.Add. Wait until it
	// has returned before Wait, or a zero counter races with Add.
	<-acceptDone
	handshakes.Wait()
	utils.Close(ready)
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	shutErr := httpSrv.Shutdown(shutCtx)
	cancel()
	if shutErr != nil && !errors.Is(shutErr, http.ErrServerClosed) {
		log.Printf("rpc: fallback http shutdown: %v", shutErr)
		if err := httpSrv.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("rpc: fallback http close: %v", err)
		}
	}
	proxy.CloseIdleConnections()
	s.stopRegisteredGRPC()
	return runErr
}

// stopRegisteredGRPC drains ServeHTTP streams. Serve was never called, so a
// GracefulStop that does not return is followed by Stop.
func (s *Server) stopRegisteredGRPC() {
	if s == nil || s.srv == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		s.srv.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		s.srv.Stop()
		<-done
	}
}

func (s *Server) acceptFallback(ln net.Listener, ready *queueListener, slots chan struct{}, wg *sync.WaitGroup, stop <-chan struct{}, ctx context.Context) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case <-stop:
			utils.Close(conn)
			return
		case slots <- struct{}{}:
		}
		wg.Add(1)
		s.fallbackHandshakes.Add(1)
		go func() {
			defer wg.Done()
			defer s.fallbackHandshakes.Add(-1)
			defer func() { <-slots }()
			s.handshakeFallback(ctx, conn, ready)
		}()
	}
}

func (s *Server) handshakeFallback(ctx context.Context, conn net.Conn, ready *queueListener) {
	tlsConn := tls.Server(conn, s.outerTLS)
	if ctx == nil {
		ctx = context.Background()
	}
	handshakeCtx, cancel := context.WithTimeout(ctx, s.fallback.HandshakeTimeout())
	defer cancel()
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		utils.Close(conn)
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
	if err := ready.Add(tlsConn); err != nil {
		utils.Close(tlsConn)
	}
}

func (s *Server) dispatchFallback(w http.ResponseWriter, r *http.Request, proxy http.Handler, slots chan struct{}) {
	if r.ProtoMajor == 2 && s.grpcRequest(r) && s.authorizedGRPC(r) {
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

func (s *Server) grpcRequest(r *http.Request) bool {
	if r == nil || r.URL == nil || s.servicePrefix == "" {
		return false
	}
	if !grpcContentType(r.Header.Get("Content-Type")) {
		return false
	}
	return r.URL.Path == s.servicePrefix || strings.HasPrefix(r.URL.Path, s.servicePrefix+"/")
}

// grpcContentType matches the types the gRPC server itself accepts.
// application/grpc-web is a browser transport and stays on the decoy.
func grpcContentType(header string) bool {
	media := header
	if i := strings.IndexByte(media, ';'); i >= 0 {
		media = media[:i]
	}
	media = strings.TrimSpace(media)
	return strings.EqualFold(media, "application/grpc") || strings.HasPrefix(strings.ToLower(media), "application/grpc+")
}

// authorizedGRPC uses the same user-id check as the gRPC interceptor: the
// first x-user-id value, without trimming and without an Authorization alias.
// Anything else is a decoy response, so a probe never sees grpc-status.
func (s *Server) authorizedGRPC(r *http.Request) bool {
	if s.matchUser == nil || r == nil {
		return false
	}
	values := r.Header.Values(rpc.MetadataKeyUserID)
	if len(values) == 0 || values[0] == "" {
		return false
	}
	return s.matchUser(values[0])
}

func newFallbackProxy(fb *config.Fallback) (*fallbackProxy, error) {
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
			inHost := ""
			if pr.In != nil {
				inHost = pr.In.Host
			}
			pr.SetURL(target)
			// Keep the caller's Host so a local virtual-host decoy still
			// routes. A TLS decoy with an explicit name uses that name.
			switch {
			case fb.TLS && fb.ServerName != "":
				pr.Out.Host = fb.ServerName
			case inHost != "":
				pr.Out.Host = inHost
			}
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
	return &fallbackProxy{Handler: proxy, transport: transport}, nil
}

type fallbackProxy struct {
	http.Handler
	transport *http.Transport
}

func (p *fallbackProxy) CloseIdleConnections() {
	if p != nil && p.transport != nil {
		p.transport.CloseIdleConnections()
	}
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
