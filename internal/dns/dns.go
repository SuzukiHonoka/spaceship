package dns

import (
	"context"
	"errors"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/dnswire"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"github.com/miekg/dns"
	"golang.org/x/net/netutil"
)

var DefaultShutdownTimeout = 3 * time.Second

const (
	// defaultMaxTCPConns bounds open TCP connections. Further clients wait in
	// the accept queue; UDP is unaffected.
	defaultMaxTCPConns = 256
	// defaultTCPWriteTimeout bounds one TCP reply, so a client that stops
	// reading cannot hold its handler. It is below DefaultShutdownTimeout.
	defaultTCPWriteTimeout = 2 * time.Second
)

// Server answers DNS over UDP and TCP on one address.
type Server struct {
	addr            string
	maxTCPConns     int
	tcpWriteTimeout time.Duration

	// mu guards the running Start call: stop ends it and done closes once it
	// has released both sockets. Both are nil while nothing is running.
	mu      sync.Mutex
	stop    context.CancelFunc
	done    chan struct{}
	stopErr error

	blockIPv6DNS bool
	exchanger    WireExchanger
}

func NewServer(addr string, blockIPv6DNS bool) (*Server, error) {
	return &Server{
		addr:            addr,
		maxTCPConns:     defaultMaxTCPConns,
		tcpWriteTimeout: defaultTCPWriteTimeout,
		blockIPv6DNS:    blockIPv6DNS,
		// Legacy DnsResolve lives inside the tunnel exchanger. A split
		// resolver installed later keeps that fallback on proxied names only.
		exchanger: newLegacyFallbackExchanger(NewRPCExchanger(), rpcLegacyResolver{}),
	}, nil
}

// SetExchanger replaces the resolver used by ServeDNS. Call it before Start.
// A nil exchanger keeps the tunnel DnsExchange client NewServer installed.
func (s *Server) SetExchanger(ex WireExchanger) {
	if s == nil || ex == nil {
		return
	}
	s.exchanger = ex
}

func (s *Server) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if err := dnswire.ValidateQueryMsg(r); err != nil {
		s.writeErrorResponse(w, r, dnswire.QueryErrorRcode(err), nil)
		return
	}

	// Perform DNS resolution via RPC client with a bounded timeout to prevent
	// indefinitely-hanging ServeDNS goroutines when the upstream is slow.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	wireQuery, err := r.Pack()
	if err != nil {
		s.writeErrorResponse(w, r, dns.RcodeFormatError, err)
		return
	}
	if len(wireQuery) > dnswire.MaxMessageSize {
		s.writeErrorResponse(w, r, dnswire.QueryErrorRcode(dnswire.ErrMessageTooLarge), nil)
		return
	}

	// Legacy DnsResolve, when needed, is the tunnel exchanger's job. Doing it
	// here would also redirect direct and blocked split-DNS names.
	wireResponse, err := s.exchanger.Exchange(ctx, wireQuery, responseNetwork(w), s.blockIPv6DNS)
	if err != nil {
		s.writeErrorResponse(w, r, dns.RcodeServerFailure, err)
		return
	}

	if _, err = w.Write(wireResponse); err != nil {
		log.Printf("dns: write response failed: %v", err)
	}
}

func responseNetwork(w dns.ResponseWriter) proto.Network {
	if w == nil {
		return proto.Network_UDP
	}
	if addr := w.LocalAddr(); addr != nil {
		if strings.HasPrefix(addr.Network(), "tcp") {
			return proto.Network_TCP
		}
		return proto.Network_UDP
	}
	if addr := w.RemoteAddr(); addr != nil && strings.HasPrefix(addr.Network(), "tcp") {
		return proto.Network_TCP
	}
	return proto.Network_UDP
}

func (s *Server) writeErrorResponse(w dns.ResponseWriter, query *dns.Msg, rcode int, cause error) {
	if cause != nil {
		log.Printf("dns: exchange via rpc failed: %v", cause)
	}
	if err := w.WriteMsg(dnswire.ErrorResponse(query, rcode)); err != nil {
		log.Printf("dns: write response failed: %v", err)
	}
}

func listenUDPAndTCP(addr string) (net.Listener, net.PacketConn, string, error) {
	host, port, splitErr := net.SplitHostPort(addr)
	attempts := 1
	if splitErr == nil && port == "0" {
		attempts = 8
	}

	var lastErr error
	for range attempts {
		tcpListener, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, nil, "", err
		}
		udpAddr := addr
		if splitErr == nil && port == "0" {
			if _, boundPort, err := net.SplitHostPort(tcpListener.Addr().String()); err == nil {
				udpAddr = net.JoinHostPort(host, boundPort)
			}
		}
		udpConn, err := net.ListenPacket("udp", udpAddr)
		if err == nil {
			return tcpListener, udpConn, udpAddr, nil
		}
		_ = tcpListener.Close()
		lastErr = err
	}
	return nil, nil, "", lastErr
}

// boundedListener puts a deadline on every write of the connections it accepts.
type boundedListener struct {
	net.Listener
	writeTimeout time.Duration
}

func (l boundedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &boundedConn{Conn: conn, writeTimeout: l.writeTimeout}, nil
}

type boundedConn struct {
	net.Conn
	writeTimeout time.Duration
}

func (c *boundedConn) Write(p []byte) (int, error) {
	_ = c.SetWriteDeadline(time.Now().Add(c.writeTimeout))
	n, err := c.Conn.Write(p)
	if err != nil {
		// A partial reply leaves the stream unframed. Closing it also stops the
		// server from working through queries the client already sent.
		_ = c.Close()
	}
	return n, err
}

// BoundListeners holds the pre-bound TCP and UDP sockets for a DNS Server.
type BoundListeners struct {
	tcp       net.Listener
	udp       net.PacketConn
	boundAddr string
}

// Close releases both sockets if Serve was never called.
func (b *BoundListeners) Close() error {
	if b == nil {
		return nil
	}
	var errs []error
	if b.udp != nil {
		errs = append(errs, b.udp.Close())
	}
	if b.tcp != nil {
		errs = append(errs, b.tcp.Close())
	}
	return errors.Join(errs...)
}

// Listen binds the DNS server's TCP and UDP sockets without entering Serve.
// Callers use Listen followed by Serve when startup readiness must wait until
// every listener socket is bound.
func (s *Server) Listen() (*BoundListeners, error) {
	addr := s.addr
	if addr == "" {
		addr = ":domain"
	}
	tcpListener, udpConn, boundAddr, err := listenUDPAndTCP(addr)
	if err != nil {
		return nil, err
	}
	return &BoundListeners{tcp: tcpListener, udp: udpConn, boundAddr: boundAddr}, nil
}

// Start serves until ctx ends, Close is called, or a listener fails. Both
// sockets are released when it returns.
func (s *Server) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	bound, err := s.Listen()
	if err != nil {
		return err
	}
	return s.Serve(ctx, bound)
}

// Serve serves DNS traffic on pre-bound TCP and UDP sockets until ctx ends,
// Close is called, or a listener fails. Both sockets are released when Serve
// returns.
func (s *Server) Serve(ctx context.Context, bound *BoundListeners) error {
	if bound == nil || bound.tcp == nil || bound.udp == nil {
		return errors.New("dns: nil bound listeners")
	}
	if err := ctx.Err(); err != nil {
		_ = bound.Close()
		return err
	}

	// Register before serving, so Close reaches this call however early it runs.
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan struct{})
	s.mu.Lock()
	if s.done != nil {
		s.mu.Unlock()
		_ = bound.Close()
		return errors.New("dns: server already started")
	}
	s.stop, s.done, s.stopErr = stop, done, nil
	s.mu.Unlock()
	var stopErr error
	defer func() {
		s.mu.Lock()
		s.stop, s.done, s.stopErr = nil, nil, stopErr
		s.mu.Unlock()
		close(done)
	}()

	tcpListener, udpConn, boundAddr := bound.tcp, bound.udp, bound.boundAddr
	// The servers close their own sockets; this covers one that never started.
	defer func() {
		_ = udpConn.Close()
		_ = tcpListener.Close()
	}()

	udpStarted := make(chan struct{})
	tcpStarted := make(chan struct{})
	udpSrv := &dns.Server{
		Addr:              boundAddr,
		PacketConn:        udpConn,
		Handler:           s,
		NotifyStartedFunc: func() { close(udpStarted) },
	}
	tcpSrv := &dns.Server{
		Addr: boundAddr,
		Listener: boundedListener{
			Listener:     netutil.LimitListener(tcpListener, max(1, s.maxTCPConns)),
			writeTimeout: s.tcpWriteTimeout,
		},
		Handler:           s,
		NotifyStartedFunc: func() { close(tcpStarted) },
	}

	log.Printf("dns: listening at %s (udp, tcp)", boundAddr)

	udpErr := make(chan error, 1)
	tcpErr := make(chan error, 1)
	go func() { udpErr <- udpSrv.ActivateAndServe() }()
	go func() { tcpErr <- tcpSrv.ActivateAndServe() }()

	// Wait until each server has entered its serve loop or failed, because
	// ShutdownContext does nothing to a server that has not started yet.
	var running []*dns.Server
	var serveErr error
	select {
	case <-udpStarted:
		running = append(running, udpSrv)
	case serveErr = <-udpErr:
	}
	select {
	case <-tcpStarted:
		running = append(running, tcpSrv)
	case err := <-tcpErr:
		serveErr = errors.Join(serveErr, err)
	}

	if len(running) == 2 {
		select {
		case serveErr = <-udpErr:
		case serveErr = <-tcpErr:
		case <-runCtx.Done():
		}
	}

	stopErr = shutdownServers(running)
	if stopErr != nil {
		log.Printf("dns: shutdown: %v", stopErr)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return serveErr
}

// shutdownServers stops servers together, sharing one deadline.
func shutdownServers(servers []*dns.Server) error {
	log.Println("dns: shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), DefaultShutdownTimeout)
	defer cancel()

	errs := make([]error, len(servers))
	var wg sync.WaitGroup
	for i, srv := range servers {
		wg.Go(func() { errs[i] = srv.ShutdownContext(ctx) })
	}
	wg.Wait()
	return errors.Join(errs...)
}

// Close stops a running Start and waits until it has released its sockets.
// It does nothing when the server is not running.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	stop, done := s.stop, s.done
	s.mu.Unlock()
	if done == nil {
		return nil
	}
	stop()
	<-done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopErr
}
