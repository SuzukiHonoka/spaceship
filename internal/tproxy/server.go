package tproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/sniff"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/utils"
	"golang.org/x/sync/semaphore"
)

type destinationResolver func(net.Conn) (*net.TCPAddr, error)
type routeResolver func(string) (transport.Transport, error)
type replyDialer func(localPeer, remoteClient netip.AddrPort) (net.Conn, error)

// Server accepts TCP and UDP traffic redirected by Linux netfilter TPROXY
// (IP_TRANSPARENT / IP_RECVORIGDSTADDR) and proxies it through Spaceship's
// routing table and egress transports.
type Server struct {
	parentCtx context.Context
	ctx       context.Context
	cancel    context.CancelFunc
	cfg       Config

	resolveDestination destinationResolver
	resolveRoute       routeResolver
	dialReply          replyDialer
	verifyLowPort      func() error
	now                func() time.Time
	warnInterval       time.Duration

	mu            sync.Mutex
	tcpListener   net.Listener
	tcpListenAddr netip.AddrPort
	udpConn       *net.UDPConn
	udpListenAddr netip.AddrPort
	conns         map[net.Conn]struct{}
	closed        bool
	handlers      sync.WaitGroup
	slots         *semaphore.Weighted

	activeTCP          atomic.Int64
	tcpLimitReached    atomic.Uint64
	tcpLimitWarn       warnGate
	activeUDP          atomic.Int64
	udpSessionsEvicted atomic.Uint64
	udpEvictWarn       warnGate

	udp *udpManager

	closeOnce sync.Once
	closeDone chan struct{}
	closeErr  error
}

// New creates a transparent TPROXY server bound to ctx's lifetime.
func New(ctx context.Context, cfg *Config) (*Server, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var raw Config
	if cfg != nil {
		raw = *cfg
	}
	normalized, err := NormalizeConfig(raw)
	if err != nil {
		return nil, err
	}
	// #nosec G118 -- cancel is retained by Server and invoked by Close.
	serverCtx, cancel := context.WithCancel(ctx)
	s := &Server{
		parentCtx:          ctx,
		ctx:                serverCtx,
		cancel:             cancel,
		cfg:                normalized,
		resolveDestination: localDestination,
		dialReply:          dialTransparentUDP,
		verifyLowPort:      VerifyLowPortBind,
		conns:              make(map[net.Conn]struct{}),
		slots:              semaphore.NewWeighted(int64(normalized.MaxConnections)),
		closeDone:          make(chan struct{}),
	}
	s.udp = newUDPManager(s)
	return s, nil
}

// Listen binds the configured TCP and/or UDP TPROXY sockets on addr without
// starting the serve loops. Callers such as Launcher use Listen followed by
// Serve so startup readiness notifications wait until all sockets are bound.
func (s *Server) Listen(addr string) (net.Listener, *net.UDPConn, error) {
	if !Supported() {
		return nil, nil, ErrUnsupported
	}

	var (
		tcpLn   net.Listener
		udpConn *net.UDPConn
		err     error
	)

	udpAddr := addr
	if s.cfg.Network.tcpEnabled() {
		tcpLn, err = listenTCP(s.ctx, addr)
		if err != nil {
			return nil, nil, err
		}
		// If the caller asked for an ephemeral port (:0) in dual-protocol mode,
		// bind UDP to the same port so one TPROXY rule set can target both.
		if host, portStr, splitErr := net.SplitHostPort(addr); splitErr == nil && portStr == "0" {
			if tcpAddr, ok := tcpLn.Addr().(*net.TCPAddr); ok && tcpAddr.Port > 0 {
				udpAddr = net.JoinHostPort(host, strconv.Itoa(tcpAddr.Port))
			}
		}
	}

	if s.cfg.Network.udpEnabled() {
		udpConn, err = listenUDP(s.ctx, udpAddr)
		if err != nil {
			if tcpLn != nil {
				_ = tcpLn.Close()
			}
			return nil, nil, err
		}
	}

	return tcpLn, udpConn, nil
}

// ListenAndServe binds the configured TCP and/or UDP TPROXY sockets on addr
// and serves until ctx is canceled, Close is called, or a fatal listener error
// occurs.
func (s *Server) ListenAndServe(addr string) error {
	tcpLn, udpConn, err := s.Listen(addr)
	if err != nil {
		return err
	}
	return s.serve(tcpLn, udpConn)
}

// Serve accepts TPROXY traffic on already-bound listeners. Either listener may
// be nil when serving only one protocol.
func (s *Server) Serve(tcpLn net.Listener, udpConn *net.UDPConn) error {
	if !Supported() {
		return ErrUnsupported
	}
	return s.serve(tcpLn, udpConn)
}

func (s *Server) serve(tcpLn net.Listener, udpConn *net.UDPConn) error {
	if tcpLn == nil && udpConn == nil {
		return errors.New("tproxy: at least one TCP or UDP listener is required")
	}
	if err := s.attachListeners(tcpLn, udpConn); err != nil {
		if tcpLn != nil {
			_ = tcpLn.Close()
		}
		if udpConn != nil {
			_ = udpConn.Close()
		}
		return err
	}

	switch {
	case tcpLn != nil && udpConn != nil:
		log.Printf("tproxy: listening at tcp %s and udp %s", tcpLn.Addr(), udpConn.LocalAddr())
	case tcpLn != nil:
		log.Printf("tproxy: listening at tcp %s", tcpLn.Addr())
	case udpConn != nil:
		log.Printf("tproxy: listening at udp %s", udpConn.LocalAddr())
	}
	if udpConn != nil {
		s.checkLowPortBind()
	}
	activeServer.Store(s)
	defer activeServer.CompareAndSwap(s, nil)

	watchDone := make(chan struct{})
	go func() {
		select {
		case <-s.ctx.Done():
			_ = s.Close()
		case <-watchDone:
		}
	}()

	var (
		loopWG sync.WaitGroup
		errMu  sync.Mutex
		first  error
	)
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if first == nil {
			first = err
		}
		errMu.Unlock()
		_ = s.Close()
	}

	if tcpLn != nil {
		loopWG.Go(func() {
			if err := s.acceptLoop(tcpLn); err != nil {
				recordErr(err)
			}
		})
	}
	if udpConn != nil {
		loopWG.Go(func() {
			if err := s.udpReadLoop(udpConn); err != nil {
				recordErr(err)
			}
		})
	}

	loopWG.Wait()
	close(watchDone)
	_ = s.Close()

	err := first
	if errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
		if ctxErr := s.parentCtx.Err(); ctxErr != nil {
			return ctxErr
		}
		return nil
	}
	return err
}

func (s *Server) attachListeners(tcpLn net.Listener, udpConn *net.UDPConn) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return net.ErrClosed
	}
	if s.tcpListener != nil || s.udpConn != nil {
		return errors.New("tproxy: server is already listening")
	}
	s.tcpListener = tcpLn
	if tcpLn != nil {
		if ap, ok := addrToAddrPort(tcpLn.Addr()); ok {
			s.tcpListenAddr = ap
		}
	}
	s.udpConn = udpConn
	if udpConn != nil {
		if ap, ok := addrToAddrPort(udpConn.LocalAddr()); ok {
			s.udpListenAddr = ap
		}
	}
	return nil
}

func (s *Server) checkLowPortBind() {
	if s.verifyLowPort == nil {
		return
	}
	if err := s.verifyLowPort(); err != nil {
		log.Printf(
			"tproxy: WARNING %v; UDP replies from privileged remote ports (such as QUIC/443, DNS/53, NTP/123) "+
				"will fail until CAP_NET_BIND_SERVICE is granted or net.ipv4.ip_unprivileged_port_start is lowered",
			err,
		)
	}
}

func (s *Server) acceptLoop(listener net.Listener) error {
	var delay time.Duration
	for {
		if !s.slots.TryAcquire(1) {
			s.noteTCPLimitReached()
			if err := s.slots.Acquire(s.ctx, 1); err != nil {
				return err
			}
		}

		conn, err := listener.Accept()
		if err != nil {
			s.slots.Release(1)
			if isTemporaryNetError(err) {
				if delay == 0 {
					delay = 5 * time.Millisecond
				} else {
					delay *= 2
				}
				if delay > time.Second {
					delay = time.Second
				}
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
					continue
				case <-s.ctx.Done():
					if !timer.Stop() {
						<-timer.C
					}
					return s.ctx.Err()
				}
			}
			return err
		}
		delay = 0

		if !s.registerConn(conn) {
			_ = conn.Close()
			s.slots.Release(1)
			return net.ErrClosed
		}
		go func() {
			defer s.finishConn(conn)
			if err := s.ServeConn(conn); err != nil &&
				!errors.Is(err, context.Canceled) &&
				!errors.Is(err, io.EOF) &&
				!errors.Is(err, net.ErrClosed) {
				log.Printf("tproxy: tcp: %v", err)
			}
		}()
	}
}

func isTemporaryNetError(err error) bool {
	var netErr net.Error
	if !errors.As(err, &netErr) {
		return false
	}
	//lint:ignore SA1019 net.Listener still has no portable replacement for transient Accept errors.
	return netErr.Timeout() || netErr.Temporary() //nolint:staticcheck // Matches net/http.Server's Accept retry policy.
}

func (s *Server) registerConn(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return false
	}
	s.conns[conn] = struct{}{}
	s.activeTCP.Add(1)
	s.handlers.Add(1)
	return true
}

func (s *Server) finishConn(conn net.Conn) {
	s.mu.Lock()
	delete(s.conns, conn)
	s.mu.Unlock()
	s.activeTCP.Add(-1)
	s.slots.Release(1)
	s.handlers.Done()
}

// localDestination returns the accepted TCP socket's local endpoint, which for
// Linux TPROXY is the client's unmodified original destination. IPv4-mapped
// IPv6 addresses from dual-stack listeners are normalized to IPv4.
func localDestination(conn net.Conn) (*net.TCPAddr, error) {
	local, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok || local == nil {
		return nil, errors.New("connection is not TCP")
	}
	return normalizeTCPAddr(local), nil
}

func normalizeTCPAddr(addr *net.TCPAddr) *net.TCPAddr {
	if addr == nil {
		return nil
	}
	if ip4 := addr.IP.To4(); ip4 != nil {
		return &net.TCPAddr{IP: ip4, Port: addr.Port}
	}
	cp := make(net.IP, len(addr.IP))
	copy(cp, addr.IP)
	return &net.TCPAddr{IP: cp, Port: addr.Port, Zone: addr.Zone}
}

// ServeConn proxies one TPROXY-accepted TCP connection.
func (s *Server) ServeConn(conn net.Conn) error {
	if conn == nil {
		return errors.New("tproxy: nil connection")
	}
	rawConn := conn
	client := utils.OnceNetConn(conn)
	defer utils.Close(client)

	dst, err := s.resolveDestination(rawConn)
	if err != nil {
		return fmt.Errorf("get original destination: %w", err)
	}
	dst = normalizeTCPAddr(dst)
	if err := validateTCPDestination(dst); err != nil {
		return err
	}
	if s.isTCPListenerEndpoint(dst) {
		return fmt.Errorf("%w: %s", ErrTPROXYLoop, dst)
	}

	ctx, flow := s.ctx, (*transport.Flow)(nil)
	if transport.CurrentTracker() != nil {
		ctx, flow = transport.StartFlow(s.ctx, transport.FlowMeta{
			Inbound: transport.InboundTPROXY,
			Network: "tcp",
			Source:  remoteString(rawConn),
			Target:  dst.String(),
		}, client)
	}
	defer flow.Finish()

	host := dst.IP.String()
	name := ""
	src := io.Reader(client)
	if router.IPNeedsSniff(host) {
		var proto string
		name, proto, src = sniff.PeekProto(client, sniff.Timeout, flow != nil)
		flow.SetSniffed(name, proto)
	}
	route, err := s.lookupRoute(host, name)
	if err != nil {
		return fmt.Errorf("route %s: %w", host, err)
	}
	defer utils.Close(route)
	router.NoteFlowRoute(flow, host, name, route.String())

	targetHost := router.DialHost(route, host, name)
	target := net.JoinHostPort(targetHost, strconv.Itoa(dst.Port))
	if name != "" && targetHost != host {
		log.Printf("tproxy: tcp %s -> %s name %q dial %s -> %s", rawConn.RemoteAddr(), dst, name, targetHost, route) // #nosec G706 -- name is a validated hostname, %q quotes it
	} else if name != "" {
		log.Printf("tproxy: tcp %s -> %s name %q -> %s", rawConn.RemoteAddr(), target, name, route) // #nosec G706 -- name is a validated hostname, %q quotes it
	} else {
		log.Printf("tproxy: tcp %s -> %s -> %s", rawConn.RemoteAddr(), target, route)
	}

	localAddr := make(chan string, 1)
	if err := route.Proxy(ctx, target, localAddr, client, src); err != nil &&
		!errors.Is(err, context.Canceled) &&
		!errors.Is(err, io.EOF) {
		return fmt.Errorf("proxy %s: %w", target, err)
	}
	return nil
}

func (s *Server) lookupRoute(ip, name string) (transport.Transport, error) {
	if s.resolveRoute != nil {
		if name != "" {
			return s.resolveRoute(name)
		}
		return s.resolveRoute(ip)
	}
	if name != "" {
		return router.GetRouteObserved(ip, name)
	}
	return router.GetRoute(ip)
}

// lookupPacketRoute is lookupRoute for the UDP read loop, which must not wait
// for an outbound to connect.
func (s *Server) lookupPacketRoute(ip, name string) (transport.Transport, error) {
	if s.resolveRoute != nil {
		return s.lookupRoute(ip, name)
	}
	return router.GetPacketRouteObserved(ip, name)
}

func (s *Server) isTCPListenerEndpoint(dst *net.TCPAddr) bool {
	if dst == nil {
		return false
	}
	s.mu.Lock()
	listenAddr := s.tcpListenAddr
	s.mu.Unlock()
	if !listenAddr.IsValid() {
		return false
	}
	addr, ok := netip.AddrFromSlice(dst.IP)
	if !ok {
		return false
	}
	return matchesListenerEndpoint(netip.AddrPortFrom(addr.Unmap(), uint16(dst.Port)), listenAddr) // #nosec G115 -- validateTCPDestination checks 1..65535
}

func (s *Server) isUDPListenerEndpoint(dst netip.AddrPort) bool {
	if !dst.IsValid() {
		return false
	}
	s.mu.Lock()
	listenAddr := s.udpListenAddr
	s.mu.Unlock()
	if !listenAddr.IsValid() {
		return false
	}
	return matchesListenerEndpoint(netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port()), listenAddr)
}

func matchesListenerEndpoint(dst, listen netip.AddrPort) bool {
	if dst.Port() != listen.Port() {
		return false
	}
	listenIP := listen.Addr().Unmap()
	dstIP := dst.Addr().Unmap()
	if !listenIP.IsUnspecified() {
		return dstIP == listenIP
	}
	// Wildcard listener (0.0.0.0 or ::): only treat packets targeting a local
	// host IP on the listener port as a self-loop, so remote servers that
	// happen to share the same port remain reachable.
	return isLocalInterfaceAddr(dstIP)
}

func isLocalInterfaceAddr(ip netip.Addr) bool {
	if ip.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ifaceIP net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ifaceIP = v.IP
		case *net.IPAddr:
			ifaceIP = v.IP
		}
		if parsed, ok := netip.AddrFromSlice(ifaceIP); ok && parsed.Unmap() == ip {
			return true
		}
	}
	return false
}

func addrToAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	switch v := addr.(type) {
	case *net.TCPAddr:
		if v == nil || v.Port <= 0 || v.Port > 65535 {
			return netip.AddrPort{}, false
		}
		ip, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ip.Unmap(), uint16(v.Port)), true // #nosec G115 -- checked 1..65535
	case *net.UDPAddr:
		if v == nil || v.Port <= 0 || v.Port > 65535 {
			return netip.AddrPort{}, false
		}
		ip, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ip.Unmap(), uint16(v.Port)), true // #nosec G115 -- checked 1..65535
	default:
		return netip.AddrPort{}, false
	}
}

func validateTCPDestination(dst *net.TCPAddr) error {
	if dst == nil || dst.IP == nil || (dst.IP.To4() == nil && dst.IP.To16() == nil) ||
		dst.IP.IsUnspecified() || dst.Port < 1 || dst.Port > 65535 {
		return fmt.Errorf("%w: %v", ErrInvalidOriginalDestination, dst)
	}
	return nil
}

func validateUDPAddrPort(ap netip.AddrPort) error {
	if !ap.IsValid() || ap.Addr().IsUnspecified() || ap.Port() == 0 {
		return fmt.Errorf("%w: %v", ErrInvalidOriginalDestination, ap)
	}
	return nil
}

func remoteString(conn net.Conn) string {
	if addr := conn.RemoteAddr(); addr != nil {
		return addr.String()
	}
	return ""
}

// Close stops accepting TCP and UDP traffic, cancels outbound work, closes all
// active TCP connections and UDP sessions (including transparent reply
// sockets), and waits for every handler goroutine to exit.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		tcpListener := s.tcpListener
		udpConn := s.udpConn
		conns := make([]net.Conn, 0, len(s.conns))
		for conn := range s.conns {
			conns = append(conns, conn)
		}
		s.mu.Unlock()

		log.Println("tproxy: shutting down")
		s.cancel()

		var errs []error
		if tcpListener != nil {
			if err := tcpListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		if udpConn != nil {
			if err := udpConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		for _, conn := range conns {
			_ = conn.Close()
		}
		if s.udp != nil {
			s.udp.closeAll()
		}
		s.handlers.Wait()
		s.closeErr = errors.Join(errs...)
		close(s.closeDone)
	})
	<-s.closeDone
	return s.closeErr
}
