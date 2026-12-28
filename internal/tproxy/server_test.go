package tproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/sniff"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

func newTestServer(t *testing.T, ctx context.Context, cfg *Config) *Server {
	t.Helper()
	s, err := New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type echoTransport struct {
	name       string
	target     string
	closeCount atomic.Int32
}

func (t *echoTransport) String() string {
	if t.name != "" {
		return t.name
	}
	return "test"
}

func (t *echoTransport) Proxy(_ context.Context, addr string, localAddr chan<- string, dst io.Writer, src io.Reader) error {
	defer close(localAddr)
	t.target = addr
	localAddr <- "127.0.0.1:1"

	payload := make([]byte, 4)
	if _, err := io.ReadFull(src, payload); err != nil {
		return err
	}
	_, err := dst.Write(bytes.ToUpper(payload))
	return err
}

func (t *echoTransport) Dial(_, _ string) (net.Conn, error) {
	return nil, errors.New("not used")
}

func (t *echoTransport) Close() error {
	t.closeCount.Add(1)
	return nil
}

func TestServeConnRoutesOriginalDestination(t *testing.T) {
	serverSide, clientSide := net.Pipe()
	defer func() { _ = clientSide.Close() }()
	_ = clientSide.SetDeadline(time.Now().Add(3 * time.Second))

	dst := &net.TCPAddr{IP: net.ParseIP("2001:db8::10"), Port: 443}
	tr := new(echoTransport)
	var routeKey string

	s := newTestServer(t, context.Background(), nil)
	s.resolveDestination = func(net.Conn) (*net.TCPAddr, error) {
		return dst, nil
	}
	s.resolveRoute = func(host string) (transport.Transport, error) {
		routeKey = host
		return tr, nil
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.ServeConn(serverSide)
	}()

	if _, err := clientSide.Write([]byte("ping")); err != nil {
		t.Fatalf("write client payload: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(clientSide, reply); err != nil {
		t.Fatalf("read proxy reply: %v", err)
	}
	if got, want := string(reply), "PING"; got != want {
		t.Fatalf("reply = %q, want %q", got, want)
	}

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServeConn() error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeConn() did not return")
	}

	if got, want := routeKey, "2001:db8::10"; got != want {
		t.Fatalf("route key = %q, want %q", got, want)
	}
	if got, want := tr.target, "[2001:db8::10]:443"; got != want {
		t.Fatalf("proxy target = %q, want %q", got, want)
	}
	if got := tr.closeCount.Load(); got != 1 {
		t.Fatalf("transport Close count = %d, want 1", got)
	}
}

func TestServeConnRejectsLoopToListener(t *testing.T) {
	serverSide, clientSide := net.Pipe()
	defer func() { _ = clientSide.Close() }()

	s := newTestServer(t, context.Background(), nil)
	s.tcpListenAddr = netip.MustParseAddrPort("127.0.0.1:12346")
	s.resolveDestination = func(net.Conn) (*net.TCPAddr, error) {
		return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12346}, nil
	}

	if err := s.ServeConn(serverSide); !errors.Is(err, ErrTPROXYLoop) {
		t.Fatalf("ServeConn() error = %v, want ErrTPROXYLoop", err)
	}
}

func TestServeConnWildcardLoopAllowsRemoteSamePort(t *testing.T) {
	s := newTestServer(t, context.Background(), nil)
	s.tcpListenAddr = netip.MustParseAddrPort("0.0.0.0:12346")

	if !s.isTCPListenerEndpoint(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12346}) {
		t.Fatal("expected loopback on listener port to be flagged as loop")
	}
	if s.isTCPListenerEndpoint(&net.TCPAddr{IP: net.IPv4(198, 51, 100, 9), Port: 12346}) {
		t.Fatal("remote IP sharing listener port must not be flagged as loop")
	}
}

func TestServeConnSniffsTLSAndRecordsFlow(t *testing.T) {
	hello := sniff.BuildClientHello("tproxy-sniff.example")
	received := make(chan []byte, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, len(hello))
		if _, readErr := io.ReadFull(c, buf); readErr != nil {
			return
		}
		received <- buf
	}()

	if err := router.SetRoutes(router.Routes{{
		MatchType:   router.TypeExact,
		Sources:     []string{"tproxy-sniff.example"},
		Destination: router.EgressDirect,
	}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = router.SetRoutes(router.Routes{{
			MatchType:   router.TypeDefault,
			Destination: router.EgressDirect,
		}})
	})

	tracker := transport.NewTracker(64, 64)
	prevTracker := transport.SetTracker(tracker)
	t.Cleanup(func() { transport.SetTracker(prevTracker) })

	dst := ln.Addr().(*net.TCPAddr)
	s := newTestServer(t, context.Background(), nil)
	s.resolveDestination = func(net.Conn) (*net.TCPAddr, error) {
		return dst, nil
	}

	serverSide, clientSide := net.Pipe()
	defer func() { _ = clientSide.Close() }()
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.ServeConn(serverSide)
	}()
	go func() {
		_, _ = clientSide.Write(hello)
		_ = clientSide.Close()
	}()

	select {
	case got := <-received:
		if !bytes.Equal(got, hello) {
			t.Fatalf("origin received %d bytes, want ClientHello", len(got))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("origin did not receive replayed ClientHello")
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServeConn() error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeConn() did not return")
	}

	snap := tracker.Snapshot(transport.FlowFilter{Inbound: transport.InboundTPROXY})
	if len(snap.Closed) != 1 {
		t.Fatalf("tracked closed flows = %d, want 1", len(snap.Closed))
	}
	rec := snap.Closed[0]
	if rec.Inbound != transport.InboundTPROXY || rec.Network != "tcp" || rec.SniffedHost != "tproxy-sniff.example" {
		t.Fatalf("unexpected flow record: %+v", rec)
	}
}

// --- UDP unit tests (platform-independent using mock reply sockets & transports) ---

type mockPacketConn struct {
	peer   net.Addr
	inCh   chan []byte
	outCh  chan []byte
	closed atomic.Bool
	done   chan struct{}
}

func newMockPacketConn(peer net.Addr) *mockPacketConn {
	return &mockPacketConn{
		peer:  peer,
		inCh:  make(chan []byte, 16),
		outCh: make(chan []byte, 16),
		done:  make(chan struct{}),
	}
}

func (c *mockPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.done:
		return 0, nil, net.ErrClosed
	case data := <-c.inCh:
		n := copy(p, data)
		return n, c.peer, nil
	}
}

func (c *mockPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	cp := append([]byte(nil), p...)
	select {
	case <-c.done:
		return 0, net.ErrClosed
	case c.outCh <- cp:
		return len(p), nil
	}
}

func (c *mockPacketConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		close(c.done)
	}
	return nil
}

func (c *mockPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *mockPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *mockPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *mockPacketConn) SetWriteDeadline(time.Time) error { return nil }

type mockMultiPacketConn struct {
	mu     sync.Mutex
	closed bool
	done   chan struct{}
	writes chan udpNATOutbound
	reads  chan struct {
		payload []byte
		peer    netip.AddrPort
	}
}

func newMockMultiPacketConn() *mockMultiPacketConn {
	return &mockMultiPacketConn{
		done:   make(chan struct{}),
		writes: make(chan udpNATOutbound, 32),
		reads: make(chan struct {
			payload []byte
			peer    netip.AddrPort
		}, 32),
	}
}

func (c *mockMultiPacketConn) ReadPacketFrom() ([]byte, netip.AddrPort, error) {
	select {
	case <-c.done:
		return nil, netip.AddrPort{}, net.ErrClosed
	case item := <-c.reads:
		return item.payload, item.peer, nil
	}
}

func (c *mockMultiPacketConn) WritePacketTo(payload []byte, dst transport.PacketTarget) error {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	c.writes <- udpNATOutbound{payload: append([]byte(nil), payload...), target: dst}
	return nil
}

func (c *mockMultiPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *mockMultiPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *mockMultiPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *mockMultiPacketConn) SetWriteDeadline(time.Time) error { return nil }
func (c *mockMultiPacketConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		close(c.done)
	}
	return nil
}

type mockNATTransport struct {
	name      string
	dialCount atomic.Int32
	conn      *mockMultiPacketConn
	dialErr   error
	legacy    *mockPacketConn
}

func (t *mockNATTransport) String() string { return t.name }
func (t *mockNATTransport) Proxy(context.Context, string, chan<- string, io.Writer, io.Reader) error {
	return errors.New("not used")
}
func (t *mockNATTransport) Dial(string, string) (net.Conn, error) { return nil, errors.New("not used") }
func (t *mockNATTransport) Close() error                          { return nil }

func (t *mockNATTransport) DialPacketSession(context.Context, string, transport.PacketFiltering) (transport.MultiPacketConn, error) {
	t.dialCount.Add(1)
	if t.dialErr != nil {
		return nil, t.dialErr
	}
	return t.conn, nil
}

func (t *mockNATTransport) DialPacket(_, addr string) (net.PacketConn, error) {
	if t.legacy != nil {
		return t.legacy, nil
	}
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, err
	}
	return newMockPacketConn(net.UDPAddrFromAddrPort(ap)), nil
}

// mockReplyPair lets tests inspect replies written to a spoofed-source reply
// socket AND inject subsequent client packets arriving directly on that
// connected socket (simulating Linux xt_TPROXY established lookup).
type mockReplyRecord struct {
	localPeer    netip.AddrPort
	remoteClient netip.AddrPort
	clientEnd    net.Conn
}

func TestUDP_EIMFullConeAndConnectedReplyFeedback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newTestServer(t, ctx, &Config{
		UDPMapping:     UDPMappingEIM,
		UDPFiltering:   UDPFilteringEIF,
		UDPIdleTimeout: 5 * time.Second,
	})

	multi := newMockMultiPacketConn()
	tr := &mockNATTransport{name: "proxy", conn: multi}
	s.resolveRoute = func(string) (transport.Transport, error) {
		return tr, nil
	}

	var (
		mu      sync.Mutex
		replies = make(map[netip.AddrPort]mockReplyRecord)
		dialed  = make(chan netip.AddrPort, 8)
	)
	s.dialReply = func(localPeer, remoteClient netip.AddrPort) (net.Conn, error) {
		serverEnd, clientEnd := net.Pipe()
		mu.Lock()
		replies[localPeer] = mockReplyRecord{localPeer: localPeer, remoteClient: remoteClient, clientEnd: clientEnd}
		mu.Unlock()
		dialed <- localPeer
		return serverEnd, nil
	}

	client := netip.MustParseAddrPort("192.0.2.10:50000")
	dst1 := netip.MustParseAddrPort("198.51.100.1:53")
	dst2 := netip.MustParseAddrPort("198.51.100.2:443")

	// Send to two different destinations from the same client port: EIM must
	// reuse a single outbound MultiPacketConn session.
	s.handleUDPDatagram(client, dst1, []byte("hello-1"))
	s.handleUDPDatagram(client, dst2, []byte("hello-2"))

	got1 := <-multi.writes
	got2 := <-multi.writes
	if got1.target.Addr != dst1 || string(got1.payload) != "hello-1" {
		t.Fatalf("first outbound = %+v, want %s hello-1", got1, dst1)
	}
	if got2.target.Addr != dst2 || string(got2.payload) != "hello-2" {
		t.Fatalf("second outbound = %+v, want %s hello-2", got2, dst2)
	}
	if got := tr.dialCount.Load(); got != 1 {
		t.Fatalf("EIM DialPacketSession count = %d, want 1", got)
	}

	// Simulate Full Cone reply from an unsolicited third peer dst3!
	dst3 := netip.MustParseAddrPort("198.51.100.3:9999")
	multi.reads <- struct {
		payload []byte
		peer    netip.AddrPort
	}{payload: []byte("unsolicited-eif"), peer: dst3}

	select {
	case peer := <-dialed:
		if peer != dst3 {
			t.Fatalf("dialed reply peer = %s, want %s", peer, dst3)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reply socket for unsolicited EIF peer was not dialed")
	}

	mu.Lock()
	rec := replies[dst3]
	mu.Unlock()
	if rec.remoteClient != client {
		t.Fatalf("reply remoteClient = %s, want %s", rec.remoteClient, client)
	}
	buf := make([]byte, 64)
	_ = rec.clientEnd.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := rec.clientEnd.Read(buf)
	if err != nil {
		t.Fatalf("read EIF reply: %v", err)
	}
	if got := string(buf[:n]); got != "unsolicited-eif" {
		t.Fatalf("EIF reply payload = %q, want unsolicited-eif", got)
	}

	// Simulate Linux xt_TPROXY established lookup delivering the client's next
	// packet directly onto the connected reply socket for dst3.
	if _, err := rec.clientEnd.Write([]byte("client-via-reply-sock")); err != nil {
		t.Fatalf("write via connected reply socket: %v", err)
	}
	select {
	case got3 := <-multi.writes:
		if got3.target.Addr != dst3 || string(got3.payload) != "client-via-reply-sock" {
			t.Fatalf("outbound from reply socket = %+v, want %s client-via-reply-sock", got3, dst3)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("packet delivered on connected reply socket was not forwarded")
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func TestUDP_QUICSNISniffingAndFlowPinning(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newTestServer(t, ctx, &Config{
		UDPMapping:     UDPMappingEIM,
		UDPIdleTimeout: 5 * time.Second,
	})

	multi := newMockMultiPacketConn()
	tr := &mockNATTransport{name: "proxy-quic", conn: multi}
	var (
		mu        sync.Mutex
		routeKeys []string
	)
	s.resolveRoute = func(key string) (transport.Transport, error) {
		mu.Lock()
		routeKeys = append(routeKeys, key)
		mu.Unlock()
		return tr, nil
	}

	quicInitial, err := sniff.BuildQUICInitial("quic.tproxy.example", sniff.QUICVersion1)
	if err != nil {
		t.Fatal(err)
	}

	client := netip.MustParseAddrPort("192.0.2.20:51000")
	dst := netip.MustParseAddrPort("198.51.100.44:443")

	// First datagram carries QUIC Initial SNI -> routed by domain name.
	s.handleUDPDatagram(client, dst, quicInitial)
	// Second datagram is a short-header packet without SNI -> pinned to the
	// same egress without re-routing by IP.
	s.handleUDPDatagram(client, dst, []byte("short-header-packet"))

	<-multi.writes
	<-multi.writes

	mu.Lock()
	keys := append([]string(nil), routeKeys...)
	mu.Unlock()
	if len(keys) != 1 || keys[0] != "quic.tproxy.example" {
		t.Fatalf("route keys = %v, want single pinned lookup [quic.tproxy.example]", keys)
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func TestUDP_LegacyFallbackWhenPacketSessionUnsupported(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newTestServer(t, ctx, &Config{
		UDPMapping:     UDPMappingEIM,
		UDPIdleTimeout: 5 * time.Second,
	})

	dst := netip.MustParseAddrPort("198.51.100.55:53")
	legacyConn := newMockPacketConn(net.UDPAddrFromAddrPort(dst))
	tr := &mockNATTransport{
		name:    "legacy-rpc",
		dialErr: transport.ErrPacketSessionUnsupported,
		legacy:  legacyConn,
	}
	s.resolveRoute = func(string) (transport.Transport, error) {
		return tr, nil
	}

	serverEnd, clientEnd := net.Pipe()
	defer func() { _ = clientEnd.Close() }()
	s.dialReply = func(netip.AddrPort, netip.AddrPort) (net.Conn, error) {
		return serverEnd, nil
	}

	client := netip.MustParseAddrPort("192.0.2.30:52000")
	s.handleUDPDatagram(client, dst, []byte("dns-query"))

	// Outbound legacy PacketConn should receive the drained first datagram.
	select {
	case got := <-legacyConn.outCh:
		if string(got) != "dns-query" {
			t.Fatalf("legacy outbound = %q, want dns-query", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("legacy fallback did not forward queued datagram")
	}

	// Send reply back through legacy PacketConn -> should reach transparent reply socket.
	legacyConn.inCh <- []byte("dns-reply")
	buf := make([]byte, 64)
	_ = clientEnd.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := clientEnd.Read(buf)
	if err != nil {
		t.Fatalf("read legacy fallback reply: %v", err)
	}
	if got := string(buf[:n]); got != "dns-reply" {
		t.Fatalf("legacy fallback reply = %q, want dns-reply", got)
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func TestUDP_LRUEvictionAtMaxUDPSessions(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newTestServer(t, ctx, &Config{
		UDPMapping:     UDPMappingAPD,
		MaxUDPSessions: 2,
		UDPIdleTimeout: 5 * time.Second,
	})

	var (
		mu    sync.Mutex
		conns []*mockPacketConn
	)
	s.resolveRoute = func(string) (transport.Transport, error) {
		mu.Lock()
		pc := newMockPacketConn(&net.UDPAddr{})
		conns = append(conns, pc)
		mu.Unlock()
		return &mockNATTransport{name: "apd", legacy: pc}, nil
	}

	dst := netip.MustParseAddrPort("198.51.100.80:8000")
	c1 := netip.MustParseAddrPort("192.0.2.1:1001")
	c2 := netip.MustParseAddrPort("192.0.2.1:1002")
	c3 := netip.MustParseAddrPort("192.0.2.1:1003")

	s.handleUDPDatagram(c1, dst, []byte("one"))
	s.handleUDPDatagram(c2, dst, []byte("two"))
	// Touch c1 so c2 becomes the LRU victim.
	s.handleUDPDatagram(c1, dst, []byte("one-again"))
	s.handleUDPDatagram(c3, dst, []byte("three"))

	s.udp.mu.Lock()
	activeCount := len(s.udp.tupleSessions)
	_, hasC1 := s.udp.tupleSessions[udpFlowKey{client: c1, dst: dst}]
	_, hasC2 := s.udp.tupleSessions[udpFlowKey{client: c2, dst: dst}]
	_, hasC3 := s.udp.tupleSessions[udpFlowKey{client: c3, dst: dst}]
	s.udp.mu.Unlock()

	if activeCount != 2 || !hasC1 || hasC2 || !hasC3 {
		t.Fatalf("after LRU eviction: count=%d hasC1=%v hasC2=%v hasC3=%v, want count=2 c1=true c2=false c3=true",
			activeCount, hasC1, hasC2, hasC3)
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}
