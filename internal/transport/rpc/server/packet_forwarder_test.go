package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/forward"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"github.com/miekg/dns"
	"golang.org/x/net/proxy"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type mockPacketStream struct {
	ctx      context.Context
	recvCh   chan *proto.PacketFrame
	sentCh   chan *proto.PacketFrame
	sendErr  error
	hdrErr   error
	mu       sync.Mutex
	sentList []*proto.PacketFrame
}

func newMockPacketStream(ctx context.Context) *mockPacketStream {
	return &mockPacketStream{
		ctx:    ctx,
		recvCh: make(chan *proto.PacketFrame, 8),
		sentCh: make(chan *proto.PacketFrame, 16),
	}
}

func (m *mockPacketStream) Send(frame *proto.PacketFrame) error {
	if m.sendErr != nil {
		return m.sendErr
	}
	cloned := &proto.PacketFrame{
		Status:  frame.Status,
		Ip:      append([]byte(nil), frame.Ip...),
		Host:    frame.Host,
		Port:    frame.Port,
		Payload: append([]byte(nil), frame.Payload...),
		Init:    frame.Init,
	}
	m.mu.Lock()
	m.sentList = append(m.sentList, cloned)
	m.mu.Unlock()
	select {
	case m.sentCh <- cloned:
		return nil
	case <-m.ctx.Done():
		return m.ctx.Err()
	}
}

func (m *mockPacketStream) Recv() (*proto.PacketFrame, error) {
	select {
	case frame, ok := <-m.recvCh:
		if !ok {
			return nil, io.EOF
		}
		return frame, nil
	case <-m.ctx.Done():
		return nil, m.ctx.Err()
	}
}

func (m *mockPacketStream) SetHeader(metadata.MD) error  { return nil }
func (m *mockPacketStream) SendHeader(metadata.MD) error { return m.hdrErr }
func (m *mockPacketStream) SetTrailer(metadata.MD)       {}
func (m *mockPacketStream) Context() context.Context     { return m.ctx }
func (m *mockPacketStream) SendMsg(any) error            { return nil }
func (m *mockPacketStream) RecvMsg(any) error            { return nil }

type mockContextDialer struct {
	fn func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d mockContextDialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

func (d mockContextDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.fn(ctx, network, addr)
}

var _ proxy.ContextDialer = mockContextDialer{}

func TestPacketForwarderHelpers(t *testing.T) {
	if got, err := normalizePacketFamily(""); err != nil || got != "udp4" {
		t.Fatalf("normalizePacketFamily(\"\") = (%q, %v), want (udp4, nil)", got, err)
	}
	if got, err := normalizePacketFamily("udp6"); err != nil || got != "udp6" {
		t.Fatalf("normalizePacketFamily(\"udp6\") = (%q, %v), want (udp6, nil)", got, err)
	}
	if _, err := normalizePacketFamily("tcp"); err == nil {
		t.Fatal("normalizePacketFamily(\"tcp\") expected error")
	}

	if got, err := protoPacketFiltering(proto.PacketFiltering_PacketFilteringEIF); err != nil || got != transport.PacketFilteringEIF {
		t.Fatalf("protoPacketFiltering(EIF) = (%v, %v)", got, err)
	}
	if got, err := protoPacketFiltering(proto.PacketFiltering_PacketFilteringAD); err != nil || got != transport.PacketFilteringAD {
		t.Fatalf("protoPacketFiltering(AD) = (%v, %v)", got, err)
	}
	if got, err := protoPacketFiltering(proto.PacketFiltering_PacketFilteringAPD); err != nil || got != transport.PacketFilteringAPD {
		t.Fatalf("protoPacketFiltering(APD) = (%v, %v)", got, err)
	}
	if _, err := protoPacketFiltering(proto.PacketFiltering(99)); err == nil {
		t.Fatal("protoPacketFiltering(99) expected error")
	}

	if ip, port := udpAddrParts(nil); ip != nil || port != 0 {
		t.Fatalf("udpAddrParts(nil) = (%v, %d), want (nil, 0)", ip, port)
	}
	if ip, port := udpAddrParts(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80}); ip != nil || port != 0 {
		t.Fatalf("udpAddrParts(TCPAddr) = (%v, %d), want (nil, 0)", ip, port)
	}
	if ip, port := udpAddrParts(&net.UDPAddr{}); ip != nil || port != 0 {
		t.Fatalf("udpAddrParts(empty UDPAddr) = (%v, %d), want (nil, 0)", ip, port)
	}
	ip, port := udpAddrParts(&net.UDPAddr{IP: net.ParseIP("::ffff:192.0.2.1"), Port: 5353})
	if len(ip) != 4 || port != 5353 {
		t.Fatalf("udpAddrParts(v4-mapped) = (%x, %d), want 4-byte IP and port 5353", ip, port)
	}

	if !isFatalSocketError(net.ErrClosed) || !isFatalSocketError(io.EOF) || isFatalSocketError(errors.New("transient")) {
		t.Fatal("isFatalSocketError returned unexpected classification")
	}

	t.Cleanup(transport.EnableIPv6)
	transport.EnableIPv6()
	pf4 := &packetForwarder{family: "udp4"}
	pf6 := &packetForwarder{family: "udp6"}
	if pf4.addrAllowedForFamily(netip.Addr{}) || pf4.addrAllowedForFamily(netip.IPv4Unspecified()) || pf4.addrAllowedForFamily(netip.MustParseAddr("224.0.0.1")) {
		t.Fatal("udp4 allowed invalid/unspecified/multicast addr")
	}
	if pf4.addrAllowedForFamily(netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("udp4 allowed IPv6 addr")
	}
	if !pf4.addrAllowedForFamily(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("udp4 rejected valid IPv4 addr")
	}
	if pf6.addrAllowedForFamily(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("udp6 allowed IPv4 addr")
	}
	if !pf6.addrAllowedForFamily(netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("udp6 rejected valid IPv6 addr")
	}
	transport.DisableIPv6()
	if pf6.addrAllowedForFamily(netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("udp6 allowed IPv6 addr while PreferIPv4 is true")
	}
}

func TestPacketRouteCache(t *testing.T) {
	c := newPacketRouteCache(2)
	if _, ok := c.getRoute("a"); ok {
		t.Fatal("expected cache miss for a")
	}
	c.setRoute("a", packetRouteDirect)
	c.setRoute("b", packetRouteForward)
	c.setRoute("a", packetRouteDeny) // update existing + bump LRU
	if d, ok := c.getRoute("a"); !ok || d != packetRouteDeny {
		t.Fatalf("getRoute(a) = (%v, %v), want (deny, true)", d, ok)
	}
	c.setRoute("c", packetRouteDirect) // evicts "b"
	if _, ok := c.getRoute("b"); ok {
		t.Fatal("expected b to be evicted")
	}
	if d, ok := c.getRoute("c"); !ok || d != packetRouteDirect {
		t.Fatalf("getRoute(c) = (%v, %v), want (direct, true)", d, ok)
	}

	if _, ok := c.getHostIP("h1"); ok {
		t.Fatal("expected host cache miss")
	}
	ip1 := netip.MustParseAddr("1.1.1.1")
	ip2 := netip.MustParseAddr("8.8.8.8")
	ip3 := netip.MustParseAddr("9.9.9.9")
	c.setHostIP("h1", ip1)
	c.setHostIP("h2", ip2)
	c.setHostIP("h1", ip2) // update existing
	if got, ok := c.getHostIP("h1"); !ok || got != ip2 {
		t.Fatalf("getHostIP(h1) = (%v, %v), want (%v, true)", got, ok, ip2)
	}
	c.setHostIP("h3", ip3) // evicts "h2"
	if _, ok := c.getHostIP("h2"); ok {
		t.Fatal("expected h2 to be evicted")
	}

	// Expired entry should be evicted on read.
	c.hosts["h3"].Value = hostCacheItem{
		host:    "h3",
		addr:    ip3,
		expires: time.Now().Add(-time.Second),
	}
	if _, ok := c.getHostIP("h3"); ok {
		t.Fatal("expected expired host entry to miss")
	}
}

func TestPacketForwarderResolveDestination(t *testing.T) {
	if err := router.SetRoutes(router.Routes{
		{Sources: []string{"198.51.100.0/24"}, MatchType: router.TypeCIDR, Destination: router.EgressBlock},
		{Sources: []string{"blocked.example"}, MatchType: router.TypeExact, Destination: router.EgressBlock},
		{Sources: []string{"203.0.113.0/24"}, MatchType: router.TypeCIDR, Destination: router.EgressForward},
		{Sources: []string{"fwd.example"}, MatchType: router.TypeExact, Destination: router.EgressForward},
		router.CloneRoute(router.RouteServerDefault),
	}); err != nil {
		t.Fatalf("SetRoutes: %v", err)
	}
	t.Cleanup(func() {
		_ = router.SetRoutes(router.Routes{router.CloneRoute(router.RouteServerDefault)})
	})

	resolvedCount := 0
	pf := &packetForwarder{
		family:     "udp4",
		routeCache: newPacketRouteCache(16),
		resolveHost: func(_ context.Context, _, host string) (netip.Addr, error) {
			resolvedCount++
			switch host {
			case "direct.example":
				return netip.MustParseAddr("8.8.8.8"), nil
			case "fwd.example":
				return netip.MustParseAddr("9.9.9.9"), nil
			case "direct-to-fwd-ip.example":
				return netip.MustParseAddr("203.0.113.5"), nil
			case "direct-to-blackhole-ip.example":
				return netip.MustParseAddr("198.51.100.5"), nil
			case "v6only.example":
				return netip.MustParseAddr("2001:db8::1"), nil
			default:
				return netip.Addr{}, errors.New("nxdomain")
			}
		},
	}

	// Raw IP cases
	if _, _, err := pf.resolveDestination(context.Background(), []byte{1, 2, 3}, "", 53); err == nil {
		t.Fatal("expected error for invalid IP slice")
	}
	if _, dec, err := pf.resolveDestination(context.Background(), net.ParseIP("2001:db8::1"), "", 53); err != nil || dec != packetRouteDeny {
		t.Fatalf("v6 in udp4 = (%v, %v), want (deny, nil)", dec, err)
	}
	if _, dec, err := pf.resolveDestination(context.Background(), []byte{198, 51, 100, 1}, "", 53); err != nil || dec != packetRouteDeny {
		t.Fatalf("blackholed IP = (%v, %v), want (deny, nil)", dec, err)
	}
	if ap, dec, err := pf.resolveDestination(context.Background(), []byte{203, 0, 113, 1}, "", 5353); err != nil || dec != packetRouteForward || ap.Port() != 5353 {
		t.Fatalf("forwarded IP = (%v, %v, %v), want (203.0.113.1:5353, forward, nil)", ap, dec, err)
	}
	if ap, dec, err := pf.resolveDestination(context.Background(), []byte{8, 8, 8, 8}, "", 53); err != nil || dec != packetRouteDirect || ap != netip.MustParseAddrPort("8.8.8.8:53") {
		t.Fatalf("direct IP = (%v, %v, %v)", ap, dec, err)
	}

	// Host validation cases
	if _, _, err := pf.resolveDestination(context.Background(), nil, "", 53); err == nil {
		t.Fatal("expected error for empty host")
	}
	if _, _, err := pf.resolveDestination(context.Background(), nil, "bad host", 53); err == nil {
		t.Fatal("expected error for host with whitespace")
	}
	if _, _, err := pf.resolveDestination(context.Background(), nil, strings.Repeat("a", maxProxyTargetLength+1), 53); err == nil {
		t.Fatal("expected error for oversized host")
	}
	if _, dec, err := pf.resolveDestination(context.Background(), nil, "blocked.example", 53); err != nil || dec != packetRouteDeny {
		t.Fatalf("blocked host = (%v, %v), want (deny, nil)", dec, err)
	}
	if _, dec, err := pf.resolveDestination(context.Background(), nil, "v6only.example", 53); err != nil || dec != packetRouteDeny {
		t.Fatalf("v6only host in udp4 = (%v, %v), want (deny, nil)", dec, err)
	}
	if _, _, err := pf.resolveDestination(context.Background(), nil, "missing.example", 53); err == nil {
		t.Fatal("expected resolver error for missing.example")
	}
	if _, dec, err := pf.resolveDestination(context.Background(), nil, "direct-to-blackhole-ip.example", 53); err != nil || dec != packetRouteDeny {
		t.Fatalf("blackholed resolved IP = (%v, %v), want (deny, nil)", dec, err)
	}
	if ap, dec, err := pf.resolveDestination(context.Background(), nil, "direct-to-fwd-ip.example", 53); err != nil || dec != packetRouteForward || ap != netip.MustParseAddrPort("203.0.113.5:53") {
		t.Fatalf("direct host -> forwarded IP = (%v, %v, %v)", ap, dec, err)
	}

	// Cached host lookup should hit host cache on second call and honor IP forward rule.
	before := resolvedCount
	ap, dec, err := pf.resolveDestination(context.Background(), nil, "direct-to-fwd-ip.example", 80)
	if err != nil || dec != packetRouteForward || ap != netip.MustParseAddrPort("203.0.113.5:80") {
		t.Fatalf("cached host = (%v, %v, %v)", ap, dec, err)
	}
	if resolvedCount != before {
		t.Fatalf("expected host cache hit, resolveHost called %d -> %d times", before, resolvedCount)
	}

	// Cached host whose resolved IP is blackholed should deny on cache hit too.
	pf.routeCache.setHostIP("cached-blackhole.example", netip.MustParseAddr("198.51.100.7"))
	if _, dec, err := pf.resolveDestination(context.Background(), nil, "cached-blackhole.example", 53); err != nil || dec != packetRouteDeny {
		t.Fatalf("cached blackhole IP = (%v, %v), want (deny, nil)", dec, err)
	}
}

func TestResolvePacketHostUsesOutboundResolver(t *testing.T) {
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dns: %v", err)
	}
	defer func() { _ = dnsConn.Close() }()

	srv := &dns.Server{
		PacketConn: dnsConn,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(192, 0, 2, 42).To4(),
				})
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()

	orig := transport.OutboundResolver()
	transport.SetOutboundResolver(transport.NewFixedResolver(dnsConn.LocalAddr().String(), 2*time.Second))
	t.Cleanup(func() { transport.SetOutboundResolver(orig) })

	ip, err := resolvePacketHost(context.Background(), "udp4", "unit.example")
	if err != nil {
		t.Fatalf("resolvePacketHost(udp4) error = %v", err)
	}
	if ip != netip.MustParseAddr("192.0.2.42") {
		t.Fatalf("resolvePacketHost(udp4) = %v, want 192.0.2.42", ip)
	}

	if _, err := resolvePacketHost(context.Background(), "udp6", "unit.example"); err == nil {
		t.Fatal("resolvePacketHost(udp6) expected error when no AAAA record exists")
	}
}

func TestProxyPacketValidationAndTimeout(t *testing.T) {
	srv := &Server{}
	if err := srv.ProxyPacket(nil); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("ProxyPacket(nil) code = %v, want InvalidArgument", status.Code(err))
	}

	// Handshake timeout
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv.proxyHandshakeTimeout = 20 * time.Millisecond
	stream := newMockPacketStream(ctx)
	if err := srv.ProxyPacket(stream); status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("ProxyPacket timeout code = %v, want DeadlineExceeded (err=%v)", status.Code(err), err)
	}

	// Unsupported family
	srv.proxyHandshakeTimeout = time.Second
	stream = newMockPacketStream(ctx)
	stream.recvCh <- &proto.PacketFrame{Init: &proto.PacketInit{Family: "tcp"}}
	if err := srv.ProxyPacket(stream); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("ProxyPacket bad family code = %v, want InvalidArgument", status.Code(err))
	}

	// IPv6 disabled
	t.Cleanup(transport.EnableIPv6)
	transport.DisableIPv6()
	stream = newMockPacketStream(ctx)
	stream.recvCh <- &proto.PacketFrame{Init: &proto.PacketInit{Family: "udp6"}}
	if err := srv.ProxyPacket(stream); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("ProxyPacket udp6 with PreferIPv4 code = %v, want FailedPrecondition", status.Code(err))
	}
	transport.EnableIPv6()

	// Unsupported filtering
	stream = newMockPacketStream(ctx)
	stream.recvCh <- &proto.PacketFrame{Init: &proto.PacketInit{
		Family:    "udp4",
		Filtering: proto.PacketFiltering(99),
	}}
	if err := srv.ProxyPacket(stream); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("ProxyPacket bad filtering code = %v, want InvalidArgument", status.Code(err))
	}
}

func TestPacketForwarderForwardedRoute(t *testing.T) {
	if err := router.SetRoutes(router.Routes{
		{Sources: []string{"203.0.113.0/24"}, MatchType: router.TypeCIDR, Destination: router.EgressForward},
		router.CloneRoute(router.RouteServerDefault),
	}); err != nil {
		t.Fatalf("SetRoutes: %v", err)
	}
	t.Cleanup(func() {
		_ = router.SetRoutes(router.Routes{router.CloneRoute(router.RouteServerDefault)})
		_ = forward.Attach(nil)
	})

	// Use net.Pipe as a deterministic upstream packet-stream conn for the forwarded route.
	upstreamClient, upstreamServer := net.Pipe()
	defer func() { _ = upstreamClient.Close() }()
	defer func() { _ = upstreamServer.Close() }()

	dialErr := errors.New("upstream dial failed")
	if err := forward.Attach(mockContextDialer{
		fn: func(_ context.Context, network, addr string) (net.Conn, error) {
			if addr == "203.0.113.99:53" {
				return nil, dialErr
			}
			return upstreamClient, nil
		},
	}); err != nil {
		t.Fatalf("forward.Attach: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := newMockPacketStream(ctx)
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer func() { _ = udpConn.Close() }()

	pf := &packetForwarder{
		stream:      stream,
		conn:        udpConn,
		family:      "udp4",
		filter:      transport.NewPeerFilter(transport.PacketFilteringEIF, 16),
		idleTimeout: 500 * time.Millisecond,
		routeCache:  newPacketRouteCache(16),
		resolveHost: resolvePacketHost,
		fwdConns:    make(map[netip.AddrPort]net.Conn),
	}
	pf.touch()

	runDone := make(chan error, 1)
	go func() {
		runDone <- pf.run(ctx, func() { _ = udpConn.Close() })
	}()

	// Send datagram to forwarded target; upstreamServer reads and replies.
	stream.recvCh <- &proto.PacketFrame{
		Status:  proto.PacketStatus_PacketSession,
		Ip:      []byte{203, 0, 113, 10},
		Port:    5353,
		Payload: []byte("fwd-ping"),
	}

	buf := make([]byte, 64)
	_ = upstreamServer.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := upstreamServer.Read(buf)
	if err != nil || string(buf[:n]) != "fwd-ping" {
		t.Fatalf("upstream Read = (%q, %v), want (fwd-ping, nil)", string(buf[:n]), err)
	}

	if _, err := upstreamServer.Write([]byte("fwd-pong")); err != nil {
		t.Fatalf("upstream Write: %v", err)
	}

	select {
	case got := <-stream.sentCh:
		if string(got.GetPayload()) != "fwd-pong" || got.GetPort() != 5353 {
			t.Fatalf("relayed frame = %+v, want fwd-pong from port 5353", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for relayed forwarded datagram")
	}

	// Non-fatal dial error on another target should not abort the session.
	stream.recvCh <- &proto.PacketFrame{
		Status:  proto.PacketStatus_PacketSession,
		Ip:      []byte{203, 0, 113, 99},
		Port:    53,
		Payload: []byte("drop"),
	}
	// Invalid port is ignored without terminating session.
	stream.recvCh <- &proto.PacketFrame{
		Status:  proto.PacketStatus_PacketSession,
		Ip:      []byte{203, 0, 113, 10},
		Port:    0,
		Payload: []byte("ignored"),
	}

	// Close upload side and verify clean shutdown + forwarded conn cleanup.
	close(stream.recvCh)
	cancel()
	<-runDone

	if err := pf.writeForwarded(context.Background(), netip.MustParseAddrPort("203.0.113.10:5353"), []byte("after-close")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("writeForwarded after close = %v, want net.ErrClosed", err)
	}

	// Also verify maxForwardedUDPTargets cap returns nil without dialing.
	pfCap := &packetForwarder{
		fwdConns: make(map[netip.AddrPort]net.Conn, maxForwardedUDPTargets),
	}
	for i := range maxForwardedUDPTargets {
		pfCap.fwdConns[netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), 1000)] = nil
	}
	if err := pfCap.writeForwarded(context.Background(), netip.MustParseAddrPort("10.0.1.1:1000"), []byte("capped")); err != nil {
		t.Fatalf("writeForwarded at capacity = %v, want nil", err)
	}
}
