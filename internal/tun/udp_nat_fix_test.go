package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/sniff"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/direct"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

var errTestUnreachable = errors.New("test: destination unreachable")

// failingDstSession fails writes to one destination port with a per-datagram
// error and records every target it is asked to send to.
type failingDstSession struct {
	transport.MultiPacketConn
	failPort uint16

	mu      sync.Mutex
	targets []transport.PacketTarget
}

func (s *failingDstSession) WritePacketTo(payload []byte, dst transport.PacketTarget) error {
	s.mu.Lock()
	s.targets = append(s.targets, dst)
	s.mu.Unlock()
	if dst.Addr.Port() == s.failPort {
		return errTestUnreachable
	}
	return s.MultiPacketConn.WritePacketTo(payload, dst)
}

func (s *failingDstSession) recorded() []transport.PacketTarget {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]transport.PacketTarget(nil), s.targets...)
}

type failingDstRoute struct {
	*splitEIMRoute
	failPort uint16

	mu   sync.Mutex
	last *failingDstSession
}

func (r *failingDstRoute) DialPacketSession(
	ctx context.Context,
	network string,
	filtering transport.PacketFiltering,
) (transport.MultiPacketConn, error) {
	inner, err := r.splitEIMRoute.DialPacketSession(ctx, network, filtering)
	if err != nil {
		return nil, err
	}
	sess := &failingDstSession{MultiPacketConn: inner, failPort: r.failPort}
	r.mu.Lock()
	r.last = sess
	r.mu.Unlock()
	return sess, nil
}

func (r *failingDstRoute) session() *failingDstSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

func dialTUNClient(t *testing.T, peer *stack.Stack, nic tcpip.NICID, port uint16) *gonet.UDPConn {
	t.Helper()
	conn, err := gonet.DialUDP(peer, &tcpip.FullAddress{
		NIC:  nic,
		Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}),
		Port: port,
	}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialUDP: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func listenLoopbackUDP(t *testing.T) (*net.UDPConn, uint16) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, uint16(conn.LocalAddr().(*net.UDPAddr).Port)
}

func readPeer(t *testing.T, conn *net.UDPConn, want string) netip.AddrPort {
	t.Helper()
	buf := make([]byte, 2048)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, from, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("peer read (want %q): %v", want, err)
	}
	if want != "" && string(buf[:n]) != want {
		t.Fatalf("peer payload = %q, want %q", buf[:n], want)
	}
	return from
}

// TestUDPNAT_PerDatagramWriteErrorKeepsSession verifies that a write error for
// one destination drops only that datagram: the shared EIM mapping survives
// and later datagrams to other peers still leave from the same mapped port.
func TestUDPNAT_PerDatagramWriteErrorKeepsSession(t *testing.T) {
	peerA, portA := listenLoopbackUDP(t)
	const unreachablePort = 9
	virtualA := netip.MustParseAddr("198.51.100.30")
	virtualBad := netip.MustParseAddr("198.51.100.31")

	route := &failingDstRoute{
		splitEIMRoute: &splitEIMRoute{
			Direct:              &direct.Direct{},
			name:                "direct",
			peerPortToVirtualIP: map[uint16]netip.Addr{portA: virtualA},
		},
		failPort: unreachablePort,
	}
	service, peer, peerNIC := newLinkedService(t, Config{
		MaxConnections: 8,
		MaxUDPSessions: 4,
		UDPMapping:     UDPMappingEIM,
		UDPFiltering:   UDPFilteringEIF,
		UDPIdleTimeout: 5 * time.Second,
	})
	service.setResolveRoute(func(string) (transport.Transport, error) { return route, nil })
	client := dialTUNClient(t, peer, peerNIC, 48000)

	send := func(payload string, ip netip.Addr, port uint16) {
		t.Helper()
		if _, err := client.WriteTo([]byte(payload), &net.UDPAddr{IP: net.IP(ip.AsSlice()), Port: int(port)}); err != nil {
			t.Fatalf("client write %q: %v", payload, err)
		}
	}

	send("a1", virtualA, portA)
	mapped1 := readPeer(t, peerA, "a1")

	send("bad", virtualBad, unreachablePort)
	// Let the writer process the failing datagram before the next one.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sess := route.session(); sess != nil && len(sess.recorded()) >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	send("a2", virtualA, portA)
	mapped2 := readPeer(t, peerA, "a2")

	if mapped1 != mapped2 {
		t.Fatalf("mapped address changed after a per-datagram error: %s -> %s", mapped1, mapped2)
	}
	if got := route.dials.Load(); got != 1 {
		t.Fatalf("packet session dials = %d, want 1 (session must survive)", got)
	}
}

// TestUDPNAT_PinsQUICFlowEgressAndSendsIP verifies that the egress chosen from
// a QUIC Initial's SNI is reused for the flow's later short-header datagrams
// (which carry no SNI), and that the destination is sent as the original IP
// rather than the sniffed hostname.
func TestUDPNAT_PinsQUICFlowEgressAndSendsIP(t *testing.T) {
	peerUDP, peerPort := listenLoopbackUDP(t)
	virtualIP := netip.MustParseAddr("198.51.100.45")

	proxyRoute := &failingDstRoute{
		splitEIMRoute: &splitEIMRoute{
			Direct:              &direct.Direct{},
			name:                "rpc",
			peerPortToVirtualIP: map[uint16]netip.Addr{peerPort: virtualIP},
		},
	}
	directRoute := &splitEIMRoute{
		Direct:              &direct.Direct{},
		name:                "direct",
		peerPortToVirtualIP: map[uint16]netip.Addr{peerPort: virtualIP},
	}

	service, peer, peerNIC := newLinkedService(t, Config{
		MaxConnections: 8,
		MaxUDPSessions: 4,
		UDPMapping:     UDPMappingEIM,
		UDPFiltering:   UDPFilteringEIF,
		UDPIdleTimeout: 5 * time.Second,
	})
	var (
		mu   sync.Mutex
		keys []string
	)
	service.setResolveRoute(func(key string) (transport.Transport, error) {
		mu.Lock()
		keys = append(keys, key)
		mu.Unlock()
		if key == "http3.example.org" {
			return proxyRoute, nil
		}
		return directRoute, nil
	})

	quicPkt, err := sniff.BuildQUICInitial("http3.example.org", sniff.QUICVersion1)
	if err != nil {
		t.Fatalf("BuildQUICInitial: %v", err)
	}
	client := dialTUNClient(t, peer, peerNIC, 48100)
	dst := &net.UDPAddr{IP: net.IP(virtualIP.AsSlice()), Port: int(peerPort)}

	if _, err := client.WriteTo(quicPkt, dst); err != nil {
		t.Fatalf("write Initial: %v", err)
	}
	mapped1 := readPeer(t, peerUDP, "")

	// A 1-RTT short-header datagram: no SNI, would route "direct" by IP.
	short := []byte{0x40, 0x01, 0x02, 0x03, 0x04, 0x05}
	if _, err := client.WriteTo(short, dst); err != nil {
		t.Fatalf("write short header: %v", err)
	}
	mapped2 := readPeer(t, peerUDP, string(short))

	if mapped1 != mapped2 {
		t.Fatalf("flow left from two mappings: %s then %s", mapped1, mapped2)
	}
	if got := directRoute.dials.Load(); got != 0 {
		t.Fatalf("direct dials = %d, want 0 (flow must stay on its first egress)", got)
	}
	if got := proxyRoute.dials.Load(); got != 1 {
		t.Fatalf("proxy dials = %d, want 1", got)
	}
	for _, target := range proxyRoute.session().recorded() {
		if target.Host != "" || target.Addr.Addr() != virtualIP {
			t.Fatalf("packet target = %+v, want the original destination IP %s", target, virtualIP)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(keys) != 1 {
		t.Fatalf("route lookups = %v, want exactly one for the flow", keys)
	}
}

func TestUDPNAT_LegacyFallbackIsPerEgressAndExpires(t *testing.T) {
	service, _, _ := newLinkedService(t, Config{
		MaxConnections: 8,
		MaxUDPSessions: 4,
		UDPMapping:     UDPMappingEIM,
		UDPFiltering:   UDPFilteringEIF,
	})
	m := service.udpNAT
	m.markLegacyFallback("rpc")
	if !m.inLegacyFallback("rpc") {
		t.Fatal("rpc should be in legacy fallback after marking")
	}
	if m.inLegacyFallback("direct") {
		t.Fatal("legacy fallback for rpc must not affect direct")
	}

	m.mu.Lock()
	m.legacyUntil["rpc"] = time.Now().Add(-time.Second)
	m.mu.Unlock()
	if m.inLegacyFallback("rpc") {
		t.Fatal("expired legacy fallback must allow EIM again")
	}

	m.markLegacyFallback("rpc")
	m.resetAll()
	if m.inLegacyFallback("rpc") {
		t.Fatal("resetAll must clear legacy fallback state")
	}
}

type legacyFallbackRoute struct {
	*direct.Direct
	targetAddr string
}

func (r *legacyFallbackRoute) String() string { return "rpc" }

func (r *legacyFallbackRoute) DialPacketSession(
	context.Context,
	string,
	transport.PacketFiltering,
) (transport.MultiPacketConn, error) {
	return nil, transport.ErrPacketSessionUnsupported
}

func (r *legacyFallbackRoute) DialPacketTargetContext(_ context.Context, network, _ string) (net.PacketConn, net.Addr, error) {
	return r.DialPacketTarget(network, "")
}

func (r *legacyFallbackRoute) DialPacketTarget(network, _ string) (net.PacketConn, net.Addr, error) {
	conn, err := net.ListenUDP(network, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, nil, err
	}
	addr, err := net.ResolveUDPAddr(network, r.targetAddr)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, addr, nil
}

// TestUDPNAT_LegacyFallbackDoesNotBlackholeSubsequentDatagrams verifies that
// after DialPacketSession returns ErrPacketSessionUnsupported and the session
// enters relayViaLegacyFallback's reply window, subsequent datagrams on the
// same pinned flow immediately fall through to the 4-tuple legacy path rather
// than being queued into the no-longer-drained EIM session channel.
func TestUDPNAT_LegacyFallbackDoesNotBlackholeSubsequentDatagrams(t *testing.T) {
	echoConn, echoPort := listenLoopbackUDP(t)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echoConn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteToUDPAddrPort(buf[:n], from)
		}
	}()

	route := &legacyFallbackRoute{
		Direct:     &direct.Direct{},
		targetAddr: echoConn.LocalAddr().String(),
	}
	service, peer, peerNIC := newLinkedService(t, Config{
		MaxConnections: 8,
		MaxUDPSessions: 4,
		UDPMapping:     UDPMappingEIM,
		UDPFiltering:   UDPFilteringEIF,
		UDPIdleTimeout: 5 * time.Second,
	})
	service.setResolveRoute(func(string) (transport.Transport, error) { return route, nil })

	client := dialTUNClient(t, peer, peerNIC, 48300)
	dst := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 60), Port: int(echoPort)}
	buf := make([]byte, 256)

	// Packet #1 triggers ErrPacketSessionUnsupported and is relayed via
	// relayViaLegacyFallback (which then waits up to 5s for more replies).
	if _, err := client.WriteTo([]byte("first"), dst); err != nil {
		t.Fatalf("write first: %v", err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := client.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "first" {
		t.Fatalf("read first = %q, %v; want %q", string(buf[:n]), err, "first")
	}

	// Packet #2 arrives immediately while relayViaLegacyFallback is still in
	// its 5s reply window; it must succeed promptly via the legacy 4-tuple path.
	if _, err := client.WriteTo([]byte("second"), dst); err != nil {
		t.Fatalf("write second: %v", err)
	}
	_ = client.SetReadDeadline(time.Now().Add(1 * time.Second))
	n, _, err = client.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "second" {
		t.Fatalf("read second = %q, %v; want %q", string(buf[:n]), err, "second")
	}
}
