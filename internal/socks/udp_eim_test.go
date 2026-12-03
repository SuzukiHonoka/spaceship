package socks

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/blackhole"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/direct"
)

// TestUDPRelay_FullConeEIM verifies that SOCKS5 UDP ASSOCIATE preserves one
// external mapped socket across peers and delivers unsolicited replies from a
// second peer back to the client tagged with that peer's true IP:port.
func TestUDPRelay_FullConeEIM(t *testing.T) {
	relay, err := NewUDPRelay(net.IPv4(127, 0, 0, 1), net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatalf("NewUDPRelay: %v", err)
	}
	relay.getRoute = func(string) (transport.Transport, error) {
		return direct.New(), nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = relay.Run()
	}()
	defer func() {
		_ = relay.Close()
		<-done
	}()

	clientSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	defer func() { _ = clientSock.Close() }()

	peerA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen peerA: %v", err)
	}
	defer func() { _ = peerA.Close() }()

	peerB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen peerB: %v", err)
	}
	defer func() { _ = peerB.Close() }()

	peerAAddr := peerA.LocalAddr().(*net.UDPAddr)
	hdr, err := MarshalUDPHeader(&AddrSpec{IP: peerAAddr.IP, Port: uint16(peerAAddr.Port)})
	if err != nil {
		t.Fatalf("MarshalUDPHeader: %v", err)
	}
	pkt := append(hdr, []byte("probe-a")...)
	if _, err := clientSock.WriteTo(pkt, relay.RelayAddr()); err != nil {
		t.Fatalf("client write: %v", err)
	}

	buf := make([]byte, 256)
	_ = peerA.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, mappedAddr, err := peerA.ReadFromUDPAddrPort(buf)
	if err != nil || string(buf[:n]) != "probe-a" {
		t.Fatalf("peerA read: n=%d payload=%q err=%v", n, string(buf[:n]), err)
	}

	// Peer B (never contacted) replies to the mapped port.
	if _, err := peerB.WriteToUDPAddrPort([]byte("fullcone-b"), mappedAddr); err != nil {
		t.Fatalf("peerB write: %v", err)
	}

	_ = clientSock.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = clientSock.ReadFrom(buf)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	respHdr, err := ParseUDPHeader(buf[:n])
	if err != nil {
		t.Fatalf("ParseUDPHeader: %v", err)
	}
	if string(buf[respHdr.DataOffset:n]) != "fullcone-b" {
		t.Fatalf("payload = %q, want fullcone-b", string(buf[respHdr.DataOffset:n]))
	}
	peerBAddr := peerB.LocalAddr().(*net.UDPAddr)
	if !respHdr.Addr.IP.Equal(peerBAddr.IP) || int(respHdr.Addr.Port) != peerBAddr.Port {
		t.Fatalf("response addr = %s:%d, want %s:%d", respHdr.Addr.IP, respHdr.Addr.Port, peerBAddr.IP, peerBAddr.Port)
	}
}

// TestPacketTargetFromAddrSpec_FQDNUsesLegacyPath verifies that domain targets
// stay on the dual-stack legacy NAT path instead of a fixed-family EIM session.
func TestPacketTargetFromAddrSpec_FQDNUsesLegacyPath(t *testing.T) {
	if _, _, ok := packetTargetFromAddrSpec(&AddrSpec{FQDN: "ipv6only.example", Port: 3478}); ok {
		t.Fatal("FQDN target must fall back to the legacy path")
	}
	target, family, ok := packetTargetFromAddrSpec(&AddrSpec{IP: net.ParseIP("2001:db8::1"), Port: 3478})
	if !ok || family != "udp6" || !target.Addr.IsValid() {
		t.Fatalf("IPv6 target = %+v family=%q ok=%v, want udp6 EIM target", target, family, ok)
	}
}

// TestUDPRelay_EIMCachesRouteDecision verifies that a stream of datagrams to
// one destination resolves the route once rather than once per datagram.
func TestUDPRelay_EIMCachesRouteDecision(t *testing.T) {
	relay, err := NewUDPRelay(net.IPv4(127, 0, 0, 1), net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatalf("NewUDPRelay: %v", err)
	}
	var lookups atomic.Int32
	relay.getRoute = func(string) (transport.Transport, error) {
		lookups.Add(1)
		return direct.New(), nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = relay.Run()
	}()
	defer func() {
		_ = relay.Close()
		<-done
	}()

	clientSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	defer func() { _ = clientSock.Close() }()
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen peer: %v", err)
	}
	defer func() { _ = peer.Close() }()

	peerAddr := peer.LocalAddr().(*net.UDPAddr)
	hdr, err := MarshalUDPHeader(&AddrSpec{IP: peerAddr.IP, Port: uint16(peerAddr.Port)})
	if err != nil {
		t.Fatalf("MarshalUDPHeader: %v", err)
	}
	buf := make([]byte, 256)
	const datagrams = 5
	for i := range datagrams {
		if _, err := clientSock.WriteTo(append(append([]byte(nil), hdr...), byte('0'+i)), relay.RelayAddr()); err != nil {
			t.Fatalf("client write %d: %v", i, err)
		}
		_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := peer.ReadFromUDPAddrPort(buf); err != nil {
			t.Fatalf("peer read %d: %v", i, err)
		}
	}
	if got := lookups.Load(); got != 1 {
		t.Fatalf("route lookups = %d for %d datagrams, want 1", got, datagrams)
	}
}

type failingSessionRoute struct {
	direct.Direct
	err error
}

func (r *failingSessionRoute) DialPacketSession(context.Context, string, transport.PacketFiltering) (transport.MultiPacketConn, error) {
	return nil, r.err
}

func TestEIMRouteCacheAndFallbackPaths(t *testing.T) {
	var cache eimRouteCache
	now := time.Now().UnixNano()
	cache.put("expired", eimRouteDecision{eim: true, expires: now - 1}, 2)
	if _, ok := cache.get("expired", now); ok {
		t.Fatal("expected expired entry to miss")
	}
	cache.put("a", eimRouteDecision{eim: true, expires: now + int64(time.Minute)}, 2)
	cache.put("b", eimRouteDecision{eim: true, expires: now + int64(time.Minute)}, 2)
	cache.put("c", eimRouteDecision{eim: true, expires: now + int64(time.Minute)}, 2)
	if len(cache.entries) != 2 {
		t.Fatalf("cache len = %d, want 2 after eviction", len(cache.entries))
	}

	relay, err := NewUDPRelay(net.IPv4(127, 0, 0, 1), net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = relay.Close() }()

	clientAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 55555}
	hdr := &UDPHeader{Addr: &AddrSpec{IP: net.IPv4(8, 8, 8, 8).To4(), Port: 53}}

	// Non-PacketSessionDialer route returns handled=false and caches non-EIM decision.
	relay.getRoute = func(string) (transport.Transport, error) { return blackhole.New(), nil }
	if relay.tryHandlePacketEIM(hdr, []byte("x"), clientAddr) {
		t.Fatal("blackhole route should fall back (handled=false)")
	}
	// Cached non-EIM decision also returns false.
	if relay.tryHandlePacketEIM(hdr, []byte("x"), clientAddr) {
		t.Fatal("cached non-EIM route should return false")
	}

	// Route lookup error falls back (handled=false).
	relay.eimRoutes.clear()
	relay.getRoute = func(string) (transport.Transport, error) { return nil, errors.New("no route") }
	if relay.tryHandlePacketEIM(hdr, []byte("x"), clientAddr) {
		t.Fatal("route error should return false")
	}

	// ErrPacketSessionUnsupported falls back (handled=false) and caches decision.
	relay.eimRoutes.clear()
	relay.getRoute = func(string) (transport.Transport, error) {
		return &failingSessionRoute{err: transport.ErrPacketSessionUnsupported}, nil
	}
	if relay.tryHandlePacketEIM(hdr, []byte("x"), clientAddr) {
		t.Fatal("ErrPacketSessionUnsupported should return false")
	}

	// Other DialPacketSession error returns handled=true (drops datagram without legacy fallback).
	relay.eimRoutes.clear()
	relay.getRoute = func(string) (transport.Transport, error) {
		return &failingSessionRoute{err: errors.New("dial failed")}, nil
	}
	if !relay.tryHandlePacketEIM(hdr, []byte("x"), clientAddr) {
		t.Fatal("non-legacy DialPacketSession error should return handled=true")
	}

	// Closed relay returns handled=true immediately.
	_ = relay.Close()
	if !relay.tryHandlePacketEIM(hdr, []byte("x"), clientAddr) {
		t.Fatal("closed relay should return handled=true")
	}
}
