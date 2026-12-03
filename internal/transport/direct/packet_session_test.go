package direct

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/miekg/dns"
)

func TestDirect_PacketSession_FullConeEIF(t *testing.T) {
	d := &Direct{}
	sess, err := d.DialPacketSession(context.Background(), "udp4", transport.PacketFilteringEIF)
	if err != nil {
		t.Fatalf("DialPacketSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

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

	// Client sends to peerA; peerA observes the mapped source port and asks
	// peerB (never contacted by client) to reply to that mapped port.
	if err := sess.WritePacketTo([]byte("hello-a"), transport.PacketTarget{
		Addr: peerA.LocalAddr().(*net.UDPAddr).AddrPort(),
	}); err != nil {
		t.Fatalf("WritePacketTo peerA: %v", err)
	}

	buf := make([]byte, 64)
	_ = peerA.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, mappedAddr, err := peerA.ReadFromUDPAddrPort(buf)
	if err != nil || string(buf[:n]) != "hello-a" {
		t.Fatalf("peerA read: n=%d payload=%q err=%v", n, string(buf[:n]), err)
	}

	// Unsolicited reply from peerB to the same mapped port.
	if _, err := peerB.WriteToUDPAddrPort([]byte("from-b"), mappedAddr); err != nil {
		t.Fatalf("peerB write: %v", err)
	}

	_ = sess.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, from, err := sess.ReadPacketFrom()
	if err != nil {
		t.Fatalf("ReadPacketFrom: %v", err)
	}
	if string(got) != "from-b" {
		t.Fatalf("payload = %q, want from-b", got)
	}
	wantPeerB := peerB.LocalAddr().(*net.UDPAddr).AddrPort()
	if from != wantPeerB {
		t.Fatalf("peer = %s, want %s", from, wantPeerB)
	}
}

func TestDirect_PacketSession_APDFilteringDropsUnsolicitedPort(t *testing.T) {
	d := &Direct{}
	sess, err := d.DialPacketSession(context.Background(), "udp4", transport.PacketFilteringAPD)
	if err != nil {
		t.Fatalf("DialPacketSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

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

	if err := sess.WritePacketTo([]byte("ping"), transport.PacketTarget{
		Addr: peerA.LocalAddr().(*net.UDPAddr).AddrPort(),
	}); err != nil {
		t.Fatalf("WritePacketTo: %v", err)
	}

	buf := make([]byte, 64)
	_ = peerA.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, mappedAddr, err := peerA.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("peerA read: %v", err)
	}

	// PeerB sends first (must be filtered out), then peerA sends (must pass).
	_, _ = peerB.WriteToUDPAddrPort([]byte("spoof"), mappedAddr)
	_, _ = peerA.WriteToUDPAddrPort([]byte("legit"), mappedAddr)

	_ = sess.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, from, err := sess.ReadPacketFrom()
	if err != nil {
		t.Fatalf("ReadPacketFrom: %v", err)
	}
	if string(got) != "legit" || from != peerA.LocalAddr().(*net.UDPAddr).AddrPort() {
		t.Fatalf("got (%q, %s), want (legit, %s)", got, from, peerA.LocalAddr())
	}
}

func TestDirect_PacketSession_RejectsFamilyMismatch(t *testing.T) {
	d := &Direct{}
	sess, err := d.DialPacketSession(context.Background(), "udp4", transport.PacketFilteringEIF)
	if err != nil {
		t.Fatalf("DialPacketSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

	err = sess.WritePacketTo([]byte("x"), transport.PacketTarget{
		Addr: netip.MustParseAddrPort("[2001:db8::1]:53"),
	})
	if err == nil {
		t.Fatal("expected error sending IPv6 destination on udp4 session")
	}
}

func TestDirect_PacketSession_EdgeCasesAndHostnameResolution(t *testing.T) {
	d := &Direct{}

	// Canceled context
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.DialPacketSession(canceled, "udp4", transport.PacketFilteringEIF); !errors.Is(err, context.Canceled) {
		t.Fatalf("DialPacketSession(canceled) = %v, want context.Canceled", err)
	}

	// Unsupported network
	if _, err := d.DialPacketSession(context.Background(), "tcp", transport.PacketFilteringEIF); err == nil {
		t.Fatal("expected error for unsupported network tcp")
	}

	// IPv6 disabled rewrites udp6 -> udp4 and rejects IPv6 destinations.
	t.Cleanup(transport.EnableIPv6)
	transport.DisableIPv6()
	sessV4Downgraded, err := d.DialPacketSession(context.Background(), "udp6", transport.PacketFilteringEIF)
	if err != nil {
		t.Fatalf("DialPacketSession(udp6 with PreferIPv4) error = %v", err)
	}
	if err := sessV4Downgraded.WritePacketTo([]byte("x"), transport.PacketTarget{
		Addr: netip.MustParseAddrPort("[2001:db8::1]:53"),
	}); err == nil {
		t.Fatal("expected downgraded udp4 session to reject IPv6 target")
	}
	_ = sessV4Downgraded.Close()
	transport.EnableIPv6()

	sess, err := d.DialPacketSession(context.Background(), "udp4", transport.PacketFilteringEIF)
	if err != nil {
		t.Fatalf("DialPacketSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if sess.LocalAddr() == nil {
		t.Fatal("LocalAddr() = nil")
	}

	// Invalid targets
	for _, bad := range []transport.PacketTarget{
		{},
		{Addr: netip.MustParseAddrPort("0.0.0.0:53")},
		{Addr: netip.MustParseAddrPort("224.0.0.1:53")},
		{Addr: netip.MustParseAddrPort("8.8.8.8:0")},
	} {
		if err := sess.WritePacketTo([]byte("x"), bad); err == nil {
			t.Fatalf("expected error for invalid target %+v", bad)
		}
	}

	// Hostname resolution via OutboundResolver
	udpPeer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpPeer.Close() }()

	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dnsConn.Close() }()
	dnsSrv := &dns.Server{
		PacketConn: dnsConn,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			if len(r.Question) > 0 && r.Question[0].Name == "echo.example." {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(127, 0, 0, 1).To4(),
				})
			} else if len(r.Question) > 0 && r.Question[0].Name == "unspec.example." {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4zero.To4(),
				})
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = dnsSrv.ActivateAndServe() }()
	defer func() { _ = dnsSrv.Shutdown() }()

	orig := transport.OutboundResolver()
	transport.SetOutboundResolver(transport.NewFixedResolver(dnsConn.LocalAddr().String(), time.Second))
	t.Cleanup(func() { transport.SetOutboundResolver(orig) })

	port := uint16(udpPeer.LocalAddr().(*net.UDPAddr).Port)
	if err := sess.WritePacketTo([]byte("by-host"), transport.PacketTarget{Host: "echo.example", Port: port}); err != nil {
		t.Fatalf("WritePacketTo(host): %v", err)
	}
	buf := make([]byte, 32)
	_ = udpPeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := udpPeer.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "by-host" {
		t.Fatalf("udpPeer Read = (%q, %v)", string(buf[:n]), err)
	}

	if err := sess.WritePacketTo([]byte("bad"), transport.PacketTarget{Host: "unspec.example", Port: port}); err == nil {
		t.Fatal("expected error for unspecified resolved address")
	}
	if err := sess.WritePacketTo([]byte("missing"), transport.PacketTarget{Host: "missing.example", Port: port}); err == nil {
		t.Fatal("expected error for unresolved host")
	}

	// Deadlines & Close
	if err := sess.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	if err := sess.SetDeadline(time.Now().Add(15 * time.Millisecond)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if _, _, err := sess.ReadPacketFrom(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadPacketFrom after deadline = %v, want os.ErrDeadlineExceeded", err)
	}
	_ = sess.Close()
	if _, _, err := sess.ReadPacketFrom(); err == nil {
		t.Fatal("ReadPacketFrom after Close expected error")
	}
}
