package tun

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/direct"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
	mdns "github.com/miekg/dns"
)

// TestDeadOutboundsDoNotStallOrShareUDPSessions is the TUN counterpart of the
// tproxy test: packets are dispatched on a loop shared by every flow, so a
// route to an outbound that does not answer must not wait there.
func TestDeadOutboundsDoNotStallOrShareUDPSessions(t *testing.T) {
	specs := map[string]client.OutboundSpec{}
	for _, tag := range []string{"us", "jp"} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		specs[tag] = client.OutboundSpec{ServerAddr: ln.Addr().String(), UUID: "11111111-1111-1111-1111-111111111111", Mux: 1}
	}
	if err := client.InitOutbounds(specs); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Destroy)
	if err := router.SetRoutes(router.Routes{
		{MatchType: router.TypeCIDR, Sources: []string{"198.51.100.1/32"}, Destination: "us"},
		{MatchType: router.TypeDefault, Destination: "jp"},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = router.SetRoutes(router.Routes{{MatchType: router.TypeDefault, Destination: router.EgressDirect}})
	})

	service, peer, nic := newLinkedService(t, Config{MaxConnections: 8, MaxUDPSessions: 4})
	app := dialTUNClient(t, peer, nic, 48400)
	start := time.Now()
	for _, dst := range []string{"198.51.100.1", "198.51.100.2"} {
		if _, err := app.WriteTo([]byte("x"), &net.UDPAddr{IP: net.ParseIP(dst), Port: 5000}); err != nil {
			t.Fatal(err)
		}
	}
	classes := map[string]bool{}
	for time.Since(start) < time.Second && len(classes) < 2 {
		service.udpNAT.mu.Lock()
		for key := range service.udpNAT.sessions {
			classes[key.egressClass] = true
		}
		service.udpNAT.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	if !classes["us"] || !classes["jp"] {
		t.Fatalf("NAT session classes after %s = %v, want one each for us and jp", time.Since(start).Round(time.Millisecond), classes)
	}
}

func setIPv6(on bool) {
	if on {
		transport.EnableIPv6()
		return
	}
	transport.DisableIPv6()
}

// dualStackResolver answers every name with 127.0.0.1 and ::1.
func dualStackResolver(t *testing.T) *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &mdns.Server{PacketConn: pc, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, q *mdns.Msg) {
		resp := new(mdns.Msg)
		resp.SetReply(q)
		hdr := mdns.RR_Header{Name: q.Question[0].Name, Rrtype: q.Question[0].Qtype, Class: mdns.ClassINET, Ttl: 1}
		switch hdr.Rrtype {
		case mdns.TypeA:
			resp.Answer = []mdns.RR{&mdns.A{Hdr: hdr, A: net.IPv4(127, 0, 0, 1)}}
		case mdns.TypeAAAA:
			resp.Answer = []mdns.RR{&mdns.AAAA{Hdr: hdr, AAAA: net.IPv6loopback}}
		}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return transport.NewFixedResolver(pc.LocalAddr().String(), time.Second)
}

func TestFakeIPDirectAsksOnlyForIPv4WhenIPv6IsOff(t *testing.T) {
	prev, prefer := transport.OutboundResolver(), transport.PreferIPv4()
	t.Cleanup(func() {
		transport.SetOutboundResolver(prev)
		setIPv6(!prefer)
	})
	transport.SetOutboundResolver(dualStackResolver(t))
	setIPv6(false)

	host, err := (&Service{}).fakeDialHost(context.Background(), direct.New(), netip.MustParseAddr("198.18.0.5"), "dual.example")
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("dial host = %q %v, want 127.0.0.1", host, err)
	}
}

// TestFakeIPDirectUDPReachesAnIPv6Address sends to an IPv4 virtual address
// whose name resolves to IPv6 first.
func TestFakeIPDirectUDPReachesAnIPv6Address(t *testing.T) {
	real6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	t.Cleanup(func() { _ = real6.Close() })
	prev, prefer := transport.OutboundResolver(), transport.PreferIPv4()
	t.Cleanup(func() {
		transport.SetOutboundResolver(prev)
		setIPv6(!prefer)
		_ = router.SetRoutes(router.Routes{{MatchType: router.TypeDefault, Destination: router.EgressDirect}})
	})
	transport.SetOutboundResolver(dualStackResolver(t))
	setIPv6(true)
	if err := router.SetRoutes(router.Routes{{MatchType: router.TypeDefault, Destination: router.EgressDirect}}); err != nil {
		t.Fatal(err)
	}

	service, peer, nic := newLinkedService(t, Config{MaxConnections: 8, MaxUDPSessions: 4})
	fake := netip.MustParseAddr("198.18.0.5")
	service.SetFakeIP(stubTable{domain: "dual.example", addr: fake})
	app := dialTUNClient(t, peer, nic, 48401)
	port := real6.LocalAddr().(*net.UDPAddr).Port
	if _, err := app.WriteTo([]byte("hi"), &net.UDPAddr{IP: fake.AsSlice(), Port: port}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	_ = real6.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := real6.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "hi" {
		t.Fatalf("real peer got %q %v, want hi", buf[:n], err)
	}
}
