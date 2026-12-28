package tproxy

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
)

// TestDeadOutboundsDoNotStallOrShareUDPSessions sends from one client socket to
// two destinations routed to different named outbounds, neither of which
// answers. The read loop must not wait for them, and each outbound needs its
// own NAT session: sharing one would send both flows out of the first.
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

	s, err := New(context.Background(), &Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	src := netip.MustParseAddrPort("192.0.2.10:4000")
	start := time.Now()
	s.handleUDPDatagram(src, netip.MustParseAddrPort("198.51.100.1:5000"), []byte("a"))
	s.handleUDPDatagram(src, netip.MustParseAddrPort("198.51.100.2:5000"), []byte("b"))
	if took := time.Since(start); took > time.Second {
		t.Fatalf("two datagrams held the read loop for %s", took)
	}
	s.udp.mu.Lock()
	defer s.udp.mu.Unlock()
	classes := map[string]bool{}
	for key := range s.udp.natSessions {
		classes[key.egressClass] = true
	}
	if len(classes) != 2 || !classes["us"] || !classes["jp"] {
		t.Fatalf("NAT session classes = %v, want one each for us and jp", classes)
	}
}
