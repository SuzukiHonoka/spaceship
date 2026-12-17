package tun

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/direct"
	clientConfig "github.com/SuzukiHonoka/spaceship/v2/pkg/config/client"
)

func TestFakeIPRangeRejectsTUNOverlap(t *testing.T) {
	_, err := FromClientConfig(&clientConfig.TUN{
		FakeIP:  &clientConfig.FakeIP{Enabled: true, Inet4Range: "10.0.0.0/24"},
		Address: []string{"10.0.0.1/24"},
	}, true)
	if err == nil {
		t.Fatal("fake-ip range covered by the tun address was accepted")
	}
	cfg, err := FromClientConfig(&clientConfig.TUN{
		FakeIP:  &clientConfig.FakeIP{Enabled: true, MaxEntries: 4},
		Address: []string{"198.18.0.1/30"},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range cfg.FakeIP.Reserved {
		if addr == netip.MustParseAddr("198.18.0.1") || addr == netip.MustParseAddr("198.18.0.2") {
			return
		}
	}
	t.Fatalf("reserved = %v, want the tun interface addresses", cfg.FakeIP.Reserved)
}

type stubTable struct {
	domain string
	addr   netip.Addr
	owned  map[netip.Addr]struct{}
}

func (s stubTable) Lookup(addr netip.Addr) (string, bool) {
	if addr == s.addr {
		return s.domain, true
	}
	return "", false
}

func (s stubTable) Contains(addr netip.Addr) bool {
	_, ok := s.owned[addr]
	return ok
}

func TestStaleFakeIPIsRejectedAndDirectDoesNotDialIt(t *testing.T) {
	fake := netip.MustParseAddr("198.18.1.10")
	svc := &Service{}
	svc.SetFakeIP(stubTable{
		domain: "app.example",
		addr:   fake,
		owned:  map[netip.Addr]struct{}{fake: {}, netip.MustParseAddr("198.18.1.11"): {}},
	})
	if !svc.staleFakeIP(netip.MustParseAddr("198.18.1.11")) {
		t.Fatal("evicted fake-ip was not stale")
	}
	if svc.staleFakeIP(fake) {
		t.Fatal("live mapping was stale")
	}
	if svc.staleFakeIP(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("public address was stale")
	}

	prev := transport.OutboundResolver()
	t.Cleanup(func() { transport.SetOutboundResolver(prev) })
	transport.SetOutboundResolver(&net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no network")
	}})
	if _, err := fakeDialHost(context.Background(), direct.New(), fake, "app.example"); err == nil {
		t.Fatal("direct dial of a fake-ip succeeded")
	}
	host, err := fakeDialHost(context.Background(), &namedRoute{}, fake, "app.example")
	if err != nil || host != "app.example" {
		t.Fatalf("tunnel host = %q %v", host, err)
	}
}

type namedRoute struct{}

func (namedRoute) String() string { return "rpc" }
func (namedRoute) Proxy(context.Context, string, chan<- string, io.Writer, io.Reader) error {
	return nil
}
func (namedRoute) Dial(string, string) (net.Conn, error) { return nil, errors.New("unused") }
func (namedRoute) Close() error                          { return nil }
