package tun

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	spaceshipDNS "github.com/SuzukiHonoka/spaceship/v2/internal/dns"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/direct"
	clientConfig "github.com/SuzukiHonoka/spaceship/v2/pkg/config/client"
	mdns "github.com/miekg/dns"
)

func TestFakeIPRangeRejectsTUNOverlap(t *testing.T) {
	_, err := FromClientConfig(&clientConfig.TUN{
		FakeIP:    &clientConfig.FakeIP{Enabled: true, Inet4Range: "10.0.0.0/24"},
		DNSHijack: &clientConfig.DNSHijack{Enabled: true},
		Address:   []string{"10.0.0.1/24"},
	}, true)
	if err == nil {
		t.Fatal("fake-ip range covered by the tun address was accepted")
	}
	cfg, err := FromClientConfig(&clientConfig.TUN{
		FakeIP:    &clientConfig.FakeIP{Enabled: true, MaxEntries: 4},
		DNSHijack: &clientConfig.DNSHijack{Enabled: true},
		Address:   []string{"198.18.0.1/30"},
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
	if _, err := svc.fakeDialHost(context.Background(), direct.New(), fake, "app.example"); err == nil {
		t.Fatal("direct dial of a fake-ip succeeded")
	}
	host, err := svc.fakeDialHost(context.Background(), &namedRoute{}, fake, "app.example")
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

func TestFakeIPConfigRequiresHijackAndRejectsAutoRedirect(t *testing.T) {
	_, err := FromClientConfig(&clientConfig.TUN{
		FakeIP: &clientConfig.FakeIP{Enabled: true},
	}, true)
	if err == nil || !strings.Contains(err.Error(), "dns_hijack") {
		t.Fatalf("fake_ip without dns_hijack: err = %v", err)
	}
	_, err = FromClientConfig(&clientConfig.TUN{
		FakeIP:    &clientConfig.FakeIP{Enabled: true},
		DNSHijack: &clientConfig.DNSHijack{Enabled: false},
	}, true)
	if err == nil || !strings.Contains(err.Error(), "dns_hijack") {
		t.Fatalf("fake_ip with dns_hijack disabled: err = %v", err)
	}
	// Checked ahead of the platform test so the reason is the same everywhere.
	_, err = NormalizeConfig(Config{
		RouteMode:    "auto",
		AutoRedirect: true,
		DNS:          DNSConfig{Enabled: true},
		FakeIP:       &FakeIPConfig{Prefix4: netip.MustParsePrefix("198.18.0.0/15"), MaxEntries: 4},
	})
	if err == nil || !strings.Contains(err.Error(), "auto_redirect") {
		t.Fatalf("fake_ip with auto_redirect: err = %v", err)
	}
}

func TestFakeIPReservesHijackedDNSAddresses(t *testing.T) {
	cfg, err := FromClientConfig(&clientConfig.TUN{
		FakeIP:    &clientConfig.FakeIP{Enabled: true, MaxEntries: 4},
		DNSHijack: &clientConfig.DNSHijack{Enabled: true, Addresses: []string{"198.18.0.53", "1.1.1.1"}},
		Address:   []string{"198.18.0.1/30"},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(cfg.FakeIP.Reserved, netip.MustParseAddr("198.18.0.53")) {
		t.Fatalf("reserved = %v, want the hijacked DNS address", cfg.FakeIP.Reserved)
	}
	if slices.Contains(cfg.FakeIP.Reserved, netip.MustParseAddr("1.1.1.1")) {
		t.Fatalf("reserved = %v holds an address outside the range", cfg.FakeIP.Reserved)
	}
}

// fakeResolver answers A queries from answers and AAAA with no records.
func fakeResolver(t *testing.T, answers map[string][]string) *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &mdns.Server{PacketConn: pc, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, req *mdns.Msg) {
		resp := new(mdns.Msg)
		resp.SetReply(req)
		q := req.Question[0]
		if q.Qtype == mdns.TypeA {
			for _, ip := range answers[q.Name] {
				resp.Answer = append(resp.Answer, &mdns.A{
					Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 1},
					A:   net.ParseIP(ip),
				})
			}
		}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	addr := pc.LocalAddr().String()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", addr)
	}}
}

// TestFakeDialHostSkipsAnswersInsideTheRange covers a direct name whose real
// answer falls inside the virtual range, on an address the pool has not mapped.
func TestFakeDialHostSkipsAnswersInsideTheRange(t *testing.T) {
	pool, err := spaceshipDNS.NewPool(spaceshipDNS.PoolConfig{Prefix4: netip.MustParsePrefix("198.18.0.0/15"), MaxEntries: 4})
	if err != nil {
		t.Fatal(err)
	}
	fake, _, _ := pool.Assign("mixed.example")
	svc := &Service{}
	svc.SetFakeIP(pool)

	prev := transport.OutboundResolver()
	t.Cleanup(func() { transport.SetOutboundResolver(prev) })
	transport.SetOutboundResolver(fakeResolver(t, map[string][]string{
		"mixed.example.":    {"198.18.0.20", "198.19.7.7", "203.0.113.5"},
		"fakeonly.example.": {"198.18.200.1"},
	}))

	host, err := svc.fakeDialHost(context.Background(), direct.New(), fake, "mixed.example")
	if err != nil || host != "203.0.113.5" {
		t.Fatalf("mixed direct host = %q %v, want 203.0.113.5", host, err)
	}
	if host, err := svc.fakeDialHost(context.Background(), direct.New(), fake, "fakeonly.example"); err == nil {
		t.Fatalf("an unmapped address in the range was returned for direct: %q", host)
	}
}

func TestUDPTargetAddrCarriesHostNames(t *testing.T) {
	addr, err := udpTargetAddr("app.example:443")
	if err != nil || addr.String() != "app.example:443" || addr.Network() != "udp" {
		t.Fatalf("host target = %v %v", addr, err)
	}
	if addr, err := udpTargetAddr("203.0.113.5:53"); err != nil || addr.(*net.UDPAddr).Port != 53 {
		t.Fatalf("ip target = %v %v", addr, err)
	}
	for _, bad := range []string{"app.example", ":443", "app.example:", "1.2.3.4"} {
		if _, err := udpTargetAddr(bad); err == nil {
			t.Fatalf("udpTargetAddr(%q) succeeded", bad)
		}
	}
}

// fakeEchoPacketConn is a legacy tunnel packet stream bound to one target. Every
// datagram written comes back from realPeer, the address the far side
// resolved, which the app never sent to.
type fakeEchoPacketConn struct {
	realPeer net.Addr
	echo     chan []byte
	done     chan struct{}
	once     sync.Once
}

func (c *fakeEchoPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case b := <-c.echo:
		return copy(p, b), c.realPeer, nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
}

func (c *fakeEchoPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case c.echo <- append([]byte(nil), p...):
		return len(p), nil
	case <-c.done:
		return 0, net.ErrClosed
	}
}

func (c *fakeEchoPacketConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}
func (c *fakeEchoPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *fakeEchoPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *fakeEchoPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakeEchoPacketConn) SetWriteDeadline(time.Time) error { return nil }

// sessionCapableRoute offers both EIM packet sessions and the legacy
// per-target dialer, like the RPC egress against a ProxyPacket server.
type sessionCapableRoute struct {
	mu       sync.Mutex
	targets  []string
	sessions int
}

func (r *sessionCapableRoute) String() string { return "rpc" }
func (r *sessionCapableRoute) Proxy(context.Context, string, chan<- string, io.Writer, io.Reader) error {
	return errors.New("test: TCP not supported")
}
func (r *sessionCapableRoute) Dial(string, string) (net.Conn, error) {
	return nil, errors.New("test: TCP not supported")
}
func (r *sessionCapableRoute) Close() error { return nil }

func (r *sessionCapableRoute) DialPacket(_, addr string) (net.PacketConn, error) {
	r.mu.Lock()
	r.targets = append(r.targets, addr)
	r.mu.Unlock()
	return &fakeEchoPacketConn{
		realPeer: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 443},
		echo:     make(chan []byte, 4),
		done:     make(chan struct{}),
	}, nil
}

func (r *sessionCapableRoute) DialPacketSession(context.Context, string, transport.PacketFiltering) (transport.MultiPacketConn, error) {
	r.mu.Lock()
	r.sessions++
	r.mu.Unlock()
	return nil, errors.New("test: a FakeIP flow opened an EIM session")
}

func (r *sessionCapableRoute) snapshot() ([]string, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.targets...), r.sessions
}

// TestFakeIPUDPUsesFourTupleSession covers audit #1: a FakeIP datagram under
// EIM takes the per-4-tuple path, the tunnel receives the domain, no shared
// EIM session is opened, and the reply reaches the app from the FakeIP.
func TestFakeIPUDPUsesFourTupleSession(t *testing.T) {
	for _, mapping := range []UDPMappingMode{UDPMappingEIM, UDPMappingAD, UDPMappingAPD} {
		t.Run(string(mapping), func(t *testing.T) {
			route := &sessionCapableRoute{}
			service, peer, peerNIC := newLinkedService(t, Config{
				MaxConnections: 8,
				MaxUDPSessions: 4,
				UDPMapping:     mapping,
				UDPFiltering:   UDPFilteringEIF,
				UDPIdleTimeout: 5 * time.Second,
			})
			fake := netip.MustParseAddr("198.18.1.10")
			service.SetFakeIP(stubTable{
				domain: "app.example",
				addr:   fake,
				owned:  map[netip.Addr]struct{}{fake: {}},
			})
			var (
				mu   sync.Mutex
				keys []string
			)
			service.setResolveRoute(func(key string) (transport.Transport, error) {
				mu.Lock()
				keys = append(keys, key)
				mu.Unlock()
				return route, nil
			})

			client := dialTUNClient(t, peer, peerNIC, 48300)
			fakeDst := &net.UDPAddr{IP: net.IP(fake.AsSlice()), Port: 443}
			if _, err := client.WriteTo([]byte("hello"), fakeDst); err != nil {
				t.Fatalf("write: %v", err)
			}
			buf := make([]byte, 64)
			_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, from, err := client.ReadFrom(buf)
			if err != nil {
				t.Fatalf("read reply: %v", err)
			}
			if string(buf[:n]) != "hello" {
				t.Fatalf("reply = %q", buf[:n])
			}
			got, ok := from.(*net.UDPAddr)
			if !ok || got.AddrPort() != netip.AddrPortFrom(fake, 443) {
				t.Fatalf("reply source = %v, want %s:443", from, fake)
			}

			targets, sessions := route.snapshot()
			if sessions != 0 {
				t.Fatalf("FakeIP flow opened %d EIM sessions", sessions)
			}
			if len(targets) != 1 || targets[0] != "app.example:443" {
				t.Fatalf("tunnel targets = %v, want [app.example:443]", targets)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(keys) != 1 || keys[0] != "app.example" {
				t.Fatalf("route lookups = %v, want [app.example]", keys)
			}
			service.udpNAT.mu.Lock()
			defer service.udpNAT.mu.Unlock()
			if len(service.udpNAT.sessions) != 0 || len(service.udpNAT.flows) != 0 {
				t.Fatalf("udpNAT holds %d sessions, %d flows for a FakeIP flow",
					len(service.udpNAT.sessions), len(service.udpNAT.flows))
			}
		})
	}
}
