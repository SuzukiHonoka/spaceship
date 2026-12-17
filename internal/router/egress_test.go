package router

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/blackhole"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/direct"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/forward"
)

// TestEgressSupportsUDPMatchesTransports guards SupportsUDP against drifting from
// the transports that actually implement transport.PacketDialer.
//
// EgressProxy is excluded because constructing it checks out a pooled gRPC
// connection; it is covered by a compile-time assertion in the rpc client
// package instead.
func TestEgressSupportsUDPMatchesTransports(t *testing.T) {
	for _, egress := range []Egress{EgressDirect, EgressForward, EgressBlackHole} {
		tr, err := egress.GetTransport()
		if err != nil {
			t.Fatalf("%s: GetTransport() error = %v", egress, err)
		}
		_, isPacketDialer := tr.(transport.PacketDialer)
		if got := egress.SupportsUDP(); got != isPacketDialer {
			t.Errorf("%s: SupportsUDP() = %v, but implements PacketDialer = %v",
				egress, got, isPacketDialer)
		}
		if err := tr.Close(); err != nil {
			t.Errorf("%s: Close() error = %v", egress, err)
		}
	}
}

func TestIPBlockDecisive(t *testing.T) {
	if err := SetRoutes(Routes{
		{MatchType: TypeCIDR, Sources: []string{"::/0"}, Destination: EgressBlock},
		{MatchType: TypeCIDR, Sources: []string{"127.0.0.1/32"}, Destination: EgressBlock},
		{MatchType: TypeDefault, Destination: EgressDirect},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
	})
	if !IPBlockDecisive("127.0.0.1") {
		t.Fatal("127.0.0.1 was not blocked")
	}
	if IPBlockDecisive("203.0.113.10") {
		t.Fatal("an address outside the block rule was blocked")
	}

	if err := SetRoutes(Routes{
		{MatchType: TypeExact, Sources: []string{"sniff.example"}, Destination: EgressDirect},
		{MatchType: TypeCIDR, Sources: []string{"203.0.113.0/24"}, Destination: EgressBlock},
	}); err != nil {
		t.Fatal(err)
	}
	if IPBlockDecisive("203.0.113.10") {
		t.Fatal("a CIDR block behind a name rule was treated as decided")
	}

	if err := SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressBlock}}); err != nil {
		t.Fatal(err)
	}
	if !IPBlockDecisive("127.0.0.1") {
		t.Fatal("a default block route did not refuse the IP")
	}
}

func TestIPNeedsSniff(t *testing.T) {
	tests := []struct {
		name   string
		routes Routes
		ip     string
		want   bool
	}{
		{
			name:   "default direct",
			routes: Routes{{MatchType: TypeDefault, Destination: EgressDirect}},
			ip:     "127.0.0.1",
			want:   false,
		},
		{
			name:   "default block",
			routes: Routes{{MatchType: TypeDefault, Destination: EgressBlock}},
			ip:     "127.0.0.1",
			want:   false,
		},
		{
			name:   "default proxy",
			routes: Routes{{MatchType: TypeDefault, Destination: EgressProxy}},
			ip:     "127.0.0.1",
			want:   true,
		},
		{
			name: "name rule before default proxy",
			routes: Routes{
				{MatchType: TypeExact, Sources: []string{"sniff.example"}, Destination: EgressDirect},
				{MatchType: TypeDefault, Destination: EgressProxy},
			},
			ip:   "127.0.0.1",
			want: true,
		},
		{
			name: "matching CIDR direct",
			routes: Routes{
				{MatchType: TypeCIDR, Sources: []string{"127.0.0.1/32"}, Destination: EgressDirect},
				{MatchType: TypeDefault, Destination: EgressProxy},
			},
			ip:   "127.0.0.1",
			want: false,
		},
		{
			name: "matching CIDR proxy",
			routes: Routes{
				{MatchType: TypeCIDR, Sources: []string{"10.0.0.0/8"}, Destination: EgressProxy},
				{MatchType: TypeDefault, Destination: EgressDirect},
			},
			ip:   "10.1.2.3",
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := SetRoutes(tt.routes); err != nil {
				t.Fatalf("SetRoutes() error = %v", err)
			}
			t.Cleanup(func() {
				_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
			})
			if got := IPNeedsSniff(tt.ip); got != tt.want {
				t.Fatalf("IPNeedsSniff(%s) = %v, want %v", tt.ip, got, tt.want)
			}
		})
	}
}

func TestIPNeedsSniffHonorsNamedOutboundsAndMode(t *testing.T) {
	t.Cleanup(func() {
		SetOutboundMode(ModeRule)
		SetDefaultOutbound("")
		_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
	})
	if err := SetRoutes(Routes{{MatchType: TypeDefault, Destination: Egress("tokyo")}}); err != nil {
		t.Fatal(err)
	}
	if !IPNeedsSniff("8.8.8.8") {
		t.Fatal("named outbound skipped sniff")
	}
	if !AdmitProxyFirst("8.8.8.8") {
		t.Fatal("named outbound was not admitted as a tunnel")
	}
	egress, ok := tunnelToAdmit("8.8.8.8")
	if !ok || egress != Egress("tokyo") {
		t.Fatalf("tunnelToAdmit = %q %v", egress, ok)
	}

	SetOutboundMode(ModeDirect)
	if err := SetRoutes(Routes{
		{MatchType: TypeCIDR, Sources: []string{"::/0"}, Destination: EgressBlock},
		{MatchType: TypeDefault, Destination: EgressProxy},
	}); err != nil {
		t.Fatal(err)
	}
	if IPNeedsSniff("8.8.8.8") || AdmitProxyFirst("8.8.8.8") {
		t.Fatal("ModeDirect sniffed or admitted a public IP")
	}
	if IPNeedsSniff("2001:db8::1") || !IPBlockDecisive("2001:db8::1") {
		t.Fatal("ModeDirect weakened the IPv6 block")
	}

	SetOutboundMode(ModeGlobal)
	SetDefaultOutbound("tokyo")
	if err := SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}}); err != nil {
		t.Fatal(err)
	}
	if !IPNeedsSniff("8.8.8.8") || !AdmitProxyFirst("8.8.8.8") {
		t.Fatal("ModeGlobal did not sniff a public direct IP")
	}
	if got, ok := tunnelToAdmit("8.8.8.8"); !ok || got != Egress("tokyo") {
		t.Fatalf("ModeGlobal tunnel = %q %v", got, ok)
	}
	if IPNeedsSniff("192.168.1.5") || AdmitProxyFirst("192.168.1.5") {
		t.Fatal("ModeGlobal sniffed LAN")
	}
}

func TestAdmitProxyFirst(t *testing.T) {
	tests := []struct {
		name   string
		routes Routes
		ip     string
		want   bool
	}{
		{
			name:   "default proxy",
			routes: Routes{{MatchType: TypeDefault, Destination: EgressProxy}},
			ip:     "127.0.0.1",
			want:   true,
		},
		{
			name:   "default direct",
			routes: Routes{{MatchType: TypeDefault, Destination: EgressDirect}},
			ip:     "127.0.0.1",
			want:   false,
		},
		{
			name:   "default block",
			routes: Routes{{MatchType: TypeDefault, Destination: EgressBlock}},
			ip:     "127.0.0.1",
			want:   false,
		},
		{
			name: "ipv6 block then default proxy",
			routes: Routes{
				{MatchType: TypeCIDR, Sources: []string{"::/0"}, Destination: EgressBlock},
				{MatchType: TypeDefault, Destination: EgressProxy},
			},
			ip:   "127.0.0.2",
			want: true,
		},
		{
			name: "exact proxy does not match the IP",
			routes: Routes{
				{MatchType: TypeCIDR, Sources: []string{"::/0"}, Destination: EgressBlock},
				{MatchType: TypeExact, Sources: []string{"sniff.example"}, Destination: EgressProxy},
			},
			ip:   "127.0.0.2",
			want: true,
		},
		{
			name: "name rule can select direct",
			routes: Routes{
				{MatchType: TypeExact, Sources: []string{"sniff.example"}, Destination: EgressDirect},
				{MatchType: TypeDefault, Destination: EgressProxy},
			},
			ip:   "127.0.0.1",
			want: false,
		},
		{
			name: "name blocks then default proxy",
			routes: Routes{
				{MatchType: TypeExact, Sources: []string{"exact-blocked.test"}, Destination: EgressBlock},
				{MatchType: TypeDomain, Sources: []string{"domain-blocked.test"}, Destination: EgressBlock},
				{MatchType: TypeCIDR, Sources: []string{"198.51.100.0/24"}, Destination: EgressBlock},
				{MatchType: TypeDefault, Destination: EgressProxy},
			},
			ip:   "127.0.0.1",
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := SetRoutes(tt.routes); err != nil {
				t.Fatalf("SetRoutes() error = %v", err)
			}
			t.Cleanup(func() {
				_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
			})
			if got := AdmitProxyFirst(tt.ip); got != tt.want {
				t.Fatalf("AdmitProxyFirst(%s) = %v, want %v", tt.ip, got, tt.want)
			}
		})
	}
}

func TestTransportNameMatchesTransport(t *testing.T) {
	if EgressProxy.TransportName() != "rpc" {
		t.Fatalf("proxy TransportName() = %q, want rpc", EgressProxy.TransportName())
	}
	if EgressBlock.TransportName() != "block" {
		t.Fatalf("block TransportName() = %q, want block", EgressBlock.TransportName())
	}
	for _, egress := range []Egress{EgressDirect, EgressForward, EgressBlackHole} {
		tr, err := egress.GetTransport()
		if err != nil {
			t.Fatalf("%s: GetTransport() error = %v", egress, err)
		}
		if egress.TransportName() != tr.String() {
			t.Errorf("%s: TransportName() = %q, transport String() = %q", egress, egress.TransportName(), tr)
		}
		if err := tr.Close(); err != nil {
			t.Errorf("%s: Close() error = %v", egress, err)
		}
	}
}

func TestMatchEgressAgreesWithGetRoute(t *testing.T) {
	if err := SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressBlock}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
	})
	egress, err := MatchEgress("127.0.0.1", "")
	if err != nil {
		t.Fatalf("MatchEgress() error = %v", err)
	}
	if egress != EgressBlock {
		t.Fatalf("MatchEgress() = %s, want block", egress)
	}
	if _, err := GetRoute("127.0.0.1"); !errors.Is(err, transport.ErrBlocked) {
		t.Fatalf("GetRoute() error = %v, want blocked", err)
	}
}

func TestDialHost(t *testing.T) {
	const (
		ip   = "203.0.113.10"
		name = "sniff.example"
	)
	tests := []struct {
		name  string
		route transport.Transport
		host  string
		want  string
	}{
		{name: "direct keeps the client IP", route: direct.New(), host: name, want: ip},
		{name: "blackhole keeps the client IP", route: blackhole.New(), host: name, want: ip},
		{name: "forward resolves the name", route: forward.New(), host: name, want: name},
		{name: "empty name keeps the client IP", route: forward.New(), want: ip},
		{name: "nil route keeps the client IP", host: name, want: ip},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := DialHost(tt.route, ip, tt.host); got != tt.want {
				t.Fatalf("DialHost() = %q, want %q", got, tt.want)
			}
		})
	}
	if HostForEgress(EgressDirect, ip, name) != ip || HostForEgress(EgressBlackHole, ip, name) != ip {
		t.Fatal("direct and blackhole HostForEgress did not keep the client IP")
	}
	if HostForEgress(EgressProxy, ip, name) != name || HostForEgress(EgressForward, ip, name) != name {
		t.Fatal("proxy and forward HostForEgress did not keep the recovered name")
	}
	if HostForEgress(EgressProxy, ip, "") != ip {
		t.Fatal("an empty name did not keep the client IP")
	}
}

// TestAnyRouteSupportsUDP covers the capability check that refuses SOCKS5 UDP
// ASSOCIATE when no installed route could carry a datagram.
func TestAnyRouteSupportsUDP(t *testing.T) {
	tests := []struct {
		name   string
		routes Routes
		want   bool
	}{
		{"direct", Routes{{MatchType: TypeDefault, Destination: EgressDirect}}, true},
		{"proxy", Routes{{MatchType: TypeDefault, Destination: EgressProxy}}, true},
		{"forward only", Routes{{MatchType: TypeDefault, Destination: EgressForward}}, false},
		{"blackhole only", Routes{{MatchType: TypeDefault, Destination: EgressBlackHole}}, false},
		{"block only", Routes{{MatchType: TypeDefault, Destination: EgressBlock}}, false},
		{"mixed keeps capability", Routes{
			{MatchType: TypeCIDR, Sources: []string{"10.0.0.0/8"}, Destination: EgressBlackHole},
			{MatchType: TypeDefault, Destination: EgressDirect},
		}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := SetRoutes(tt.routes); err != nil {
				t.Fatalf("SetRoutes() error = %v", err)
			}
			if got := AnyRouteSupportsUDP(); got != tt.want {
				t.Errorf("AnyRouteSupportsUDP() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestRecoveredNameCannotOpenBlockedAddress guards against a client reaching a
// blocked IP by sending the name of an earlier direct rule in its first flight:
// direct dials the client's IP, not the name.
func TestRecoveredNameCannotOpenBlockedAddress(t *testing.T) {
	const (
		ip      = "203.0.113.10"
		allowed = "allowed.example"
	)
	tests := []struct {
		name   string
		routes Routes
		want   Egress
	}{
		{
			name: "cidr block outranks a direct name rule",
			routes: Routes{
				{MatchType: TypeExact, Sources: []string{allowed}, Destination: EgressDirect},
				{MatchType: TypeCIDR, Sources: []string{"203.0.113.0/24"}, Destination: EgressBlock},
			},
			want: EgressBlock,
		},
		{
			name: "exact address block outranks a direct name rule",
			routes: Routes{
				{MatchType: TypeExact, Sources: []string{allowed}, Destination: EgressDirect},
				{MatchType: TypeExact, Sources: []string{ip}, Destination: EgressBlock},
			},
			want: EgressBlock,
		},
		{
			name: "an earlier address rule that allows the IP still decides",
			routes: Routes{
				{MatchType: TypeExact, Sources: []string{allowed}, Destination: EgressDirect},
				{MatchType: TypeCIDR, Sources: []string{ip + "/32"}, Destination: EgressDirect},
				{MatchType: TypeCIDR, Sources: []string{"203.0.113.0/24"}, Destination: EgressBlock},
			},
			want: EgressDirect,
		},
		{
			name: "an unblocked address goes direct by name",
			routes: Routes{
				{MatchType: TypeExact, Sources: []string{allowed}, Destination: EgressDirect},
				{MatchType: TypeCIDR, Sources: []string{"198.51.100.0/24"}, Destination: EgressBlock},
				{MatchType: TypeDefault, Destination: EgressProxy},
			},
			want: EgressDirect,
		},
		{
			// An allowlist of names in front of a default block is not a
			// statement about any address, so it keeps admitting its names.
			name: "default block does not refuse an allowlisted name",
			routes: Routes{
				{MatchType: TypeExact, Sources: []string{allowed}, Destination: EgressDirect},
				{MatchType: TypeDefault, Destination: EgressBlock},
			},
			want: EgressDirect,
		},
		{
			// Proxy dials the name, so the blocked address is never reached.
			name: "proxy by name is unaffected",
			routes: Routes{
				{MatchType: TypeExact, Sources: []string{allowed}, Destination: EgressProxy},
				{MatchType: TypeCIDR, Sources: []string{"203.0.113.0/24"}, Destination: EgressBlock},
			},
			want: EgressProxy,
		},
	}
	t.Cleanup(func() { _ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}}) })
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := SetRoutes(tc.routes); err != nil {
				t.Fatal(err)
			}
			// The second lookup is served from the route cache.
			for range 2 {
				got, err := MatchEgress(ip, allowed)
				if err != nil {
					t.Fatalf("MatchEgress() error = %v", err)
				}
				if got != tc.want {
					t.Fatalf("MatchEgress() = %s, want %s", got, tc.want)
				}
			}
			if tc.want == EgressProxy {
				return // GetRouteObserved would check a tunnel out of the pool.
			}
			tr, err := GetRouteObserved(ip, allowed)
			if tc.want == EgressBlock {
				if !errors.Is(err, transport.ErrBlocked) {
					t.Fatalf("GetRouteObserved() = %v, %v; want ErrBlocked", tr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("GetRouteObserved() error = %v", err)
			}
			_ = tr.Close()
		})
	}
}

type fakeAdmittedSession struct {
	closed bool
}

func (f *fakeAdmittedSession) String() string { return "fake-admitted" }
func (f *fakeAdmittedSession) Dial(string, string) (net.Conn, error) {
	return nil, errors.New("unused")
}
func (f *fakeAdmittedSession) Close() error { f.closed = true; return nil }
func (f *fakeAdmittedSession) Proxy(context.Context, string, chan<- string, io.Writer, io.Reader) error {
	return nil
}

func TestEgressHelpersAndDialEgress(t *testing.T) {
	if got := DialHost(&direct.Direct{}, "1.2.3.4", "example.com"); got != "1.2.3.4" {
		t.Fatalf("DialHost(direct) = %q, want IP", got)
	}
	if got := DialHost(&blackhole.BlackHole{}, "1.2.3.4", "example.com"); got != "1.2.3.4" {
		t.Fatalf("DialHost(blackhole) = %q, want IP", got)
	}
	if got := DialHost(&forward.Forward{}, "1.2.3.4", "example.com"); got != "example.com" {
		t.Fatalf("DialHost(forward) = %q, want hostname", got)
	}
	if got := DialHost(&forward.Forward{}, "1.2.3.4", ""); got != "1.2.3.4" {
		t.Fatalf("DialHost(empty name) = %q, want IP", got)
	}

	if got := HostForEgress(EgressDirect, "1.2.3.4", "example.com"); got != "1.2.3.4" {
		t.Fatalf("HostForEgress(direct) = %q", got)
	}
	if got := HostForEgress(EgressProxy, "1.2.3.4", "example.com"); got != "example.com" {
		t.Fatalf("HostForEgress(proxy) = %q", got)
	}

	if EgressDirect.TransportName() != direct.TransportName ||
		EgressProxy.TransportName() == "" ||
		EgressForward.TransportName() != forward.TransportName ||
		EgressBlackHole.TransportName() != blackhole.TransportName ||
		Egress("custom").TransportName() != "custom" {
		t.Fatal("TransportName returned unexpected values")
	}

	if _, err := EgressUnknown.GetTransport(); err == nil {
		t.Fatal("EgressUnknown.GetTransport expected error")
	}
	if _, err := EgressBlock.GetTransport(); !errors.Is(err, transport.ErrBlocked) {
		t.Fatalf("EgressBlock.GetTransport = %v, want ErrBlocked", err)
	}
	if _, err := Egress("bogus").GetTransport(); err == nil {
		t.Fatal("unimplemented egress expected error")
	}

	if _, err := AdmitProxy(context.Background()); err == nil {
		t.Fatal("AdmitProxy expected error when RPC pool is uninitialized")
	}

	// DialEgress with admitted session and EgressProxy calls Proxy on admitted directly.
	admitted := &fakeAdmittedSession{}
	if err := DialEgress(context.Background(), admitted, EgressProxy, "example.com:80", nil, io.Discard, strings.NewReader("")); err != nil {
		t.Fatalf("DialEgress(EgressProxy) error = %v", err)
	}
	if admitted.closed {
		t.Fatal("DialEgress(EgressProxy) should not prematurely close admitted before Proxy")
	}

	// DialEgress with non-proxy egress closes admitted and uses the target egress transport.
	admitted2 := &fakeAdmittedSession{}
	if err := DialEgress(context.Background(), admitted2, EgressBlackHole, "example.com:80", make(chan string, 1), io.Discard, strings.NewReader("")); err != nil {
		t.Fatalf("DialEgress(EgressBlackHole) error = %v", err)
	}
	if !admitted2.closed {
		t.Fatal("DialEgress(EgressBlackHole) did not close unused admitted session")
	}
}
