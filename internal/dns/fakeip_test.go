package dns

import (
	"context"
	"net/netip"
	"testing"
	"time"

	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"github.com/miekg/dns"
)

type recordExchanger struct {
	calls int
	last  uint16
}

func (e *recordExchanger) Exchange(_ context.Context, wire []byte, _ proto.Network, _ bool) ([]byte, error) {
	e.calls++
	msg := new(dns.Msg)
	if err := msg.Unpack(wire); err == nil && len(msg.Question) == 1 {
		e.last = msg.Question[0].Qtype
	}
	resp := new(dns.Msg)
	resp.SetReply(msg)
	return resp.Pack()
}

func testPool(t *testing.T, n int) *Pool {
	t.Helper()
	pool, err := NewPool(PoolConfig{
		Prefix4:    netip.MustParsePrefix("198.18.0.0/15"),
		Prefix6:    netip.MustParsePrefix("fc00::/18"),
		MaxEntries: n,
		Reserved:   []netip.Addr{netip.MustParseAddr("198.18.0.1"), netip.MustParseAddr("198.18.0.2")},
	})
	if err != nil {
		t.Fatal(err)
	}
	return pool
}

func TestFakeIPLookupEvictAndSkipReserved(t *testing.T) {
	pool := testPool(t, 2)
	v4, v6, has6 := pool.Assign("Alpha.Example")
	if !has6 || !v4.Is4() || !v6.Is6() {
		t.Fatalf("assign = %s %s has6=%v", v4, v6, has6)
	}
	if v4 == netip.MustParseAddr("198.18.0.1") || v4 == netip.MustParseAddr("198.18.0.2") {
		t.Fatalf("reserved address handed out: %s", v4)
	}
	again, _, _ := pool.Assign("alpha.example.")
	if again != v4 {
		t.Fatalf("second assign = %s, want %s", again, v4)
	}
	if domain, ok := pool.Lookup(v4); !ok || domain != "alpha.example" {
		t.Fatalf("lookup = %q %v", domain, ok)
	}
	pool.Assign("b.example")
	pool.Assign("c.example")
	if domain, ok := pool.Lookup(v4); ok && domain == "alpha.example" {
		t.Fatal("evicted domain still owns its address")
	}
	if !pool.Contains(v4) {
		t.Fatal("evicted address left the pool")
	}
	if pool.Contains(netip.MustParseAddr("198.18.0.1")) {
		t.Fatal("interface address is treated as a fake-ip")
	}
}

// TestFakeIPContainsWholeRange covers addresses the pool never allocates:
// beyond max entries, or handed out by an earlier run with a larger pool.
func TestFakeIPContainsWholeRange(t *testing.T) {
	pool := testPool(t, 2)
	for _, s := range []string{"198.18.0.0", "198.18.100.5", "198.19.255.255", "::ffff:198.18.100.5", "fc00::1:5", "fc00:3fff::1"} {
		addr := netip.MustParseAddr(s)
		if domain, ok := pool.Lookup(addr); ok {
			t.Fatalf("unallocated %s mapped to %q", s, domain)
		}
		if !pool.Contains(addr) {
			t.Fatalf("unallocated %s inside the range is outside the pool", s)
		}
	}
	for _, s := range []string{"198.18.0.1", "198.18.0.2", "198.20.0.1", "198.17.255.255", "8.8.8.8", "fc00:4000::1", "2001:db8::1"} {
		if pool.Contains(netip.MustParseAddr(s)) {
			t.Fatalf("%s is treated as a fake-ip", s)
		}
	}

	v4only, err := NewPool(PoolConfig{Prefix4: netip.MustParsePrefix("198.18.0.0/15"), MaxEntries: 2})
	if err != nil {
		t.Fatal(err)
	}
	if v4only.Contains(netip.MustParseAddr("fc00::1:5")) {
		t.Fatal("ipv4-only pool contains an ipv6 address")
	}
}

func TestFakeIPFlushMakesAddressesStale(t *testing.T) {
	pool := testPool(t, 4)
	v4, v6, _ := pool.Assign("alpha.example")
	pool.Flush()
	for _, addr := range []netip.Addr{v4, v6} {
		if domain, ok := pool.Lookup(addr); ok {
			t.Fatalf("flushed %s still maps to %q", addr, domain)
		}
		if !pool.Contains(addr) {
			t.Fatalf("flushed %s left the pool", addr)
		}
	}
	again, _, _ := pool.Assign("beta.example")
	if domain, ok := pool.Lookup(again); !ok || domain != "beta.example" {
		t.Fatalf("assign after flush: lookup = %q %v", domain, ok)
	}
	var nilPool *Pool
	nilPool.Flush()
}

func TestFakeIPExchangerAnswersAndSkips(t *testing.T) {
	pool := testPool(t, 8)
	inner := &recordExchanger{}
	ex := NewFakeIPExchanger(inner, pool, Policy{
		TTL:         time.Second,
		Skip:        []string{"*.internal"},
		ServerHosts: []string{"edge.example"},
		Bypass: func(name string) bool {
			return name == "direct.example" || name == "blocked.example"
		},
	})
	query := func(name string, qtype uint16) *dns.Msg {
		t.Helper()
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(name), qtype)
		wire, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		respWire, err := ex.Exchange(context.Background(), wire, proto.Network_UDP, false)
		if err != nil {
			t.Fatal(err)
		}
		resp := new(dns.Msg)
		if err := resp.Unpack(respWire); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	a := query("www.example.com", dns.TypeA)
	if len(a.Answer) != 1 || a.Answer[0].Header().Rrtype != dns.TypeA {
		t.Fatalf("A answer = %+v", a.Answer)
	}
	if a.Answer[0].Header().Ttl != 1 {
		t.Fatalf("ttl = %d", a.Answer[0].Header().Ttl)
	}
	https := query("www.example.com", dns.TypeHTTPS)
	if len(https.Answer) != 0 || len(https.Extra) != 0 {
		t.Fatalf("HTTPS leaked an address: %+v extra %+v", https.Answer, https.Extra)
	}
	before := inner.calls
	query("printer.local", dns.TypeA)
	query("direct.example", dns.TypeA)
	query("edge.example", dns.TypeA)
	query("app.internal", dns.TypeA)
	query("blocked.example", dns.TypeA)
	query("blocked.example", dns.TypeAAAA)
	query("blocked.example", dns.TypeHTTPS)
	if inner.calls != before+7 {
		t.Fatalf("inner calls = %d, want %d", inner.calls, before+7)
	}
	if _, ok := pool.byDomain["blocked.example"]; ok {
		t.Fatal("a bypassed name was assigned a virtual address")
	}
	before = inner.calls
	query("www.example.com", dns.TypeAAAA)
	if inner.calls != before {
		t.Fatal("AAAA of an eligible name was forwarded")
	}
	before = inner.calls
	query("www.example.com", dns.TypeTXT)
	if inner.calls != before+1 {
		t.Fatal("TXT was not forwarded")
	}
}

func TestFakeIPExchangerBlocksIPv6(t *testing.T) {
	pool := testPool(t, 4)
	inner := &recordExchanger{}
	ex := NewFakeIPExchanger(inner, pool, Policy{TTL: time.Second})
	msg := new(dns.Msg)
	msg.SetQuestion("www.example.com.", dns.TypeAAAA)
	wire, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ex.Exchange(context.Background(), wire, proto.Network_UDP, true); err != nil {
		t.Fatal(err)
	}
	if inner.calls != 1 || inner.last != dns.TypeAAAA {
		t.Fatalf("blocked AAAA calls = %d type %d", inner.calls, inner.last)
	}
}
