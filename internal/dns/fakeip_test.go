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
	var unused netip.Addr
	for addr, idx := range pool.owned {
		if !pool.slots[idx].used {
			unused = addr
			break
		}
	}
	if !unused.IsValid() {
		// The pool is full; clear one slot the way a restart would.
		pool.mu.Lock()
		idx := pool.byAddr[v4]
		slot := &pool.slots[idx]
		delete(pool.byDomain, slot.domain)
		delete(pool.byAddr, slot.addr4)
		if pool.has6 {
			delete(pool.byAddr, slot.addr6)
		}
		slot.used = false
		unused = slot.addr4
		pool.mu.Unlock()
	}
	if domain, ok := pool.Lookup(unused); ok || domain != "" || !pool.Contains(unused) {
		t.Fatalf("stale %s lookup=%q %v contains=%v", unused, domain, ok, pool.Contains(unused))
	}
	if pool.Contains(netip.MustParseAddr("198.18.0.1")) {
		t.Fatal("interface address is treated as a fake-ip")
	}
}

func TestFakeIPExchangerAnswersAndSkips(t *testing.T) {
	pool := testPool(t, 8)
	inner := &recordExchanger{}
	ex := NewFakeIPExchanger(inner, pool, Policy{
		TTL:         time.Second,
		Skip:        []string{"*.internal"},
		ServerHosts: []string{"edge.example"},
		Direct: func(name string) bool {
			return name == "direct.example"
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
	if inner.calls != before+4 {
		t.Fatalf("inner calls = %d, want %d", inner.calls, before+4)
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
