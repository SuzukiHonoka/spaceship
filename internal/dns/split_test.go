package dns

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/dnswire"
	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"github.com/miekg/dns"
)

type scriptedExchanger struct {
	calls atomic.Int32
	fn    func(call int) ([]byte, error)
}

func (e *scriptedExchanger) Exchange(context.Context, []byte, proto.Network, bool) ([]byte, error) {
	n := int(e.calls.Add(1))
	return e.fn(n)
}

func TestSplitRoutesDirectProxyAndBlock(t *testing.T) {
	directHits := 0
	proxyHits := 0
	direct := &scriptedExchanger{fn: func(int) ([]byte, error) {
		directHits++
		return []byte{1}, nil
	}}
	proxy := &scriptedExchanger{fn: func(int) ([]byte, error) {
		proxyHits++
		return []byte{2}, nil
	}}
	match := map[string]router.Egress{
		"direct.example.": router.EgressDirect,
		"proxy.example.":  router.EgressProxy,
		"fwd.example.":    router.EgressForward,
		"block.example.":  router.EgressBlock,
		"drop.example.":   router.EgressBlackHole,
	}
	split, err := NewSplitExchanger(SplitConfig{
		BlockRcode: "nxdomain",
		Direct:     direct,
		Proxy:      proxy,
		Match: func(fqdn string) (router.Egress, bool) {
			egress, ok := match[fqdn]
			return egress, ok
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if wire, err := split.Exchange(context.Background(), mustQuery(t, "direct.example.", dns.TypeA), proto.Network_UDP, false); err != nil || string(wire) != "\x01" {
		t.Fatalf("direct = %q, %v", wire, err)
	}
	if wire, err := split.Exchange(context.Background(), mustQuery(t, "proxy.example.", dns.TypeA), proto.Network_UDP, false); err != nil || string(wire) != "\x02" {
		t.Fatalf("proxy = %q, %v", wire, err)
	}
	if _, err := split.Exchange(context.Background(), mustQuery(t, "fwd.example.", dns.TypeA), proto.Network_UDP, false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"block.example.", "drop.example."} {
		wire, err := split.Exchange(context.Background(), mustQuery(t, name, dns.TypeA), proto.Network_UDP, false)
		if err != nil {
			t.Fatal(err)
		}
		msg := unpack(t, wire)
		if msg.Rcode != dns.RcodeNameError {
			t.Fatalf("%s rcode = %d, want NXDOMAIN", name, msg.Rcode)
		}
	}
	if directHits != 1 || proxyHits != 2 {
		t.Fatalf("direct hits = %d, proxy hits = %d", directHits, proxyHits)
	}
}

func TestSplitFailClosedDoesNotCrossPaths(t *testing.T) {
	direct := &scriptedExchanger{fn: func(int) ([]byte, error) {
		return nil, errors.New("direct down")
	}}
	proxy := &scriptedExchanger{fn: func(int) ([]byte, error) {
		return nil, errors.New("proxy down")
	}}
	split, err := NewSplitExchanger(SplitConfig{
		Direct: direct,
		Proxy:  proxy,
		Match: func(fqdn string) (router.Egress, bool) {
			if fqdn == "direct.example." {
				return router.EgressDirect, true
			}
			if fqdn == "proxy.example." {
				return router.EgressProxy, true
			}
			return "", false
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := split.Exchange(context.Background(), mustQuery(t, "direct.example.", dns.TypeA), proto.Network_UDP, false); err == nil || proxy.calls.Load() != 0 {
		t.Fatalf("direct failure err = %v, proxy calls = %d", err, proxy.calls.Load())
	}
	if _, err := split.Exchange(context.Background(), mustQuery(t, "proxy.example.", dns.TypeA), proto.Network_UDP, false); err == nil || direct.calls.Load() != 1 {
		t.Fatalf("proxy failure err = %v, direct calls = %d", err, direct.calls.Load())
	}
	wire, err := split.Exchange(context.Background(), mustQuery(t, "missing.example.", dns.TypeA), proto.Network_UDP, false)
	if err != nil {
		t.Fatal(err)
	}
	if unpack(t, wire).Rcode != dns.RcodeServerFailure {
		t.Fatalf("unmatched rcode = %d", unpack(t, wire).Rcode)
	}
	if direct.calls.Load() != 1 || proxy.calls.Load() != 1 {
		t.Fatalf("unmatched query contacted an upstream: direct %d proxy %d", direct.calls.Load(), proxy.calls.Load())
	}
}

func TestSplitRefusedRcode(t *testing.T) {
	split, err := NewSplitExchanger(SplitConfig{
		BlockRcode: "refused",
		Direct:     &scriptedExchanger{fn: func(int) ([]byte, error) { return []byte{1}, nil }},
		Proxy:      &scriptedExchanger{fn: func(int) ([]byte, error) { return []byte{1}, nil }},
		Match: func(string) (router.Egress, bool) {
			return router.EgressBlock, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := split.Exchange(context.Background(), mustQuery(t, "block.example.", dns.TypeA), proto.Network_UDP, false)
	if err != nil {
		t.Fatal(err)
	}
	if unpack(t, wire).Rcode != dns.RcodeRefused {
		t.Fatalf("rcode = %d, want REFUSED", unpack(t, wire).Rcode)
	}
}

func TestSplitCacheTTLAndFlush(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var calls atomic.Int32
	direct := &scriptedExchanger{fn: func(int) ([]byte, error) {
		calls.Add(1)
		msg := new(dns.Msg)
		msg.SetReply(parseQueryMsg(t, mustQuery(t, "cached.example.", dns.TypeA)))
		msg.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "cached.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
			A:   net.IPv4(192, 0, 2, 10),
		}}
		return msg.Pack()
	}}
	split, err := NewSplitExchanger(SplitConfig{
		CacheSize: 4,
		Direct:    direct,
		Proxy:     &scriptedExchanger{fn: func(int) ([]byte, error) { return nil, errors.New("proxy") }},
		Match: func(string) (router.Egress, bool) {
			return router.EgressDirect, true
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	query := mustQuery(t, "cached.example.", dns.TypeA)
	if _, err := split.Exchange(context.Background(), query, proto.Network_UDP, false); err != nil {
		t.Fatal(err)
	}
	if _, err := split.Exchange(context.Background(), query, proto.Network_UDP, false); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls within TTL = %d, want 1", calls.Load())
	}
	now = now.Add(31 * time.Second)
	if _, err := split.Exchange(context.Background(), query, proto.Network_UDP, false); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls after TTL = %d, want 2", calls.Load())
	}
	split.Flush()
	if _, err := split.Exchange(context.Background(), query, proto.Network_UDP, false); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatalf("calls after Flush = %d, want 3", calls.Load())
	}
}

func TestDirectAAAAIsSuppressedWithoutDial(t *testing.T) {
	var dials atomic.Int32
	ex, err := NewDirectExchanger("192.0.2.53:53", time.Second, 1)
	if err != nil {
		t.Fatal(err)
	}
	ex.dial = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("should not dial")
	}
	wire, err := ex.Exchange(context.Background(), mustQuery(t, "example.com.", dns.TypeAAAA), proto.Network_UDP, true)
	if err != nil {
		t.Fatal(err)
	}
	msg := unpack(t, wire)
	if msg.Rcode != dns.RcodeSuccess || len(msg.Answer) != 0 {
		t.Fatalf("AAAA filter = rcode %d answers %d", msg.Rcode, len(msg.Answer))
	}
	if dials.Load() != 0 {
		t.Fatalf("AAAA dials = %d", dials.Load())
	}
}

func TestDirectUDPTruncationRetriesTCP(t *testing.T) {
	var networks []string
	ex, err := NewDirectExchanger("192.0.2.53:53", time.Second, 2)
	if err != nil {
		t.Fatal(err)
	}
	ex.dial = func(_ context.Context, network, _ string) (net.Conn, error) {
		networks = append(networks, network)
		client, server := net.Pipe()
		go func() {
			defer func() { _ = server.Close() }()
			conn := &dns.Conn{Conn: server}
			query, err := conn.ReadMsg()
			if err != nil {
				return
			}
			resp := new(dns.Msg)
			resp.SetReply(query)
			if network == "udp" {
				resp.Truncated = true
			} else {
				resp.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5},
					A:   net.IPv4(192, 0, 2, 20),
				}}
			}
			_ = conn.WriteMsg(resp)
		}()
		return client, nil
	}
	wire, err := ex.Exchange(context.Background(), mustQuery(t, "trunc.example.", dns.TypeA), proto.Network_UDP, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(networks) != 2 || networks[0] != "udp" || networks[1] != "tcp" {
		t.Fatalf("networks = %v, want udp then tcp", networks)
	}
	msg := unpack(t, wire)
	if msg.Truncated || len(msg.Answer) != 1 {
		t.Fatalf("tcp retry response truncated=%v answers=%d", msg.Truncated, len(msg.Answer))
	}
}

func TestDirectInFlightIsBounded(t *testing.T) {
	release := make(chan struct{})
	var dials atomic.Int32
	ex, err := NewDirectExchanger("192.0.2.53:53", 2*time.Second, 1)
	if err != nil {
		t.Fatal(err)
	}
	ex.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		dials.Add(1)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, errors.New("stopped")
	}
	query := mustQuery(t, "slow.example.", dns.TypeA)
	done := make(chan struct{})
	go func() {
		_, _ = ex.Exchange(context.Background(), query, proto.Network_UDP, false)
		close(done)
	}()
	deadline := time.Now().Add(time.Second)
	for dials.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = ex.Exchange(ctx, query, proto.Network_UDP, false)
	if err == nil {
		t.Fatal("saturated lookup returned success")
	}
	if dials.Load() != 1 {
		t.Fatalf("dials = %d, want 1 while the first lookup holds the slot", dials.Load())
	}
	close(release)
	<-done
}

func TestDirectUpstreamError(t *testing.T) {
	ex, err := NewDirectExchanger("192.0.2.53:53", time.Second, 1)
	if err != nil {
		t.Fatal(err)
	}
	ex.dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("network down")
	}
	_, err = ex.Exchange(context.Background(), mustQuery(t, "down.example.", dns.TypeA), proto.Network_UDP, false)
	if err == nil {
		t.Fatal("upstream failure returned a response")
	}
}

func mustQuery(t *testing.T, name string, qtype uint16) []byte {
	t.Helper()
	msg := new(dns.Msg)
	msg.SetQuestion(name, qtype)
	wire, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func unpack(t *testing.T, wire []byte) *dns.Msg {
	t.Helper()
	msg := new(dns.Msg)
	if err := msg.Unpack(wire); err != nil {
		t.Fatal(err)
	}
	return msg
}

func parseQueryMsg(t *testing.T, wire []byte) *dns.Msg {
	t.Helper()
	msg, err := dnswire.ParseQuery(wire)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}
