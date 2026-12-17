package dns

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/SuzukiHonoka/spaceship/v2/internal/dnswire"
	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"github.com/miekg/dns"
)

type scriptedExchanger struct {
	calls atomic.Int32
	fn    func(call int, wire []byte) ([]byte, error)
}

func (e *scriptedExchanger) Exchange(_ context.Context, wire []byte, _ proto.Network, _ bool) ([]byte, error) {
	n := int(e.calls.Add(1))
	return e.fn(n, wire)
}

func TestSplitRoutesDirectProxyAndBlock(t *testing.T) {
	directHits := 0
	proxyHits := 0
	direct := &scriptedExchanger{fn: func(int, []byte) ([]byte, error) {
		directHits++
		return []byte{1}, nil
	}}
	proxy := &scriptedExchanger{fn: func(int, []byte) ([]byte, error) {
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
	direct := &scriptedExchanger{fn: func(int, []byte) ([]byte, error) {
		return nil, errors.New("direct down")
	}}
	proxy := &scriptedExchanger{fn: func(int, []byte) ([]byte, error) {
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
		Direct:     &scriptedExchanger{fn: func(int, []byte) ([]byte, error) { return []byte{1}, nil }},
		Proxy:      &scriptedExchanger{fn: func(int, []byte) ([]byte, error) { return []byte{1}, nil }},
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
	direct := &scriptedExchanger{fn: func(_ int, wire []byte) ([]byte, error) {
		calls.Add(1)
		msg := new(dns.Msg)
		msg.SetReply(parseQueryMsg(t, wire))
		msg.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "cached.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
			A:   net.IPv4(192, 0, 2, 10),
		}}
		return msg.Pack()
	}}
	split, err := NewSplitExchanger(SplitConfig{
		CacheSize: 4,
		Direct:    direct,
		Proxy:     &scriptedExchanger{fn: func(int, []byte) ([]byte, error) { return nil, errors.New("proxy") }},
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
	now = now.Add(10 * time.Second)
	second := append([]byte(nil), query...)
	second[0], second[1] = 0x12, 0x34
	cached, err := split.Exchange(context.Background(), second, proto.Network_UDP, false)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls within TTL = %d, want 1", calls.Load())
	}
	if cached[0] != 0x12 || cached[1] != 0x34 {
		t.Fatalf("cached id = %x%x, want 1234", cached[0], cached[1])
	}
	if ttl := unpack(t, cached).Answer[0].Header().Ttl; ttl != 20 {
		t.Fatalf("cached ttl = %d, want 20 after 10s", ttl)
	}
	now = now.Add(21 * time.Second)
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

func TestSplitDoesNotCacheFailureOrCollideTypes(t *testing.T) {
	var calls atomic.Int32
	direct := &scriptedExchanger{fn: func(_ int, wire []byte) ([]byte, error) {
		n := calls.Add(1)
		query := parseQueryMsg(t, wire)
		msg := new(dns.Msg)
		msg.SetReply(query)
		if n == 1 {
			msg.Rcode = dns.RcodeServerFailure
			msg.Ns = []dns.RR{&dns.SOA{
				Hdr:    dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
				Ns:     "ns.example.",
				Mbox:   "host.example.",
				Minttl: 60,
			}}
		} else {
			msg.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
				A:   net.IPv4(192, 0, 2, 9),
			}}
		}
		return msg.Pack()
	}}
	split, err := NewSplitExchanger(SplitConfig{
		CacheSize: 4,
		Direct:    direct,
		Proxy:     &scriptedExchanger{fn: func(int, []byte) ([]byte, error) { return nil, errors.New("proxy") }},
		Match: func(string) (router.Egress, bool) {
			return router.EgressDirect, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	query := mustQuery(t, "fail.example.", dns.TypeA)
	if _, err := split.Exchange(context.Background(), query, proto.Network_UDP, false); err != nil {
		t.Fatal(err)
	}
	if _, err := split.Exchange(context.Background(), query, proto.Network_UDP, false); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("SERVFAIL calls = %d, want 2", calls.Load())
	}

	calls.Store(0)
	unknown := new(dns.Msg)
	unknown.SetQuestion("typed.example.", 65534)
	wire, err := unknown.Pack()
	if err != nil {
		t.Fatal(err)
	}
	a := mustQuery(t, "typed.example.", dns.TypeA)
	if _, err := split.Exchange(context.Background(), a, proto.Network_UDP, false); err != nil {
		t.Fatal(err)
	}
	if _, err := split.Exchange(context.Background(), wire, proto.Network_UDP, false); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("distinct qtype calls = %d, want 2", calls.Load())
	}
}

func TestSplitLegacyFallbackStaysOnProxyNames(t *testing.T) {
	var directCalls, legacyCalls atomic.Int32
	direct := &scriptedExchanger{fn: func(_ int, wire []byte) ([]byte, error) {
		directCalls.Add(1)
		msg := new(dns.Msg)
		msg.SetReply(parseQueryMsg(t, wire))
		msg.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "direct.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5},
			A:   net.IPv4(192, 0, 2, 8),
		}}
		return msg.Pack()
	}}
	proxy := newLegacyFallbackExchanger(&scriptedExchanger{fn: func(int, []byte) ([]byte, error) {
		return nil, status.Error(codes.Unimplemented, "old server")
	}}, fakeLegacyResolver{resolve: func(context.Context, *dns.Msg, bool) ([]dns.RR, int, error) {
		legacyCalls.Add(1)
		return nil, dns.RcodeSuccess, nil
	}})
	split, err := NewSplitExchanger(SplitConfig{
		Direct: direct,
		Proxy:  proxy,
		Match: func(name string) (router.Egress, bool) {
			if name == "direct.example." {
				return router.EgressDirect, true
			}
			return router.EgressProxy, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := split.Exchange(context.Background(), mustQuery(t, "proxy.example.", dns.TypeA), proto.Network_UDP, false); err != nil {
		t.Fatal(err)
	}
	if _, err := split.Exchange(context.Background(), mustQuery(t, "proxy.example.", dns.TypeA), proto.Network_UDP, false); err != nil {
		t.Fatal(err)
	}
	wire, err := split.Exchange(context.Background(), mustQuery(t, "direct.example.", dns.TypeA), proto.Network_UDP, false)
	if err != nil {
		t.Fatal(err)
	}
	if unpack(t, wire).Answer[0].Header().Rrtype != dns.TypeA {
		t.Fatal("direct name was answered by the legacy tunnel path")
	}
	if directCalls.Load() != 1 || legacyCalls.Load() != 2 {
		t.Fatalf("direct=%d legacy=%d", directCalls.Load(), legacyCalls.Load())
	}
}

func TestSplitCacheSeparatesUDPBufferSizes(t *testing.T) {
	var calls atomic.Int32
	direct := &scriptedExchanger{fn: func(_ int, wire []byte) ([]byte, error) {
		calls.Add(1)
		query := parseQueryMsg(t, wire)
		msg := new(dns.Msg)
		msg.SetReply(query)
		msg.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
			A:   net.IPv4(192, 0, 2, 7),
		}}
		return msg.Pack()
	}}
	split, err := NewSplitExchanger(SplitConfig{
		CacheSize: 4,
		Direct:    direct,
		Proxy:     &scriptedExchanger{fn: func(int, []byte) ([]byte, error) { return nil, errors.New("proxy") }},
		Match: func(string) (router.Egress, bool) {
			return router.EgressDirect, true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	large := new(dns.Msg)
	large.SetQuestion("sized.example.", dns.TypeA)
	large.SetEdns0(4096, false)
	largeWire, err := large.Pack()
	if err != nil {
		t.Fatal(err)
	}
	small := mustQuery(t, "sized.example.", dns.TypeA)
	if _, err := split.Exchange(context.Background(), largeWire, proto.Network_UDP, false); err != nil {
		t.Fatal(err)
	}
	if _, err := split.Exchange(context.Background(), small, proto.Network_UDP, false); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want a separate cache entry for each UDP buffer size", calls.Load())
	}
}

func TestDirectUDPReadsLargeEDNSAnswer(t *testing.T) {
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, dnswire.MaxMessageSize)
		n, addr, err := ln.ReadFrom(buf)
		if err != nil {
			return
		}
		query := new(dns.Msg)
		if err := query.Unpack(buf[:n]); err != nil {
			return
		}
		// A late answer with the wrong ID must be ignored.
		stale := new(dns.Msg)
		stale.SetReply(query)
		stale.Id = query.Id + 1
		staleWire, _ := stale.Pack()
		_, _ = ln.WriteTo(staleWire, addr)

		reply := new(dns.Msg)
		reply.SetReply(query)
		reply.Answer = []dns.RR{&dns.TXT{
			Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 30},
			Txt: []string{strings.Repeat("a", 255), strings.Repeat("b", 255), strings.Repeat("c", 200)},
		}}
		packed, err := reply.Pack()
		if err != nil || len(packed) <= 512 {
			return
		}
		_, _ = ln.WriteTo(packed, addr)
	}()

	ex, err := NewDirectExchanger(ln.LocalAddr().String(), 2*time.Second, 1)
	if err != nil {
		t.Fatal(err)
	}
	ex.dial = func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("udp", ln.LocalAddr().String())
	}
	query := new(dns.Msg)
	query.SetQuestion("big.example.", dns.TypeTXT)
	query.SetEdns0(4096, false)
	wireQuery, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := ex.Exchange(context.Background(), wireQuery, proto.Network_UDP, false)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	msg := unpack(t, wire)
	if msg.Id != query.Id || msg.Truncated || len(msg.Answer) != 1 {
		t.Fatalf("large answer id=%d truncated=%v answers=%d", msg.Id, msg.Truncated, len(msg.Answer))
	}
}

func TestDirectTCPRetryIsTruncatedForUDPClients(t *testing.T) {
	ex, err := NewDirectExchanger("192.0.2.53:53", time.Second, 1)
	if err != nil {
		t.Fatal(err)
	}
	ex.dial = func(_ context.Context, network, _ string) (net.Conn, error) {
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
				resp.Answer = []dns.RR{&dns.TXT{
					Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 5},
					Txt: []string{strings.Repeat("d", 255), strings.Repeat("e", 255)},
				}}
			}
			_ = conn.WriteMsg(resp)
		}()
		return client, nil
	}
	wire, err := ex.Exchange(context.Background(), mustQuery(t, "trunc.example.", dns.TypeTXT), proto.Network_UDP, false)
	if err != nil {
		t.Fatal(err)
	}
	msg := unpack(t, wire)
	if !msg.Truncated || len(wire) > dns.MinMsgSize {
		t.Fatalf("udp client got truncated=%v len=%d", msg.Truncated, len(wire))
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
