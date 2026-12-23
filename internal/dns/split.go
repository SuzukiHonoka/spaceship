package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/dnswire"
	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"github.com/miekg/dns"
)

// SplitConfig selects where a DNS name is resolved. Direct and Proxy are
// optional: an empty Direct builds a protected DirectExchanger from
// DirectServer, and an empty Proxy uses the tunnel DnsExchange RPC.
type SplitConfig struct {
	DirectServer string
	BlockRcode   string
	Timeout      time.Duration
	MaxInFlight  int
	CacheSize    int
	Direct       WireExchanger
	Proxy        WireExchanger
	Match        func(fqdn string) (router.Egress, bool)
	Now          func() time.Time
}

// SplitExchanger implements WireExchanger. Block and blackhole names get a
// synthetic response. Direct names use only the direct resolver. Every other
// egress, including forward, uses the tunnel resolver. A failure on the
// selected path is returned as-is so the frontend answers SERVFAIL. It is
// never retried on the other path.
type SplitExchanger struct {
	direct     WireExchanger
	proxy      WireExchanger
	blockRcode int
	match      func(fqdn string) (router.Egress, bool)
	cache      *responseCache
}

// NewSplitExchanger builds a split resolver. DirectServer is required unless
// Direct is already set.
func NewSplitExchanger(cfg SplitConfig) (*SplitExchanger, error) {
	direct := cfg.Direct
	if direct == nil {
		ex, err := NewDirectExchanger(cfg.DirectServer, cfg.Timeout, cfg.MaxInFlight)
		if err != nil {
			return nil, err
		}
		direct = ex
	}
	proxy := cfg.Proxy
	if proxy == nil {
		// listen_dns wants the pre-2.2 DnsResolve fallback. tun.dns_hijack must
		// pass NewRPCExchanger instead: an Unimplemented tunnel stays SERVFAIL
		// there, and the legacy cache must not be shared with that path.
		proxy = newLegacyFallbackExchanger(NewRPCExchanger(), rpcLegacyResolver{})
	}
	match := cfg.Match
	if match == nil {
		match = router.MatchDomainEgress
	}
	rcode := dns.RcodeNameError
	switch strings.ToLower(strings.TrimSpace(cfg.BlockRcode)) {
	case "", "nxdomain":
	case "refused":
		rcode = dns.RcodeRefused
	default:
		return nil, errors.New("dns: block rcode must be nxdomain or refused")
	}
	var cache *responseCache
	if cfg.CacheSize > 0 {
		now := cfg.Now
		if now == nil {
			now = time.Now
		}
		cache = newResponseCache(cfg.CacheSize, now)
	}
	return &SplitExchanger{
		direct:     direct,
		proxy:      proxy,
		blockRcode: rcode,
		match:      match,
		cache:      cache,
	}, nil
}

func (s *SplitExchanger) Exchange(ctx context.Context, wireQuery []byte, network proto.Network, blockIPv6 bool) ([]byte, error) {
	if s == nil {
		return nil, errors.New("dns: nil split exchanger")
	}
	query, err := dnswire.ParseQuery(wireQuery)
	if err != nil {
		return nil, err
	}
	name := query.Question[0].Name
	egress, ok := s.match(name)
	if !ok || egress == "" {
		return packDNS(dnswire.ErrorResponse(query, dns.RcodeServerFailure))
	}
	switch egress {
	case router.EgressBlock, router.EgressBlackHole:
		return packDNS(dnswire.ErrorResponse(query, s.blockRcode))
	case router.EgressDirect:
		key := cacheKey(query, network, blockIPv6)
		if wire, hit := s.cache.get(key); hit {
			// Stub resolvers drop a reply whose ID is not the one they just sent.
			if len(wire) >= 12 {
				binary.BigEndian.PutUint16(wire[:2], query.Id)
				return wire, nil
			}
		}
		wire, err := s.direct.Exchange(ctx, wireQuery, network, blockIPv6)
		if err != nil {
			return nil, err
		}
		s.store(query, network, blockIPv6, wire)
		return wire, nil
	default:
		// Proxy, forward, and any later named egress stay on the tunnel.
		// Forward is an HTTP/TCP dialer, not a DNS resolver.
		return s.proxy.Exchange(ctx, wireQuery, network, blockIPv6)
	}
}

// Flush drops cached direct answers. Policy responses are not cached, so a
// route change is visible to block and proxy names without this call.
func (s *SplitExchanger) Flush() {
	if s == nil || s.cache == nil {
		return
	}
	s.cache.flush()
}

func (s *SplitExchanger) store(query *dns.Msg, network proto.Network, blockIPv6 bool, wire []byte) {
	if s.cache == nil || query == nil {
		return
	}
	msg := new(dns.Msg)
	if err := msg.Unpack(wire); err != nil {
		return
	}
	ttl, ok := cacheableTTL(msg)
	if !ok {
		return
	}
	s.cache.add(cacheKey(query, network, blockIPv6), wire, ttl)
}

func cacheKey(query *dns.Msg, network proto.Network, blockIPv6 bool) string {
	q := query.Question[0]
	do, cd, v6 := "0", "0", "0"
	if query.CheckingDisabled {
		cd = "1"
	}
	if opt := query.IsEdns0(); opt != nil && opt.Do() {
		do = "1"
	}
	if blockIPv6 {
		v6 = "1"
	}
	// A 4096-byte EDNS answer must not be reused for a 512-byte UDP client.
	udpSize := 0
	if network == proto.Network_UDP {
		udpSize = dnswire.UDPSize(query)
	}
	return strings.ToLower(q.Name) +
		"|" + strconv.FormatUint(uint64(q.Qtype), 10) +
		"|" + strconv.FormatUint(uint64(q.Qclass), 10) +
		"|" + do + cd +
		"|" + network.String() +
		"|" + strconv.Itoa(udpSize) +
		"|" + v6
}

// cacheableTTL is the smallest positive record TTL for a complete NOERROR or
// NXDOMAIN answer. Failures and truncated messages are not cached.
func cacheableTTL(msg *dns.Msg) (time.Duration, bool) {
	if msg == nil || msg.Truncated {
		return 0, false
	}
	if msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError {
		return 0, false
	}
	return minPositiveTTL(msg)
}

func minPositiveTTL(msg *dns.Msg) (time.Duration, bool) {
	if msg == nil {
		return 0, false
	}
	minTTL := uint32(0)
	found := false
	consider := func(rrs []dns.RR) {
		for _, rr := range rrs {
			if rr == nil || rr.Header() == nil || rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			ttl := rr.Header().Ttl
			if !found || ttl < minTTL {
				minTTL = ttl
				found = true
			}
		}
	}
	consider(msg.Answer)
	consider(msg.Ns)
	consider(msg.Extra)
	if !found || minTTL == 0 {
		return 0, false
	}
	return time.Duration(minTTL) * time.Second, true
}
