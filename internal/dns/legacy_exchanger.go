package dns

import (
	"context"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/dnswire"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"github.com/miekg/dns"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// legacyFallbackExchanger answers through DnsResolve only when its own tunnel
// exchanger reports that the server has no DnsExchange method. The negative
// cache lives on this wrapper, so a split resolver can keep using it for
// proxied names without sending direct or blocked names down the legacy path.
type legacyFallbackExchanger struct {
	next   WireExchanger
	legacy legacyResolver
	notice sync.Once
	until  atomic.Int64
}

func newLegacyFallbackExchanger(next WireExchanger, legacy legacyResolver) WireExchanger {
	return &legacyFallbackExchanger{next: next, legacy: legacy}
}

func (e *legacyFallbackExchanger) Exchange(ctx context.Context, wireQuery []byte, network proto.Network, blockIPv6 bool) ([]byte, error) {
	if e == nil || e.next == nil {
		return nil, status.Error(codes.Internal, "dns: nil tunnel exchanger")
	}
	if time.Now().UnixNano() < e.until.Load() {
		return e.legacyWire(ctx, wireQuery, blockIPv6)
	}
	wire, err := e.next.Exchange(ctx, wireQuery, network, blockIPv6)
	if status.Code(err) != codes.Unimplemented {
		return wire, err
	}
	e.until.Store(time.Now().Add(time.Minute).UnixNano())
	return e.legacyWire(ctx, wireQuery, blockIPv6)
}

func (e *legacyFallbackExchanger) legacyWire(ctx context.Context, wireQuery []byte, blockIPv6 bool) ([]byte, error) {
	query, err := dnswire.ParseQuery(wireQuery)
	if err != nil {
		return nil, err
	}
	e.notice.Do(func() {
		log.Println("dns: server does not implement DnsExchange; falling back to " +
			"DnsResolve, which drops EDNS and non-answer sections. Upgrade the server")
	})
	answers, rcode, err := e.legacy.Resolve(ctx, query, blockIPv6)
	if err != nil {
		return nil, err
	}
	msg := new(dns.Msg)
	msg.SetReply(query)
	msg.Authoritative = true
	msg.Answer = answers
	msg.Rcode = rcode
	return msg.Pack()
}
