package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/dnswire"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"github.com/SuzukiHonoka/spaceship/v2/internal/utils"
	"github.com/miekg/dns"
)

// DirectExchanger resolves a query at one IP literal using Spaceship's
// protected dialer. A UDP answer with TC=1 is retried over TCP. An upstream
// failure is returned to the caller, which must answer SERVFAIL and must not
// fall back to the tunnel resolver.
type DirectExchanger struct {
	server  string
	timeout time.Duration
	slots   chan struct{}
	dial    func(ctx context.Context, network, address string) (net.Conn, error)
}

// NewDirectExchanger dials server through the protected outbound dialer.
// maxInFlight bounds concurrent lookups. timeout is the deadline for one
// lookup, including a TCP retry.
func NewDirectExchanger(server string, timeout time.Duration, maxInFlight int) (*DirectExchanger, error) {
	if server == "" {
		return nil, errors.New("dns: direct server is empty")
	}
	if timeout <= 0 {
		return nil, errors.New("dns: direct timeout must be positive")
	}
	if maxInFlight < 1 {
		return nil, errors.New("dns: direct max in flight must be positive")
	}
	return &DirectExchanger{
		server:  server,
		timeout: timeout,
		slots:   make(chan struct{}, maxInFlight),
	}, nil
}

func dialProtected(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
	return transport.NewOutboundDialer(timeout).DialContext(ctx, network, address)
}

func (d *DirectExchanger) Exchange(ctx context.Context, wireQuery []byte, network proto.Network, blockIPv6 bool) ([]byte, error) {
	if d == nil {
		return nil, errors.New("dns: nil direct exchanger")
	}
	query, err := dnswire.ParseQuery(wireQuery)
	if err != nil {
		return nil, err
	}
	if blockIPv6 && query.Question[0].Qtype == dns.TypeAAAA {
		return packDNS(dnswire.EmptySuccessResponse(query))
	}

	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	if err := d.acquire(ctx); err != nil {
		return nil, err
	}
	defer d.release()

	via := "udp"
	if network == proto.Network_TCP {
		via = "tcp"
	}
	response, err := d.roundTrip(ctx, query, via)
	if err != nil {
		return nil, err
	}
	if via == "udp" && response.Truncated {
		response, err = d.roundTrip(ctx, query, "tcp")
		if err != nil {
			return nil, err
		}
	}
	// A UDP caller cannot accept a TCP-sized answer. Fit it to the size the
	// query advertised, the same way the tunnel DnsExchange path does.
	if network == proto.Network_UDP {
		response.Truncate(dnswire.UDPSize(query))
	}
	return packDNS(response)
}

func (d *DirectExchanger) acquire(ctx context.Context) error {
	select {
	case d.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("dns: direct lookup saturated: %w", ctx.Err())
	}
}

func (d *DirectExchanger) release() {
	<-d.slots
}

func (d *DirectExchanger) roundTrip(ctx context.Context, query *dns.Msg, network string) (*dns.Msg, error) {
	dial := d.dial
	if dial == nil {
		dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialProtected(ctx, network, address, d.timeout)
		}
	}
	conn, err := dial(ctx, network, d.server)
	if err != nil {
		return nil, fmt.Errorf("dns: dial %s %s: %w", network, d.server, err)
	}
	defer utils.Close(conn)
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// UDPSize 0 makes miekg read into a 512-byte buffer and fail any EDNS answer
	// that is larger, even when the query advertised a bigger buffer.
	wire := &dns.Conn{Conn: conn, UDPSize: dnswire.MaxMessageSize}
	// Copy so a UDP attempt and its TCP retry each pack a clean message.
	if err := wire.WriteMsg(query.Copy()); err != nil {
		return nil, fmt.Errorf("dns: write %s query: %w", network, err)
	}
	for {
		response, err := wire.ReadMsg()
		if err != nil {
			return nil, fmt.Errorf("dns: read %s response: %w", network, err)
		}
		if response == nil || !response.Response || response.Id != query.Id || !dnswire.QuestionsEqual(query, response) {
			if network == "udp" && response != nil && response.Id != query.Id {
				continue
			}
			return nil, errors.New("dns: direct response does not match the query")
		}
		return response, nil
	}
}

func packDNS(msg *dns.Msg) ([]byte, error) {
	wire, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("dns: pack response: %w", err)
	}
	if len(wire) > dnswire.MaxMessageSize {
		return nil, errors.New("dns: response exceeds maximum wire size")
	}
	return wire, nil
}
