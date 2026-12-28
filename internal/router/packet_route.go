package router

import (
	"context"
	"io"
	"net"
	"sync"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

// GetPacketRoute is GetRoute for a front end that handles datagrams on a
// shared read loop. It never waits for a server: a named outbound or group is
// returned as a tunnel that connects on its first dial, which the front end
// makes on the session's own goroutine. GetRoute waits for a named outbound to
// become ready, so calling it from a read loop would let one dead server hold
// up every other flow.
func GetPacketRoute(dst string) (transport.Transport, error) {
	egress, err := matchEgress(normalizeRouteKey(dst))
	if err != nil {
		return nil, err
	}
	return egress.packetTransport()
}

// GetPacketRouteObserved is GetRouteObserved with GetPacketRoute's guarantee.
func GetPacketRouteObserved(dialHost, name string) (transport.Transport, error) {
	egress, err := MatchEgress(dialHost, name)
	if err != nil {
		return nil, err
	}
	return egress.packetTransport()
}

func (e Egress) packetTransport() (transport.Transport, error) {
	if e == EgressProxy || !e.IsTunnel() {
		// These transports are built without waiting for a peer.
		return e.GetTransport()
	}
	leaf, err := resolveDialTag(string(e))
	if err != nil {
		return nil, err
	}
	return &packetTunnel{egress: e, class: leaf}, nil
}

// packetTunnel is a named outbound whose pool is checked out on first use.
type packetTunnel struct {
	egress Egress
	// class is the outbound selected when the route was looked up. UDP NAT
	// tables key sessions on it, so flows to different outbounds never share
	// one session, and a group that moves to another member starts a new one.
	class string

	mu     sync.Mutex
	tr     transport.Transport
	closed bool
}

var (
	_ transport.PacketDialer        = (*packetTunnel)(nil)
	_ transport.ContextPacketDialer = (*packetTunnel)(nil)
	_ transport.PacketSessionDialer = (*packetTunnel)(nil)
)

func (p *packetTunnel) String() string { return p.class }

// connect waits until the outbound is ready, or ctx or the ready timeout ends.
func (p *packetTunnel) connect(ctx context.Context) (transport.Transport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if tr, err := p.current(); tr != nil || err != nil {
		return tr, err
	}
	tr, err := dialNamed(ctx, p.egress)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		_ = tr.Close()
		return nil, net.ErrClosed
	}
	if p.tr != nil {
		_ = tr.Close()
		return p.tr, nil
	}
	p.tr = tr
	return tr, nil
}

func (p *packetTunnel) current() (transport.Transport, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, net.ErrClosed
	}
	return p.tr, nil
}

func (p *packetTunnel) DialPacketSession(ctx context.Context, network string, filtering transport.PacketFiltering) (transport.MultiPacketConn, error) {
	tr, err := p.connect(ctx)
	if err != nil {
		return nil, err
	}
	dialer, ok := tr.(transport.PacketSessionDialer)
	if !ok {
		return nil, transport.ErrPacketSessionUnsupported
	}
	return dialer.DialPacketSession(ctx, network, filtering)
}

func (p *packetTunnel) DialPacket(network, addr string) (net.PacketConn, error) {
	return p.DialPacketContext(context.Background(), network, addr)
}

func (p *packetTunnel) DialPacketContext(ctx context.Context, network, addr string) (net.PacketConn, error) {
	tr, err := p.connect(ctx)
	if err != nil {
		return nil, err
	}
	if dialer, ok := tr.(transport.ContextPacketDialer); ok {
		return dialer.DialPacketContext(ctx, network, addr)
	}
	dialer, ok := tr.(transport.PacketDialer)
	if !ok {
		return nil, net.UnknownNetworkError(network)
	}
	return dialer.DialPacket(network, addr)
}

func (p *packetTunnel) Proxy(ctx context.Context, addr string, localAddr chan<- string, dst io.Writer, src io.Reader) error {
	tr, err := p.connect(ctx)
	if err != nil {
		close(localAddr)
		return err
	}
	return tr.Proxy(ctx, addr, localAddr, dst, src)
}

func (p *packetTunnel) Dial(network, addr string) (net.Conn, error) {
	tr, err := p.connect(context.Background())
	if err != nil {
		return nil, err
	}
	return tr.Dial(network, addr)
}

func (p *packetTunnel) Close() error {
	p.mu.Lock()
	tr := p.tr
	p.tr = nil
	p.closed = true
	p.mu.Unlock()
	if tr != nil {
		return tr.Close()
	}
	return nil
}
