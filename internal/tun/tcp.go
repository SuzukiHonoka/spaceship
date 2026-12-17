package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/sniff"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/utils"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func (s *Service) handleTCPRequest(request *tcp.ForwarderRequest) {
	if request == nil {
		return
	}
	id := request.ID()

	// Validate destination and reject decisively blocked IPs before completing
	// the gVisor TCP handshake, emitting an immediate SYN-RST with zero endpoint
	// allocation.
	destination, err := endpointAddress(id.LocalAddress, id.LocalPort)
	if err != nil {
		s.rejectTCPRequest(request)
		return
	}
	isDNS := s.isDNSHijackDestination(id.LocalAddress, id.LocalPort)
	if !isDNS && s.staleFakeIP(destination.Addr()) {
		s.rejectTCPRequest(request)
		return
	}
	if !isDNS {
		s.hooksMu.RLock()
		custom := s.customRoute
		s.hooksMu.RUnlock()
		if !custom && router.IPBlockDecisive(destination.Addr().String()) {
			s.rejectTCPRequest(request)
			return
		}
	}

	if !s.beginFlow() {
		s.rejectTCPRequest(request)
		return
	}
	defer s.endFlow()

	var waitQueue waiter.Queue
	endpoint, tcpErr := request.CreateEndpoint(&waitQueue)
	if tcpErr != nil {
		s.rejectTCPRequest(request)
		return
	}
	request.Complete(false)
	endpoint.SocketOptions().SetKeepAlive(true)

	conn := newTCPConn(gonet.NewTCPConn(&waitQueue, endpoint), endpoint)
	defer utils.Close(conn)

	if isDNS {
		s.serveTCPDNS(conn)
		return
	}

	ctx, flow := s.ctx, (*transport.Flow)(nil)
	if transport.CurrentTracker() != nil {
		ctx, flow = transport.StartFlow(s.ctx, transport.FlowMeta{
			Inbound: transport.InboundTUN,
			Network: "tcp",
			Source:  endpointString(id.RemoteAddress, id.RemotePort),
			Target:  destination.String(),
		}, conn)
	}
	defer flow.Finish()

	if err := s.proxyTCP(ctx, conn, id); err != nil &&
		!errors.Is(err, context.Canceled) &&
		!errors.Is(err, io.EOF) &&
		!errors.Is(err, net.ErrClosed) {
		log.Printf("tun: TCP flow failed: %v", err)
	}
}

// endpointString formats a gVisor endpoint for the flow tracker.
func endpointString(address tcpip.Address, port uint16) string {
	ap, err := endpointAddress(address, port)
	if err != nil {
		return ""
	}
	return ap.String()
}

func (s *Service) proxyTCP(ctx context.Context, conn net.Conn, id stack.TransportEndpointID) error {
	destination, err := endpointAddress(id.LocalAddress, id.LocalPort)
	if err != nil {
		return err
	}

	ip := destination.Addr().String()
	// A recovered HTTP Host or TLS SNI selects the route. Direct and blackhole
	// dial the original IP. Any other egress receives the name and resolves
	// it. The peeked bytes are replayed. Skip the peek when the IP already
	// settles direct, blackhole, or block, unless a custom resolver still
	// needs the recovered name. A FakeIP hit already knows the domain.
	name := ""
	src := io.Reader(conn)
	fakeDomain, fakeHit := s.lookupFakeIP(destination.Addr())
	if fakeHit {
		name = fakeDomain
	}
	s.hooksMu.RLock()
	custom := s.customRoute
	s.hooksMu.RUnlock()
	flow := transport.FlowFromContext(ctx)
	if name == "" && (custom || router.IPNeedsSniff(ip)) {
		var proto string
		name, proto, src = sniff.PeekProto(conn, sniff.Timeout, flow != nil)
		flow.SetSniffed(name, proto)
	} else if fakeHit {
		flow.SetSniffed(name, "fakeip")
	}
	var route transport.Transport
	if fakeHit && !custom {
		route, err = router.GetRoute(fakeDomain)
	} else {
		route, err = s.routeTCP(ip, name)
	}
	if err != nil {
		return fmt.Errorf("route %s: %w", destination, err)
	}
	defer utils.Close(route)
	if fakeHit && !custom {
		router.NoteFlowRoute(flow, fakeDomain, "", route.String())
	} else {
		router.NoteFlowRoute(flow, ip, name, route.String())
	}
	targetHost := router.DialHost(route, ip, name)
	if fakeHit {
		host, herr := s.fakeDialHost(ctx, route, destination.Addr(), fakeDomain)
		if herr != nil {
			return herr
		}
		targetHost = host
	}
	target := net.JoinHostPort(targetHost, strconv.Itoa(int(destination.Port())))
	if name != "" && targetHost != ip {
		log.Printf("tun: %s name %q dial %s -> %s", destination, name, targetHost, route) // #nosec G706 -- name is a validated hostname, %q quotes it
	} else if name != "" {
		log.Printf("tun: %s name %q -> %s", destination, name, route) // #nosec G706 -- name is a validated hostname, %q quotes it
	}

	localAddr := make(chan string, 1)
	if err := route.Proxy(ctx, target, localAddr, conn, src); err != nil &&
		!errors.Is(err, context.Canceled) &&
		!errors.Is(err, io.EOF) {
		return fmt.Errorf("proxy %s via %s: %w", destination, route, err)
	}
	return nil
}

func endpointAddress(address tcpip.Address, port uint16) (netip.AddrPort, error) {
	raw := address.AsSlice()
	addr, ok := netip.AddrFromSlice(raw)
	if !ok || !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || port == 0 {
		return netip.AddrPort{}, fmt.Errorf("tun: invalid destination %s:%d", address, port)
	}
	return netip.AddrPortFrom(addr.Unmap(), port), nil
}

// tcpConn lets a transport reset a netstack connection. gonet.TCPConn only
// closes in an orderly way, so an upstream failure would otherwise reach the
// application behind the TUN as a clean end of stream. Close and Abort share
// one once: whichever runs first decides how the connection ends.
type tcpConn struct {
	*gonet.TCPConn
	endpoint tcpip.Endpoint
	once     sync.Once
	err      error
}

func newTCPConn(conn *gonet.TCPConn, endpoint tcpip.Endpoint) *tcpConn {
	return &tcpConn{TCPConn: conn, endpoint: endpoint}
}

func (c *tcpConn) Close() error {
	c.once.Do(func() { c.err = c.TCPConn.Close() })
	return c.err
}

// Abort resets the connection: netstack sends a TCP RST to the application.
func (c *tcpConn) Abort() error {
	c.once.Do(func() {
		c.endpoint.Abort()
		c.err = c.TCPConn.Close()
	})
	return c.err
}
