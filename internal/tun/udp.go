package tun

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/sniff"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/utils"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// udpDatagramSize is the largest UDP payload a session will copy. Buffers of
// this size are borrowed from udpBuffers only while a datagram is in hand, so
// an idle session holds none.
const udpDatagramSize = 65535

var udpBuffers = sync.Pool{
	New: func() any {
		buf := make([]byte, udpDatagramSize)
		return &buf
	},
}

// udpSession is one general UDP 4-tuple. It owns one MaxConnections slot and
// one MaxUDPSessions slot until finishUDPSession releases them, or until a
// newer session takes them over through replaceLRUUDPSessionLocked.
type udpSession struct {
	key      stack.TransportEndpointID
	ctx      context.Context
	cancel   context.CancelFunc
	activity atomic.Int64
	lruElem  *list.Element
}

func (u *udpSession) touch() {
	u.activity.Store(time.Now().UnixNano())
}

// udpTUNSide is the gVisor half of a session: reads come from read, which
// lends a buffer only while a datagram is in hand, and replies go to conn.
type udpTUNSide struct {
	conn net.Conn
	read func(deadline time.Time) ([]byte, func(), error)
}

// handleUDPPacket is the gVisor UDP protocol handler. Port 53 stays on the DNS
// hijack path while that feature is enabled. Every other flow, including port
// 53 when hijacking is disabled, is a normal UDP session. Returning false lets
// the stack answer with ICMP unreachable; that is reserved for a flow that was
// not accepted, not for "this is not DNS".
func (s *Service) handleUDPPacket(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	if pkt == nil {
		return false
	}
	if s.isDNSHijackDestination(id.Local) {
		return s.handleUDPDNSPacket(id, pkt)
	}
	return s.handleGeneralUDPPacket(id, pkt)
}

// handleGeneralUDPPacket routes general UDP traffic. When RFC 4787 EIM/AD NAT
// is enabled and the selected egress supports PacketSessionDialer (such as
// direct or ProxyPacket RPC), packets are forwarded via packet-level udpNAT
// without creating gVisor UDP endpoints. Otherwise (APD mode, forward proxy,
// or legacy servers), it falls back to per-4-tuple gVisor UDP endpoints.
func (s *Service) handleGeneralUDPPacket(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	if pkt == nil {
		return false
	}
	destination, err := endpointAddress(id.Local)
	if err != nil {
		return false
	}
	if s.staleFakeIP(destination.Addr()) {
		return false
	}
	if domain, ok := s.lookupFakeIP(destination.Addr()); ok {
		return s.handleFakeIPUDP(id, pkt, destination, domain)
	}

	if s.udpNAT != nil && s.cfg.UDPMapping != UDPMappingAPD {
		payload := pkt.Data().AsRange().ToSlice()
		flow, validFlow := newUDPNATFlowKey(id, destination)
		if !validFlow {
			return false
		}
		// The first datagram of a flow decides its egress. Later datagrams of
		// the same 4-tuple (for example QUIC short-header packets, which carry
		// no SNI) reuse that decision instead of being re-routed by IP, which
		// could send one connection out of two different egresses.
		pinned, hasPin := s.udpNAT.lookupFlow(flow)
		if hasPin && s.udpNAT.enqueueExisting(id, destination, pinned.egressClass, payload) {
			return true
		}
		route, name, routeErr := s.resolveUDPRoute(destination, payload, pinned.name, hasPin)
		if routeErr != nil {
			return false
		}
		if handled, ok := s.udpNAT.handlePacket(id, pkt, destination, route, route.String(), flow, name); handled {
			return ok
		}
		// The route has no PacketSessionDialer, or its egress is in legacy
		// fallback. Hand the route to the 4-tuple path: routing again by IP
		// there would drop a QUIC SNI decision and could send a flow that a
		// domain rule proxies (or blocks) out of another egress.
		return s.handleLegacyUDPPacket(id, pkt, route)
	}

	route, _, err := s.resolveUDPRoute(destination, pkt.Data().AsRange().ToSlice(), "", false)
	if err != nil {
		return false
	}
	return s.handleLegacyUDPPacket(id, pkt, route)
}

func (s *Service) handleFakeIPUDP(id stack.TransportEndpointID, pkt *stack.PacketBuffer, destination netip.AddrPort, domain string) bool {
	s.hooksMu.RLock()
	custom := s.customRoute
	s.hooksMu.RUnlock()
	var (
		route transport.Transport
		err   error
	)
	if custom {
		route, err = s.routeUDP(domain)
	} else {
		route, err = router.GetPacketRoute(domain)
	}
	if err != nil {
		return false
	}
	// 4-tuple sessions keep the app-facing FakeIP on replies and resolve the
	// real dial target on the session goroutine. EIM would rewrite the
	// outbound peer and share that rewrite across every destination.
	return s.handleLegacyUDPPacket(id, pkt, route)
}

// resolveUDPRoute selects the egress for a UDP flow headed to destination.
// The returned name is the QUIC SNI used for routing ("" when routing by IP).
// When pinned is true, pinnedName (the first datagram's decision) is used
// instead of sniffing this datagram.
func (s *Service) resolveUDPRoute(
	destination netip.AddrPort,
	payload []byte,
	pinnedName string,
	pinned bool,
) (transport.Transport, string, error) {
	ip := destination.Addr().String()
	s.hooksMu.RLock()
	custom := s.customRoute
	s.hooksMu.RUnlock()

	name := pinnedName
	if !pinned && (custom || router.IPNeedsSniff(ip)) {
		name = sniff.QUICServerName(payload)
	}
	var (
		route transport.Transport
		err   error
	)
	if name != "" && !custom {
		route, err = router.GetPacketRouteObserved(ip, name)
	} else if name != "" {
		route, err = s.routeUDP(name)
	} else {
		route, err = s.routeUDP(ip)
	}
	if err != nil {
		return nil, "", err
	}
	return route, name, nil
}

// handleLegacyUDPPacket opens one 4-tuple session for id over route, which the
// first datagram already selected (including any QUIC SNI decision). It owns
// route from here on. Later datagrams for that 4-tuple are delivered to the
// gVisor endpoint created here, not to this function.
func (s *Service) handleLegacyUDPPacket(id stack.TransportEndpointID, pkt *stack.PacketBuffer, route transport.Transport) bool {
	session, admitted := s.admitUDPSession(id)
	if !admitted {
		utils.Close(route)
		return false
	}
	if session == nil {
		// A duplicate first packet raced endpoint registration. The live
		// session owns the 4-tuple; do not open another or ICMP-reject it.
		utils.Close(route)
		return true
	}

	cloned := pkt.Clone()
	request := udp.NewForwarderRequest(s.stack, id, cloned)
	var waitQueue waiter.Queue
	endpoint, udpErr := request.CreateEndpoint(&waitQueue)
	cloned.DecRef()
	if udpErr != nil {
		utils.Close(route)
		s.finishUDPSession(session)
		return false
	}

	conn := gonet.NewUDPConn(&waitQueue, endpoint)
	tun := udpTUNSide{conn: conn, read: endpointPacketReader(session.ctx, endpoint, &waitQueue)}
	go func() {
		defer s.finishUDPSession(session)
		defer utils.Close(conn)
		if err := s.proxyUDP(session, tun, id, route); err != nil &&
			!errors.Is(err, context.Canceled) &&
			!errors.Is(err, io.EOF) &&
			!errors.Is(err, net.ErrClosed) {
			log.Printf("tun: UDP flow failed: %v", err)
		}
	}()
	return true
}

// admitUDPSession reserves slots for key. It returns (nil, true) when key
// already has a live session, and (nil, false) when the flow must be refused.
//
// A session needs a MaxConnections slot and a MaxUDPSessions slot. When either
// is exhausted, the least recently active UDP session is replaced and its two
// slots pass straight to the new one. UDP therefore never takes TCP's share of
// MaxConnections, and a burst of new 4-tuples ages out idle sessions rather
// than being refused while they wait for their idle timeout.
func (s *Service) admitUDPSession(key stack.TransportEndpointID) (*udpSession, bool) {
	s.udpMu.Lock()
	defer s.udpMu.Unlock()
	if s.udpFlows == nil {
		s.udpFlows = make(map[stack.TransportEndpointID]*udpSession)
	}
	if _, exists := s.udpFlows[key]; exists {
		return nil, true
	}

	if tryAcquireSlot(s.udpSessionSlots) {
		if s.beginFlow() {
			return s.newUDPSessionLocked(key), true
		}
		releaseSlot(s.udpSessionSlots)
	}
	if !s.replaceLRUUDPSessionLocked() {
		return nil, false
	}
	return s.newUDPSessionLocked(key), true
}

func (s *Service) newUDPSessionLocked(key stack.TransportEndpointID) *udpSession {
	ctx, cancel := context.WithCancel(s.ctx)
	session := &udpSession{key: key, ctx: ctx, cancel: cancel}
	session.touch()
	if s.udpLRU == nil {
		s.udpLRU = list.New()
	}
	session.lruElem = s.udpLRU.PushFront(session)
	s.udpFlows[key] = session
	return session
}

// replaceLRUUDPSessionLocked evicts the least recently active session and
// leaves its two slots reserved for the caller. The evicted session is gone
// from udpFlows, so its finishUDPSession only ends its WaitGroup entry. The
// caller gets a WaitGroup entry of its own from adoptFlow.
func (s *Service) replaceLRUUDPSessionLocked() bool {
	var victim *udpSession
	if s.udpLRU != nil {
		if back := s.udpLRU.Back(); back != nil {
			victim = back.Value.(*udpSession)
		}
	}
	if victim == nil {
		for _, session := range s.udpFlows {
			if victim == nil || session.activity.Load() < victim.activity.Load() {
				victim = session
			}
		}
	}
	if victim == nil || !s.adoptFlow() {
		return false
	}
	delete(s.udpFlows, victim.key)
	if s.udpLRU != nil && victim.lruElem != nil {
		s.udpLRU.Remove(victim.lruElem)
		victim.lruElem = nil
	}
	victim.cancel()
	return true
}

// finishUDPSession releases the session's slots unless a newer session has
// taken them over, in which case only its WaitGroup entry ends here.
//
// Slots are released under udpMu, so admitUDPSession never sees a full budget
// with no session left to replace.
func (s *Service) finishUDPSession(session *udpSession) {
	session.cancel()
	s.udpMu.Lock()
	defer s.udpMu.Unlock()
	if s.udpFlows[session.key] != session {
		s.flows.Done()
		return
	}
	delete(s.udpFlows, session.key)
	if s.udpLRU != nil && session.lruElem != nil {
		s.udpLRU.Remove(session.lruElem)
		session.lruElem = nil
	}
	releaseSlot(s.udpSessionSlots)
	s.endFlow()
}

func (s *Service) touchUDPSession(session *udpSession) {
	session.touch()
	s.udpMu.Lock()
	if s.udpLRU != nil && session.lruElem != nil {
		s.udpLRU.MoveToFront(session.lruElem)
	}
	s.udpMu.Unlock()
}

func (s *Service) udpIdleTimeout() time.Duration {
	if s.cfg.UDPIdleTimeout > 0 {
		return s.cfg.UDPIdleTimeout
	}
	return DefaultUDPIdleTimeout
}

// endpointPacketReader reads datagrams straight from the gVisor endpoint. It
// waits on the endpoint's queue without a buffer and borrows one from
// udpBuffers only once a datagram is queued. The release function returns it.
func endpointPacketReader(
	ctx context.Context,
	endpoint tcpip.Endpoint,
	waitQueue *waiter.Queue,
) func(time.Time) ([]byte, func(), error) {
	const events = waiter.ReadableEvents | waiter.EventHUp | waiter.EventErr
	var (
		entry  waiter.Entry
		notify chan struct{}
		timer  *time.Timer
	)
	tryRead := func() ([]byte, func(), bool, error) {
		if endpoint.Readiness(events) == 0 {
			return nil, nil, false, nil
		}
		bufp := udpBuffers.Get().(*[]byte)
		writer := tcpip.SliceWriter(*bufp)
		result, err := endpoint.Read(&writer, tcpip.ReadOptions{})
		if err == nil {
			return (*bufp)[:result.Count], func() { udpBuffers.Put(bufp) }, true, nil
		}
		udpBuffers.Put(bufp)
		switch err.(type) {
		case *tcpip.ErrWouldBlock:
			return nil, nil, false, nil
		case *tcpip.ErrClosedForReceive:
			return nil, nil, true, io.EOF
		default:
			return nil, nil, true, errors.New(err.String())
		}
	}
	return func(deadline time.Time) ([]byte, func(), error) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		dur := time.Until(deadline)
		if dur <= 0 {
			return nil, nil, os.ErrDeadlineExceeded
		}
		if payload, release, done, err := tryRead(); done {
			return payload, release, err
		}

		if notify == nil {
			entry, notify = waiter.NewChannelEntry(events)
		}
		waitQueue.EventRegister(&entry)
		defer waitQueue.EventUnregister(&entry)

		if timer == nil {
			timer = time.NewTimer(dur)
		} else {
			timer.Reset(dur)
		}
		defer timer.Stop()
		for {
			if payload, release, done, err := tryRead(); done {
				return payload, release, err
			}
			select {
			case <-notify:
			case <-timer.C:
				return nil, nil, os.ErrDeadlineExceeded
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
	}
}

// routePacketReader reads from the route's packet connection. A PacketReader
// hands over each datagram without a waiting buffer. Any other connection gets
// one buffer for the session, because ReadFrom must have it while blocked.
func routePacketReader(packet net.PacketConn) func(time.Time) ([]byte, func(), error) {
	if reader, ok := packet.(transport.PacketReader); ok {
		return func(deadline time.Time) ([]byte, func(), error) {
			_ = packet.SetReadDeadline(deadline)
			payload, _, err := reader.ReadPacket()
			return payload, nil, err
		}
	}
	var buf []byte
	return func(deadline time.Time) ([]byte, func(), error) {
		if buf == nil {
			buf = make([]byte, udpDatagramSize)
		}
		_ = packet.SetReadDeadline(deadline)
		n, _, err := packet.ReadFrom(buf)
		return buf[:n], nil, err
	}
}

// proxyUDP forwards one connected gVisor UDP flow through the route's packet
// transport. A route that cannot carry UDP fails the flow the same way a TCP
// route lookup failure does: the error is returned, the route is closed, and
// the session ends. proxyUDP owns route; a nil route is looked up by the
// destination IP.
func (s *Service) proxyUDP(session *udpSession, tun udpTUNSide, id stack.TransportEndpointID, route transport.Transport) error {
	if route != nil {
		defer utils.Close(route)
	}
	destination, err := endpointAddress(id.Local)
	if err != nil {
		return err
	}
	if route == nil {
		route, err = s.routeUDP(destination.Addr().String())
		if err != nil {
			return fmt.Errorf("route %s: %w", destination, err)
		}
		defer utils.Close(route)
	}

	// Kill cancels flowCtx; the AfterFunc below closes both sockets.
	flowCtx, flow := session.ctx, (*transport.Flow)(nil)
	if transport.CurrentTracker() != nil {
		flowCtx, flow = transport.StartFlow(session.ctx, transport.FlowMeta{
			Inbound: transport.InboundTUN,
			Network: "udp",
			Source:  endpointString(id.Remote),
			Target:  destination.String(),
		}, nil)
	}
	defer flow.Finish()

	network := "udp4"
	if destination.Addr().Is6() {
		network = "udp6"
	}
	dialTarget := destination.String()
	if domain, ok := s.lookupFakeIP(destination.Addr()); ok {
		flow.SetSniffed(domain, "fakeip")
		router.NoteFlowRoute(flow, domain, "", route.String())
		host, herr := s.fakeDialHost(flowCtx, route, destination.Addr(), domain)
		if herr != nil {
			return herr
		}
		dialTarget = net.JoinHostPort(host, strconv.Itoa(int(destination.Port())))
		// The real address need not share the virtual one's family.
		if real, perr := netip.ParseAddr(host); perr == nil {
			network = "udp4"
			if real.Is6() {
				network = "udp6"
			}
		}
	} else {
		router.NoteFlowRoute(flow, destination.Addr().String(), "", route.String())
	}
	packet, target, err := dialUDPPacket(flowCtx, route, network, dialTarget)
	if err != nil {
		return fmt.Errorf("route %s: %w", destination, err)
	}
	defer utils.Close(packet)

	sessionCtx, cancel := context.WithCancel(flowCtx)
	defer cancel()
	stopClose := context.AfterFunc(sessionCtx, func() {
		_ = tun.conn.Close()
		_ = packet.Close()
	})
	defer stopClose()

	errc := make(chan error, 2)
	go func() {
		errc <- s.pumpUDP(sessionCtx, session, tun.read, func(payload []byte) error {
			_ = packet.SetWriteDeadline(time.Now().Add(s.udpIdleTimeout()))
			n, writeErr := packet.WriteTo(payload, target)
			if n > 0 {
				transport.GlobalStats.AddTx(uint64(n))
				flow.AddTx(uint64(n))
			}
			if writeErr != nil {
				return writeErr
			}
			if n != len(payload) {
				return io.ErrShortWrite
			}
			return nil
		})
	}()
	go func() {
		errc <- s.pumpUDP(sessionCtx, session, routePacketReader(packet), func(payload []byte) error {
			if len(payload) > 0 {
				transport.GlobalStats.AddRx(uint64(len(payload)))
				flow.AddRx(uint64(len(payload)))
			}
			_ = tun.conn.SetWriteDeadline(time.Now().Add(s.udpIdleTimeout()))
			n, writeErr := tun.conn.Write(payload)
			if writeErr != nil {
				return writeErr
			}
			if n != len(payload) {
				return io.ErrShortWrite
			}
			return nil
		})
	}()
	// The first direction to finish, including an idle timeout, cancels the
	// session so the other read cannot sit until its own deadline.
	err1 := <-errc
	cancel()
	err2 := <-errc
	return udpFlowError(err1, err2)
}

func (s *Service) routeUDP(ip string) (transport.Transport, error) {
	s.hooksMu.RLock()
	fn := s.resolveRoute
	if packet := s.resolvePacketRoute; packet != nil && !s.customRoute {
		fn = packet
	}
	s.hooksMu.RUnlock()
	if fn == nil {
		return nil, errors.New("tun: no route resolver")
	}
	return fn(ip)
}

func (s *Service) pumpUDP(
	ctx context.Context,
	session *udpSession,
	read func(time.Time) ([]byte, func(), error),
	write func([]byte) error,
) error {
	timeout := s.udpIdleTimeout()
	idleSince := func() time.Time {
		return time.Unix(0, session.activity.Load()).Add(timeout)
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		payload, release, err := read(idleSince())
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if isTimeout(err) {
				// The other direction may have moved the activity clock.
				if time.Now().Before(idleSince()) {
					continue
				}
				return nil
			}
			return err
		}
		s.touchUDPSession(session)
		err = write(payload)
		if release != nil {
			release()
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if isTimeout(err) && !time.Now().Before(idleSince()) {
				return nil
			}
			return err
		}
	}
}

func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func udpFlowError(errs ...error) error {
	for _, err := range errs {
		if err == nil ||
			errors.Is(err, context.Canceled) ||
			errors.Is(err, io.EOF) ||
			errors.Is(err, io.ErrClosedPipe) ||
			errors.Is(err, net.ErrClosed) {
			continue
		}
		return err
	}
	return nil
}

// dialUDPPacket opens the route's packet connection. A transport without
// PacketDialer is an error: falling back to a local UDP socket would bypass
// the tunnel. Proxy transports keep DNS resolution on the far side when they
// implement PacketTargetDialer. A recovered FakeIP domain is the one target
// that is a host name; the legacy PacketDialer carries it to the far side.
func dialUDPPacket(ctx context.Context, route transport.Transport, network, target string) (net.PacketConn, net.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if _, ok := route.(transport.PacketDialer); !ok {
		return nil, nil, fmt.Errorf("egress %s does not support UDP", route)
	}

	if targetDialer, ok := route.(transport.PacketTargetDialer); ok {
		var (
			conn net.PacketConn
			addr net.Addr
			err  error
		)
		if dialer, ok := route.(transport.ContextPacketTargetDialer); ok {
			conn, addr, err = dialer.DialPacketTargetContext(ctx, network, target)
		} else {
			conn, addr, err = targetDialer.DialPacketTarget(network, target)
		}
		if err != nil {
			if conn != nil {
				_ = conn.Close()
			}
			return nil, nil, err
		}
		if conn == nil {
			return nil, nil, errors.New("packet target dialer returned a nil connection")
		}
		if addr == nil {
			_ = conn.Close()
			return nil, nil, errors.New("packet target dialer returned a nil target address")
		}
		return conn, addr, nil
	}

	packetDialer := route.(transport.PacketDialer)
	var (
		conn net.PacketConn
		err  error
	)
	if dialer, ok := route.(transport.ContextPacketDialer); ok {
		conn, err = dialer.DialPacketContext(ctx, network, target)
	} else {
		conn, err = packetDialer.DialPacket(network, target)
	}
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, nil, err
	}
	if conn == nil {
		return nil, nil, errors.New("packet dialer returned a nil connection")
	}
	addr, err := udpTargetAddr(target)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, addr, nil
}

func udpTargetAddr(target string) (net.Addr, error) {
	if parsed, err := netip.ParseAddrPort(target); err == nil {
		return net.UDPAddrFromAddrPort(parsed), nil
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("invalid udp target %s", target)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil, fmt.Errorf("invalid udp target %s", target)
	}
	// The legacy PacketDialer was given the host at dial time and its
	// connection is bound to it, so the address only names the peer.
	return udpHostAddr(target), nil
}

// udpHostAddr is a host:port UDP peer that the far side resolves.
type udpHostAddr string

func (a udpHostAddr) Network() string { return "udp" }
func (a udpHostAddr) String() string  { return string(a) }
