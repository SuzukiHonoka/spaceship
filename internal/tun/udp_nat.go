package tun

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/utils"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	udpNATSendQueueSize = 64
	// udpNATFlowCacheCapacity bounds the per-4-tuple egress pins. A flow
	// evicted from the cache is simply routed again on its next datagram.
	udpNATFlowCacheCapacity = 4096
	// udpNATLegacyFallbackTTL is how long an egress that answered
	// ErrPacketSessionUnsupported keeps using legacy 4-tuple UDP before EIM is
	// retried (matching the RPC client's own legacy cache).
	udpNATLegacyFallbackTTL = time.Minute
	// udpNATLegacyReplyWindow bounds how long the one-shot legacy relay for
	// datagrams queued before a fallback waits for replies.
	udpNATLegacyReplyWindow = 5 * time.Second
)

type udpNATKey struct {
	clientAddr  netip.Addr
	clientPort  uint16
	dstAddr     netip.Addr // set only in AD mode
	familyV6    bool
	egressClass string
}

// udpNATFlowKey identifies one client 4-tuple (client IP:port -> destination
// IP:port) seen on the TUN.
type udpNATFlowKey struct {
	clientAddr netip.Addr
	clientPort uint16
	dst        netip.AddrPort
}

// udpNATFlow pins the routing decision made for a flow's first datagram.
type udpNATFlow struct {
	key         udpNATFlowKey
	egressClass string
	name        string
	lastSeen    int64
	elem        *list.Element
}

type udpNATOutbound struct {
	payload []byte
	target  transport.PacketTarget
}

type udpNATSession struct {
	key        udpNATKey
	clientIP   tcpip.Address
	clientPort uint16
	netProto   tcpip.NetworkProtocolNumber
	family     string

	ctx      context.Context
	cancel   context.CancelFunc
	sendCh   chan udpNATOutbound
	activity atomic.Int64
	lruElem  *list.Element
}

func (u *udpNATSession) touch() {
	u.activity.Store(time.Now().UnixNano())
}

// udpNATManager implements packet-level RFC 4787 EIM/AD UDP NAT on top of
// gVisor without creating per-flow gVisor UDP endpoints. Inbound replies from
// any allowed peer are injected back via writeUDPBack with their real peer
// IP:port, enabling true Full Cone (NAT Type 1) and Restricted Cone traversal.
type udpNATManager struct {
	service *Service

	mu       sync.Mutex
	sessions map[udpNATKey]*udpNATSession
	lru      *list.List
	flows    map[udpNATFlowKey]*udpNATFlow
	flowLRU  *list.List
	// legacyUntil maps an egress class to the time until which it uses legacy
	// 4-tuple UDP because its far end does not implement packet sessions.
	legacyUntil map[string]time.Time
}

func newUDPNATManager(s *Service) *udpNATManager {
	return &udpNATManager{
		service:     s,
		sessions:    make(map[udpNATKey]*udpNATSession),
		lru:         list.New(),
		flows:       make(map[udpNATFlowKey]*udpNATFlow),
		flowLRU:     list.New(),
		legacyUntil: make(map[string]time.Time),
	}
}

// resetAll cancels every session and forgets flow pins and legacy-fallback
// state, so a network change re-evaluates everything from scratch.
func (m *udpNATManager) resetAll() {
	m.mu.Lock()
	sessions := make([]*udpNATSession, 0, len(m.sessions))
	for _, sess := range m.sessions {
		sessions = append(sessions, sess)
	}
	clear(m.flows)
	m.flowLRU.Init()
	clear(m.legacyUntil)
	m.mu.Unlock()
	for _, sess := range sessions {
		sess.cancel()
	}
}

func newUDPNATFlowKey(id stack.TransportEndpointID, destination netip.AddrPort) (udpNATFlowKey, bool) {
	clientAddr, ok := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	if !ok {
		return udpNATFlowKey{}, false
	}
	return udpNATFlowKey{
		clientAddr: clientAddr.Unmap(),
		clientPort: id.RemotePort,
		dst:        destination,
	}, true
}

// lookupFlow returns the routing decision pinned for flow, if it is still
// fresh.
func (m *udpNATManager) lookupFlow(flow udpNATFlowKey) (udpNATFlow, bool) {
	if m == nil {
		return udpNATFlow{}, false
	}
	now := time.Now().UnixNano()
	idle := int64(m.service.udpIdleTimeout())
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.flows[flow]
	if !ok {
		return udpNATFlow{}, false
	}
	if now-f.lastSeen > idle {
		m.flowLRU.Remove(f.elem)
		delete(m.flows, flow)
		return udpNATFlow{}, false
	}
	f.lastSeen = now
	m.flowLRU.MoveToFront(f.elem)
	return udpNATFlow{key: f.key, egressClass: f.egressClass, name: f.name}, true
}

func (m *udpNATManager) recordFlowLocked(flow udpNATFlowKey, egressClass, name string) {
	now := time.Now().UnixNano()
	if f, ok := m.flows[flow]; ok {
		f.egressClass, f.name, f.lastSeen = egressClass, name, now
		m.flowLRU.MoveToFront(f.elem)
		return
	}
	if m.flowLRU.Len() >= udpNATFlowCacheCapacity {
		if back := m.flowLRU.Back(); back != nil {
			delete(m.flows, back.Value.(*udpNATFlow).key)
			m.flowLRU.Remove(back)
		}
	}
	f := &udpNATFlow{key: flow, egressClass: egressClass, name: name, lastSeen: now}
	f.elem = m.flowLRU.PushFront(f)
	m.flows[flow] = f
}

func (m *udpNATManager) inLegacyFallbackLocked(egressClass string) bool {
	until, ok := m.legacyUntil[egressClass]
	if !ok {
		return false
	}
	if time.Now().After(until) {
		delete(m.legacyUntil, egressClass)
		return false
	}
	return true
}

func (m *udpNATManager) inLegacyFallback(egressClass string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inLegacyFallbackLocked(egressClass)
}

func (m *udpNATManager) markLegacyFallback(egressClass string) {
	m.mu.Lock()
	m.legacyUntil[egressClass] = time.Now().Add(udpNATLegacyFallbackTTL)
	m.mu.Unlock()
}

func (m *udpNATManager) sessionKey(
	id stack.TransportEndpointID,
	destination netip.AddrPort,
	egressClass string,
) (udpNATKey, bool) {
	clientAddr, ok := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	if !ok {
		return udpNATKey{}, false
	}
	key := udpNATKey{
		clientAddr:  clientAddr.Unmap(),
		clientPort:  id.RemotePort,
		familyV6:    destination.Addr().Is6(),
		egressClass: egressClass,
	}
	if m.service.cfg.UDPMapping == UDPMappingAD {
		key.dstAddr = destination.Addr()
	}
	return key, true
}

// enqueueExisting hands payload to an already-running session for the pinned
// egress without resolving a route. It reports false when no such session
// exists or when the egress has fallen back to legacy 4-tuple UDP (the caller
// then routes and opens the appropriate path).
func (m *udpNATManager) enqueueExisting(
	id stack.TransportEndpointID,
	destination netip.AddrPort,
	egressClass string,
	payload []byte,
) bool {
	key, ok := m.sessionKey(id, destination, egressClass)
	if !ok {
		return false
	}
	m.mu.Lock()
	if m.inLegacyFallbackLocked(egressClass) {
		m.mu.Unlock()
		return false
	}
	sess, exists := m.sessions[key]
	if !exists {
		m.mu.Unlock()
		return false
	}
	m.lru.MoveToFront(sess.lruElem)
	// Enqueue while holding m.mu so a concurrent markLegacyFallback +
	// relayViaLegacyFallback drain cannot miss a datagram accepted here.
	m.enqueue(sess, destination, payload)
	m.mu.Unlock()
	return true
}

func (m *udpNATManager) enqueue(sess *udpNATSession, destination netip.AddrPort, payload []byte) {
	sess.touch()
	item := udpNATOutbound{
		payload: append([]byte(nil), payload...),
		// Always address the original TUN destination. Sending a hostname
		// would let the far end resolve a different IP, and replies from it
		// would reach the app from an address it never sent to.
		target: transport.PacketTarget{Addr: destination, Port: destination.Port()},
	}
	select {
	case sess.sendCh <- item:
	default:
		// Per-session queue full under burst: drop datagram cleanly (UDP semantics).
	}
}

// handlePacket tries to process a general UDP datagram through EIM/AD NAT.
// It returns (handled, ok):
//   - (true, true): packet was accepted into EIM/AD NAT.
//   - (true, false): packet was rejected/dropped (invalid or out of slots).
//   - (false, false): caller should fall back to legacy 4-tuple UDP forwarding
//     (e.g., APD mode, non-EIM egress, or legacy server).
func (m *udpNATManager) handlePacket(
	id stack.TransportEndpointID,
	pkt *stack.PacketBuffer,
	destination netip.AddrPort,
	route transport.Transport,
	egressClass string,
	flow udpNATFlowKey,
	name string,
) (handled bool, ok bool) {
	if m == nil {
		return false, false
	}
	sessionDialer, supportsSession := route.(transport.PacketSessionDialer)
	if !supportsSession || m.inLegacyFallback(egressClass) {
		return false, false
	}
	key, validClient := m.sessionKey(id, destination, egressClass)
	if !validClient {
		return true, false
	}
	family := "udp4"
	if key.familyV6 {
		family = "udp6"
	}

	sess, created, admitted, fallback := m.getOrCreateSession(
		key, id, pkt.NetworkProtocolNumber, family, flow, name,
		destination, pkt.Data().AsRange().ToSlice(),
	)
	if fallback {
		return false, false
	}
	if !admitted {
		_ = route.Close()
		return true, false
	}
	if !created {
		_ = route.Close()
	} else {
		go m.runSession(sess, route, sessionDialer)
	}
	return true, true
}

func (m *udpNATManager) getOrCreateSession(
	key udpNATKey,
	id stack.TransportEndpointID,
	netProto tcpip.NetworkProtocolNumber,
	family string,
	flow udpNATFlowKey,
	name string,
	destination netip.AddrPort,
	payload []byte,
) (sess *udpNATSession, created bool, admitted bool, fallback bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.inLegacyFallbackLocked(key.egressClass) {
		return nil, false, false, true
	}

	if existing, exists := m.sessions[key]; exists {
		m.lru.MoveToFront(existing.lruElem)
		m.recordFlowLocked(flow, key.egressClass, name)
		m.enqueue(existing, destination, payload)
		return existing, false, true, false
	}

	s := m.service
	if tryAcquireSlot(s.udpSessionSlots) {
		if s.beginFlow() {
			m.recordFlowLocked(flow, key.egressClass, name)
			sess = m.insertSessionLocked(key, id, netProto, family)
			m.enqueue(sess, destination, payload)
			return sess, true, true, false
		}
		releaseSlot(s.udpSessionSlots)
	}

	// Evict least recently used session from udpNAT (O(1)) and transfer its
	// flowSlots + udpSessionSlots directly to the new session.
	if back := m.lru.Back(); back != nil {
		victim := back.Value.(*udpNATSession)
		if !s.adoptFlow() {
			return nil, false, false, false
		}
		delete(m.sessions, victim.key)
		m.lru.Remove(back)
		victim.lruElem = nil
		victim.cancel()
		m.recordFlowLocked(flow, key.egressClass, name)
		sess = m.insertSessionLocked(key, id, netProto, family)
		m.enqueue(sess, destination, payload)
		return sess, true, true, false
	}

	// If udpNAT holds no sessions, try evicting a legacy 4-tuple UDP session.
	s.udpMu.Lock()
	evicted := s.replaceLRUUDPSessionLocked()
	s.udpMu.Unlock()
	if !evicted {
		return nil, false, false, false
	}
	m.recordFlowLocked(flow, key.egressClass, name)
	sess = m.insertSessionLocked(key, id, netProto, family)
	m.enqueue(sess, destination, payload)
	return sess, true, true, false
}

func (m *udpNATManager) insertSessionLocked(
	key udpNATKey,
	id stack.TransportEndpointID,
	netProto tcpip.NetworkProtocolNumber,
	family string,
) *udpNATSession {
	ctx, cancel := context.WithCancel(m.service.ctx)
	sess := &udpNATSession{
		key:        key,
		clientIP:   id.RemoteAddress,
		clientPort: id.RemotePort,
		netProto:   netProto,
		family:     family,
		ctx:        ctx,
		cancel:     cancel,
		sendCh:     make(chan udpNATOutbound, udpNATSendQueueSize),
	}
	sess.touch()
	sess.lruElem = m.lru.PushFront(sess)
	m.sessions[key] = sess
	return sess
}

func (m *udpNATManager) finishSession(sess *udpNATSession) {
	sess.cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessions[sess.key] != sess {
		m.service.flows.Done()
		return
	}
	delete(m.sessions, sess.key)
	if sess.lruElem != nil {
		m.lru.Remove(sess.lruElem)
		sess.lruElem = nil
	}
	releaseSlot(m.service.udpSessionSlots)
	m.service.endFlow()
}

// isFatalPacketWriteError reports whether a MultiPacketConn write error means
// the session itself is gone. Anything else (an unreachable or unresolvable
// destination, a filtered port, an oversized datagram) affects only that one
// datagram and must not tear down a mapping other peers still use.
func isFatalPacketWriteError(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF)
}

func (m *udpNATManager) runSession(
	sess *udpNATSession,
	route transport.Transport,
	dialer transport.PacketSessionDialer,
) {
	defer m.finishSession(sess)
	defer utils.Close(route)

	filtering := m.service.cfg.UDPFiltering.transportFiltering()
	conn, err := dialer.DialPacketSession(sess.ctx, sess.family, filtering)
	if err != nil {
		if errors.Is(err, transport.ErrPacketSessionUnsupported) {
			m.markLegacyFallback(sess.key.egressClass)
			m.relayViaLegacyFallback(sess, route)
			return
		}
		if !errors.Is(err, context.Canceled) {
			log.Printf("tun: UDP NAT session %s (%s) failed: %v", sess.key.egressClass, sess.family, err)
		}
		return
	}
	defer utils.Close(conn)

	// One flow per NAT mapping: it reaches any number of peers.
	flowCtx, flow := sess.ctx, (*transport.Flow)(nil)
	if transport.CurrentTracker() != nil {
		flowCtx, flow = transport.StartFlow(sess.ctx, transport.FlowMeta{
			Inbound: transport.InboundTUN,
			Network: "udp",
			Source:  endpointString(sess.clientIP, sess.clientPort),
			Target:  "*",
		}, nil)
		flow.SetRoute(route.String(), "")
	}
	defer flow.Finish()

	sessionCtx, cancel := context.WithCancel(flowCtx)
	defer cancel()
	stopClose := context.AfterFunc(sessionCtx, func() {
		_ = conn.Close()
	})
	defer stopClose()

	errc := make(chan error, 2)
	// Writer goroutine: TUN -> outbound MultiPacketConn
	go func() {
		timeout := m.service.udpIdleTimeout()
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		for {
			idleUntil := time.Unix(0, sess.activity.Load()).Add(timeout)
			wait := time.Until(idleUntil)
			if wait <= 0 {
				errc <- nil
				return
			}
			timer.Reset(wait)

			select {
			case <-sessionCtx.Done():
				errc <- sessionCtx.Err()
				return
			case <-timer.C:
				if time.Now().Before(time.Unix(0, sess.activity.Load()).Add(timeout)) {
					continue
				}
				errc <- nil
				return
			case item := <-sess.sendCh:
				sess.touch()
				_ = conn.SetWriteDeadline(time.Now().Add(timeout))
				if writeErr := conn.WritePacketTo(item.payload, item.target); writeErr != nil {
					if sessionCtx.Err() != nil {
						errc <- sessionCtx.Err()
						return
					}
					if isTimeout(writeErr) && !time.Now().Before(time.Unix(0, sess.activity.Load()).Add(timeout)) {
						errc <- nil
						return
					}
					if isFatalPacketWriteError(writeErr) {
						errc <- writeErr
						return
					}
					// Per-datagram failure: drop it and keep the mapping.
					continue
				}
				if len(item.payload) > 0 {
					transport.GlobalStats.AddTx(uint64(len(item.payload)))
					flow.AddTx(uint64(len(item.payload)))
				}
			}
		}
	}()

	// Reader goroutine: outbound MultiPacketConn -> TUN (writeUDPBack with true peer IP:port)
	go func() {
		timeout := m.service.udpIdleTimeout()
		for {
			if err := sessionCtx.Err(); err != nil {
				errc <- err
				return
			}
			idleUntil := time.Unix(0, sess.activity.Load()).Add(timeout)
			_ = conn.SetReadDeadline(idleUntil)
			payload, peer, readErr := conn.ReadPacketFrom()
			if readErr != nil {
				if sessionCtx.Err() != nil {
					errc <- sessionCtx.Err()
					return
				}
				if isTimeout(readErr) {
					if time.Now().Before(time.Unix(0, sess.activity.Load()).Add(timeout)) {
						continue
					}
					errc <- nil
					return
				}
				errc <- readErr
				return
			}
			if !peer.IsValid() {
				continue
			}
			sess.touch()
			if len(payload) > 0 {
				transport.GlobalStats.AddRx(uint64(len(payload)))
				flow.AddRx(uint64(len(payload)))
			}
			peerIP := tcpipAddressFromNetip(peer.Addr().Unmap())
			if err := m.service.writeUDPBack(
				peerIP,
				peer.Port(),
				sess.clientIP,
				sess.clientPort,
				sess.netProto,
				payload,
			); err != nil && sessionCtx.Err() == nil {
				log.Printf("tun: UDP NAT writeback to %s:%d failed: %v", sess.key.clientAddr, sess.clientPort, err)
			}
		}
	}()

	err1 := <-errc
	cancel()
	err2 := <-errc
	if err := udpFlowError(err1, err2); err != nil {
		log.Printf("tun: UDP NAT flow failed: %v", err)
	}
}

// relayViaLegacyFallback forwards every datagram queued before the far end
// answered Unimplemented to ProxyPacket over legacy per-target PacketDialer
// sockets, and relays replies for a short window, so the first packets of a
// flow are not lost while later packets switch to the 4-tuple path.
func (m *udpNATManager) relayViaLegacyFallback(sess *udpNATSession, route transport.Transport) {
	type legacyConn struct {
		packet net.PacketConn
		addr   net.Addr
	}
	conns := make(map[netip.AddrPort]legacyConn)
	timeout := m.service.udpIdleTimeout()
drain:
	for {
		select {
		case item := <-sess.sendCh:
			dst := item.target.Addr
			if !dst.IsValid() {
				continue
			}
			lc, ok := conns[dst]
			if !ok {
				packet, targetAddr, err := dialUDPPacket(sess.ctx, route, sess.family, dst.String())
				if err != nil {
					continue
				}
				lc = legacyConn{packet: packet, addr: targetAddr}
				conns[dst] = lc
			}
			_ = lc.packet.SetWriteDeadline(time.Now().Add(timeout))
			_, _ = lc.packet.WriteTo(item.payload, lc.addr)
		default:
			break drain
		}
	}

	window := min(timeout, udpNATLegacyReplyWindow)
	var wg sync.WaitGroup
	for dst, lc := range conns {
		wg.Go(func() {
			defer utils.Close(lc.packet)
			stop := context.AfterFunc(sess.ctx, func() { _ = lc.packet.Close() })
			defer stop()
			_ = lc.packet.SetReadDeadline(time.Now().Add(window))
			buf := make([]byte, udpDatagramSize)
			peerIP := tcpipAddressFromNetip(dst.Addr().Unmap())
			for {
				n, _, err := lc.packet.ReadFrom(buf)
				if err != nil {
					return
				}
				_ = m.service.writeUDPBack(peerIP, dst.Port(), sess.clientIP, sess.clientPort, sess.netProto, buf[:n])
			}
		})
	}
	wg.Wait()
}

func tcpipAddressFromNetip(addr netip.Addr) tcpip.Address {
	addr = addr.Unmap()
	if addr.Is4() {
		return tcpip.AddrFrom4(addr.As4())
	}
	return tcpip.AddrFrom16(addr.As16())
}

// writeUDPBack injects a UDP datagram directly into the gVisor stack from
// (srcAddr, srcPort) to (dstAddr, dstPort) without requiring a registered
// gVisor UDP endpoint. This powers both stateless UDP DNS hijacking and
// full-cone (EIM) UDP NAT replies.
func (s *Service) writeUDPBack(
	srcAddr tcpip.Address,
	srcPort uint16,
	dstAddr tcpip.Address,
	dstPort uint16,
	netProto tcpip.NetworkProtocolNumber,
	payload []byte,
) error {
	if s.stack == nil {
		return errors.New("tun: netstack is nil")
	}
	if len(payload) > math.MaxUint16-header.UDPMinimumSize {
		return fmt.Errorf("tun: UDP reply payload too large (%d bytes)", len(payload))
	}
	route, tcpErr := s.stack.FindRoute(s.nicID, srcAddr, dstAddr, netProto, false)
	if tcpErr != nil {
		return fmt.Errorf("tun: find route for UDP reply: %s", tcpErr)
	}
	defer route.Release()

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.UDPMinimumSize + int(route.MaxHeaderLength()),
		Payload:            buffer.MakeWithData(payload),
	})
	defer pkt.DecRef()

	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	udpHdr := header.UDP(pkt.TransportHeader().Push(header.UDPMinimumSize))
	pLen := uint16(pkt.Size()) // #nosec G115 -- payload+UDPMinimumSize is bounded to math.MaxUint16 above
	udpHdr.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  pLen,
	})

	// Compute the UDP checksum for both IPv4 and IPv6 so both kernel TUN peers
	// and in-memory link/pipe stacks accept the packet unconditionally.
	xsum := udpHdr.CalculateChecksum(checksum.Combine(
		route.PseudoHeaderChecksum(header.UDPProtocolNumber, pLen),
		pkt.Data().Checksum(),
	))
	if xsum != math.MaxUint16 {
		xsum = ^xsum
	}
	udpHdr.SetChecksum(xsum)

	if writeErr := route.WritePacket(stack.NetworkHeaderParams{
		Protocol: header.UDPProtocolNumber,
		TTL:      route.DefaultTTL(),
		TOS:      0,
	}, pkt); writeErr != nil {
		return fmt.Errorf("tun: write UDP reply: %s", writeErr)
	}
	return nil
}
