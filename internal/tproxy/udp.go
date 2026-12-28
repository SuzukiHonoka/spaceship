package tproxy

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
	"sync"
	"sync/atomic"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/sniff"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/utils"
)

const (
	udpDatagramSize = 65535
	udpOOBSize      = 1024

	udpSendQueueSize       = 64
	udpFlowCacheCapacity   = 4096
	udpLegacyFallbackTTL   = time.Minute
	udpLegacyReplyWindow   = 5 * time.Second
	maxReplySocketsPerSess = 32
	udpReplyWriteTimeout   = 5 * time.Second
)

var udpBuffers = sync.Pool{
	New: func() any {
		buf := make([]byte, udpDatagramSize)
		return &buf
	},
}

type udpFlowKey struct {
	client netip.AddrPort
	dst    netip.AddrPort
}

type udpFlowPin struct {
	key         udpFlowKey
	egressClass string
	name        string
	lastSeen    int64
	elem        *list.Element
}

type udpNATKey struct {
	clientAddr  netip.Addr
	clientPort  uint16
	dstAddr     netip.Addr // set only in AD mode
	familyV6    bool
	egressClass string
}

type udpNATOutbound struct {
	payload []byte
	target  transport.PacketTarget
}

type udpManagedSession interface {
	cancelSession()
	detachFromManagerLocked(m *udpManager)
}

type udpNATSession struct {
	key      udpNATKey
	client   netip.AddrPort
	family   string
	ctx      context.Context
	cancel   context.CancelFunc
	sendCh   chan udpNATOutbound
	activity atomic.Int64
	lruElem  *list.Element
	replies  *replySocketCache
}

func (u *udpNATSession) touch() {
	u.activity.Store(time.Now().UnixNano())
}

func (u *udpNATSession) cancelSession() {
	u.cancel()
}

func (u *udpNATSession) detachFromManagerLocked(m *udpManager) {
	if m.natSessions[u.key] == u {
		delete(m.natSessions, u.key)
	}
	u.lruElem = nil
}

type udp4TupleSession struct {
	key      udpFlowKey
	family   string
	name     string
	ctx      context.Context
	cancel   context.CancelFunc
	sendCh   chan []byte
	activity atomic.Int64
	lruElem  *list.Element
	replies  *replySocketCache
}

func (u *udp4TupleSession) touch() {
	u.activity.Store(time.Now().UnixNano())
}

func (u *udp4TupleSession) cancelSession() {
	u.cancel()
}

func (u *udp4TupleSession) detachFromManagerLocked(m *udpManager) {
	if m.tupleSessions[u.key] == u {
		delete(m.tupleSessions, u.key)
	}
	u.lruElem = nil
}

type replyEntry struct {
	peer netip.AddrPort
	conn net.Conn
	elem *list.Element
}

// replySocketCache maintains a bounded per-session LRU of connected
// IP_TRANSPARENT UDP reply sockets (local=peer, remote=client). Keeping a
// socket per active peer avoids per-datagram socket/bind churn on high-rate
// flows such as QUIC, while reading from each connected socket guarantees that
// packets Linux netfilter's established TPROXY lookup routes directly to it
// are fed straight back into the session rather than dropped.
type replySocketCache struct {
	server *Server
	client netip.AddrPort
	limit  int

	mu      sync.Mutex
	closed  bool
	sockets map[netip.AddrPort]*replyEntry
	lru     *list.List
	wg      sync.WaitGroup
}

func newReplySocketCache(server *Server, client netip.AddrPort, limit int) *replySocketCache {
	if limit <= 0 {
		limit = 1
	}
	return &replySocketCache{
		server:  server,
		client:  client,
		limit:   limit,
		sockets: make(map[netip.AddrPort]*replyEntry),
		lru:     list.New(),
	}
}

func (c *replySocketCache) writeReply(peer netip.AddrPort, payload []byte) error {
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	conn, err := c.getOrDial(peer)
	if err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(udpReplyWriteTimeout))
	n, writeErr := conn.Write(payload)
	if writeErr != nil {
		// If a cached socket was evicted or reset concurrently, drop it and
		// retry once with a fresh dial.
		c.evictPeer(peer, conn)
		if c.isClosed() {
			return writeErr
		}
		conn2, dialErr := c.getOrDial(peer)
		if dialErr != nil {
			return dialErr
		}
		_ = conn2.SetWriteDeadline(time.Now().Add(udpReplyWriteTimeout))
		n, writeErr = conn2.Write(payload)
		if writeErr != nil {
			c.evictPeer(peer, conn2)
			return writeErr
		}
	}
	if n != len(payload) {
		return io.ErrShortWrite
	}
	return nil
}

func (c *replySocketCache) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *replySocketCache) getOrDial(peer netip.AddrPort) (net.Conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if entry, ok := c.sockets[peer]; ok {
		c.lru.MoveToFront(entry.elem)
		conn := entry.conn
		c.mu.Unlock()
		return conn, nil
	}
	c.mu.Unlock()

	conn, err := c.server.dialReply(peer, c.client)
	if err != nil {
		return nil, err
	}

	var evicted net.Conn
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	if existing, ok := c.sockets[peer]; ok {
		c.lru.MoveToFront(existing.elem)
		existingConn := existing.conn
		c.mu.Unlock()
		_ = conn.Close()
		return existingConn, nil
	}
	if len(c.sockets) >= c.limit {
		if back := c.lru.Back(); back != nil {
			victim := back.Value.(*replyEntry)
			delete(c.sockets, victim.peer)
			c.lru.Remove(back)
			evicted = victim.conn
		}
	}
	entry := &replyEntry{peer: peer, conn: conn}
	entry.elem = c.lru.PushFront(entry)
	c.sockets[peer] = entry
	c.wg.Add(1)
	c.mu.Unlock()

	if evicted != nil {
		_ = evicted.Close()
	}

	go c.readLoop(peer, conn)
	return conn, nil
}

func (c *replySocketCache) readLoop(peer netip.AddrPort, conn net.Conn) {
	defer c.wg.Done()
	defer c.evictPeer(peer, conn)
	for {
		payload, err := readReplyDatagram(conn)
		if err != nil {
			return
		}
		if c.server.ctx.Err() != nil {
			return
		}
		c.server.handleUDPDatagram(c.client, peer, payload)
	}
}

func (c *replySocketCache) evictPeer(peer netip.AddrPort, expected net.Conn) {
	c.mu.Lock()
	entry, ok := c.sockets[peer]
	if !ok || entry.conn != expected {
		c.mu.Unlock()
		return
	}
	delete(c.sockets, peer)
	c.lru.Remove(entry.elem)
	c.mu.Unlock()
	_ = expected.Close()
}

func (c *replySocketCache) closeAll() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		c.wg.Wait()
		return
	}
	c.closed = true
	conns := make([]net.Conn, 0, len(c.sockets))
	for _, entry := range c.sockets {
		conns = append(conns, entry.conn)
	}
	clear(c.sockets)
	c.lru.Init()
	c.mu.Unlock()

	for _, conn := range conns {
		_ = conn.Close()
	}
	c.wg.Wait()
}

// udpManager manages both RFC 4787 EIM/AD NAT sessions and 4-tuple UDP
// sessions under a single lock and unified MaxUDPSessions LRU budget.
type udpManager struct {
	server *Server

	mu            sync.Mutex
	closed        bool
	natSessions   map[udpNATKey]*udpNATSession
	tupleSessions map[udpFlowKey]*udp4TupleSession
	lru           *list.List
	flows         map[udpFlowKey]*udpFlowPin
	flowLRU       *list.List
	legacyUntil   map[string]time.Time
}

func newUDPManager(s *Server) *udpManager {
	return &udpManager{
		server:        s,
		natSessions:   make(map[udpNATKey]*udpNATSession),
		tupleSessions: make(map[udpFlowKey]*udp4TupleSession),
		lru:           list.New(),
		flows:         make(map[udpFlowKey]*udpFlowPin),
		flowLRU:       list.New(),
		legacyUntil:   make(map[string]time.Time),
	}
}

func (m *udpManager) closeAll() {
	m.mu.Lock()
	m.closed = true
	sessions := make([]udpManagedSession, 0, len(m.natSessions)+len(m.tupleSessions))
	for _, sess := range m.natSessions {
		sessions = append(sessions, sess)
	}
	for _, sess := range m.tupleSessions {
		sessions = append(sessions, sess)
	}
	clear(m.flows)
	m.flowLRU.Init()
	clear(m.legacyUntil)
	m.mu.Unlock()

	for _, sess := range sessions {
		sess.cancelSession()
	}
}

func (s *Server) udpReadLoop(conn *net.UDPConn) error {
	payloadBuf := make([]byte, udpDatagramSize)
	oobBuf := make([]byte, udpOOBSize)
	var delay time.Duration

	for {
		n, oobn, _, srcAddr, err := conn.ReadMsgUDPAddrPort(payloadBuf, oobBuf)
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return err
			}
			if isTemporaryNetError(err) {
				if delay == 0 {
					delay = 5 * time.Millisecond
				} else {
					delay *= 2
				}
				if delay > time.Second {
					delay = time.Second
				}
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
					continue
				case <-s.ctx.Done():
					if !timer.Stop() {
						<-timer.C
					}
					return s.ctx.Err()
				}
			}
			return err
		}
		delay = 0

		client := netip.AddrPortFrom(srcAddr.Addr().Unmap(), srcAddr.Port())
		if err := validateUDPAddrPort(client); err != nil {
			continue
		}
		origDst, err := parseOrigDstFromOOB(oobBuf[:oobn])
		if err != nil {
			log.Printf("tproxy: udp from %s: %v", client, err)
			continue
		}
		origDst = netip.AddrPortFrom(origDst.Addr().Unmap(), origDst.Port())
		if err := validateUDPAddrPort(origDst); err != nil {
			continue
		}
		if s.isUDPListenerEndpoint(origDst) {
			continue
		}
		s.handleUDPDatagram(client, origDst, payloadBuf[:n])
	}
}

// handleUDPDatagram routes and forwards one client UDP datagram. It is safe to
// call from both the main TPROXY UDP listener and connected reply socket
// readers.
func (s *Server) handleUDPDatagram(client, destination netip.AddrPort, payload []byte) {
	if s.ctx.Err() != nil {
		return
	}
	client = netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
	destination = netip.AddrPortFrom(destination.Addr().Unmap(), destination.Port())
	if validateUDPAddrPort(client) != nil || validateUDPAddrPort(destination) != nil {
		return
	}

	flow := udpFlowKey{client: client, dst: destination}

	// Fast path 1: already-running 4-tuple session (APD or non-EIM egress).
	if s.udp.enqueueExistingTuple(flow, payload) {
		return
	}

	// Fast path 2: pinned EIM/AD flow with an already-running NAT session.
	if s.cfg.UDPMapping != UDPMappingAPD {
		pinned, hasPin := s.udp.lookupFlow(flow)
		if hasPin && s.udp.enqueueExistingNAT(client, destination, pinned.egressClass, payload) {
			return
		}
		route, name, err := s.resolveUDPRoute(destination, payload, pinned.name, hasPin)
		if err != nil {
			return
		}
		if handled := s.udp.handleNATPacket(client, destination, flow, route, route.String(), name, payload); handled {
			return
		}
		s.udp.handleTuplePacket(flow, route, name, payload)
		return
	}

	route, name, err := s.resolveUDPRoute(destination, payload, "", false)
	if err != nil {
		return
	}
	s.udp.handleTuplePacket(flow, route, name, payload)
}

func (s *Server) resolveUDPRoute(
	destination netip.AddrPort,
	payload []byte,
	pinnedName string,
	pinned bool,
) (transport.Transport, string, error) {
	ip := destination.Addr().String()
	name := pinnedName
	if !pinned && (s.resolveRoute != nil || router.IPNeedsSniff(ip)) {
		name = sniff.QUICServerName(payload)
	}
	route, err := s.lookupPacketRoute(ip, name)
	if err != nil {
		return nil, "", err
	}
	return route, name, nil
}

func (m *udpManager) lookupFlow(flow udpFlowKey) (udpFlowPin, bool) {
	now := time.Now().UnixNano()
	idle := int64(m.server.cfg.UDPIdleTimeout)
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.flows[flow]
	if !ok {
		return udpFlowPin{}, false
	}
	if now-f.lastSeen > idle {
		m.flowLRU.Remove(f.elem)
		delete(m.flows, flow)
		return udpFlowPin{}, false
	}
	f.lastSeen = now
	m.flowLRU.MoveToFront(f.elem)
	return udpFlowPin{key: f.key, egressClass: f.egressClass, name: f.name}, true
}

func (m *udpManager) recordFlowLocked(flow udpFlowKey, egressClass, name string) {
	now := time.Now().UnixNano()
	if f, ok := m.flows[flow]; ok {
		f.egressClass, f.name, f.lastSeen = egressClass, name, now
		m.flowLRU.MoveToFront(f.elem)
		return
	}
	if m.flowLRU.Len() >= udpFlowCacheCapacity {
		if back := m.flowLRU.Back(); back != nil {
			delete(m.flows, back.Value.(*udpFlowPin).key)
			m.flowLRU.Remove(back)
		}
	}
	f := &udpFlowPin{key: flow, egressClass: egressClass, name: name, lastSeen: now}
	f.elem = m.flowLRU.PushFront(f)
	m.flows[flow] = f
}

func (m *udpManager) inLegacyFallbackLocked(egressClass string) bool {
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

func (m *udpManager) inLegacyFallback(egressClass string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inLegacyFallbackLocked(egressClass)
}

func (m *udpManager) markLegacyFallback(egressClass string) {
	m.mu.Lock()
	m.legacyUntil[egressClass] = time.Now().Add(udpLegacyFallbackTTL)
	m.mu.Unlock()
}

func (m *udpManager) natKey(client, destination netip.AddrPort, egressClass string) udpNATKey {
	key := udpNATKey{
		clientAddr:  client.Addr().Unmap(),
		clientPort:  client.Port(),
		familyV6:    destination.Addr().Is6(),
		egressClass: egressClass,
	}
	if m.server.cfg.UDPMapping == UDPMappingAD {
		key.dstAddr = destination.Addr().Unmap()
	}
	return key
}

func (m *udpManager) enqueueExistingTuple(flow udpFlowKey, payload []byte) bool {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return true
	}
	sess, exists := m.tupleSessions[flow]
	if !exists {
		m.mu.Unlock()
		return false
	}
	if sess.lruElem != nil {
		m.lru.MoveToFront(sess.lruElem)
	}
	sess.touch()
	cp := append([]byte(nil), payload...)
	select {
	case sess.sendCh <- cp:
	default:
	}
	m.mu.Unlock()
	return true
}

func (m *udpManager) enqueueExistingNAT(client, destination netip.AddrPort, egressClass string, payload []byte) bool {
	key := m.natKey(client, destination, egressClass)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return true
	}
	if m.inLegacyFallbackLocked(egressClass) {
		m.mu.Unlock()
		return false
	}
	sess, exists := m.natSessions[key]
	if !exists {
		m.mu.Unlock()
		return false
	}
	if sess.lruElem != nil {
		m.lru.MoveToFront(sess.lruElem)
	}
	m.enqueueNAT(sess, destination, payload)
	m.mu.Unlock()
	return true
}

func (m *udpManager) enqueueNAT(sess *udpNATSession, destination netip.AddrPort, payload []byte) {
	sess.touch()
	item := udpNATOutbound{
		payload: append([]byte(nil), payload...),
		target:  transport.PacketTarget{Addr: destination, Port: destination.Port()},
	}
	select {
	case sess.sendCh <- item:
	default:
		// Per-session queue full under burst: drop cleanly (UDP semantics).
	}
}

func (m *udpManager) evictLRULocked() bool {
	if m.lru.Len() < m.server.cfg.MaxUDPSessions {
		return false
	}
	back := m.lru.Back()
	if back == nil {
		return false
	}
	victim := back.Value.(udpManagedSession)
	m.lru.Remove(back)
	victim.detachFromManagerLocked(m)
	m.server.activeUDP.Store(int64(m.lru.Len()))
	victim.cancelSession()
	return true
}

func (m *udpManager) handleNATPacket(
	client netip.AddrPort,
	destination netip.AddrPort,
	flow udpFlowKey,
	route transport.Transport,
	egressClass string,
	name string,
	payload []byte,
) bool {
	dialer, ok := route.(transport.PacketSessionDialer)
	if !ok || m.inLegacyFallback(egressClass) {
		return false
	}

	key := m.natKey(client, destination, egressClass)
	family := "udp4"
	if key.familyV6 {
		family = "udp6"
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = route.Close()
		return true
	}
	if m.inLegacyFallbackLocked(egressClass) {
		m.mu.Unlock()
		return false
	}
	if existing, exists := m.natSessions[key]; exists {
		if existing.lruElem != nil {
			m.lru.MoveToFront(existing.lruElem)
		}
		m.recordFlowLocked(flow, egressClass, name)
		m.enqueueNAT(existing, destination, payload)
		m.mu.Unlock()
		_ = route.Close()
		return true
	}

	evicted := m.evictLRULocked()
	// #nosec G118 -- cancel is retained by udpNATSession and invoked by finishNATSession/closeAll.
	ctx, cancel := context.WithCancel(m.server.ctx)
	sess := &udpNATSession{
		key:     key,
		client:  client,
		family:  family,
		ctx:     ctx,
		cancel:  cancel,
		sendCh:  make(chan udpNATOutbound, udpSendQueueSize),
		replies: newReplySocketCache(m.server, client, maxReplySocketsPerSess),
	}
	sess.touch()
	sess.lruElem = m.lru.PushFront(sess)
	m.natSessions[key] = sess
	m.server.activeUDP.Store(int64(m.lru.Len()))
	m.recordFlowLocked(flow, egressClass, name)
	m.enqueueNAT(sess, destination, payload)
	m.server.handlers.Add(1)
	m.mu.Unlock()

	if evicted {
		m.server.noteUDPSessionEvicted()
	}

	go m.runNATSession(sess, route, dialer)
	return true
}

func (m *udpManager) finishNATSession(sess *udpNATSession) {
	sess.cancel()
	sess.replies.closeAll()
	m.mu.Lock()
	if m.natSessions[sess.key] == sess {
		delete(m.natSessions, sess.key)
		if sess.lruElem != nil {
			m.lru.Remove(sess.lruElem)
			sess.lruElem = nil
		}
		m.server.activeUDP.Store(int64(m.lru.Len()))
	}
	m.mu.Unlock()
	m.server.handlers.Done()
}

func (m *udpManager) runNATSession(
	sess *udpNATSession,
	route transport.Transport,
	dialer transport.PacketSessionDialer,
) {
	defer m.finishNATSession(sess)
	defer utils.Close(route)

	filtering := m.server.cfg.UDPFiltering.transportFiltering()
	conn, err := dialer.DialPacketSession(sess.ctx, sess.family, filtering)
	if err != nil {
		if errors.Is(err, transport.ErrPacketSessionUnsupported) {
			m.markLegacyFallback(sess.key.egressClass)
			m.relayViaLegacyFallback(sess, route)
			return
		}
		if !errors.Is(err, context.Canceled) {
			log.Printf("tproxy: UDP NAT session %s (%s) failed: %v", sess.key.egressClass, sess.family, err)
		}
		return
	}
	defer utils.Close(conn)

	flowCtx, flow := sess.ctx, (*transport.Flow)(nil)
	if transport.CurrentTracker() != nil {
		flowCtx, flow = transport.StartFlow(sess.ctx, transport.FlowMeta{
			Inbound: transport.InboundTPROXY,
			Network: "udp",
			Source:  sess.client.String(),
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

	timeout := m.server.cfg.UDPIdleTimeout
	errc := make(chan error, 2)

	// Writer: client -> outbound MultiPacketConn
	go func() {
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
					continue
				}
				if len(item.payload) > 0 {
					transport.GlobalStats.AddTx(uint64(len(item.payload)))
					flow.AddTx(uint64(len(item.payload)))
				}
			}
		}
	}()

	// Reader: outbound MultiPacketConn -> transparent reply socket to client
	go func() {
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
			if err := sess.replies.writeReply(peer, payload); err != nil && sessionCtx.Err() == nil {
				log.Printf("tproxy: UDP NAT reply %s -> %s failed: %v", peer, sess.client, err)
			}
		}
	}()

	err1 := <-errc
	cancel()
	err2 := <-errc
	if err := udpFlowError(err1, err2); err != nil {
		log.Printf("tproxy: UDP NAT flow failed: %v", err)
	}
}

func (m *udpManager) relayViaLegacyFallback(sess *udpNATSession, route transport.Transport) {
	type legacyConn struct {
		packet net.PacketConn
		addr   net.Addr
	}
	conns := make(map[netip.AddrPort]legacyConn)
	timeout := m.server.cfg.UDPIdleTimeout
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

	window := min(timeout, udpLegacyReplyWindow)
	var wg sync.WaitGroup
	for dst, lc := range conns {
		wg.Go(func() {
			defer utils.Close(lc.packet)
			stop := context.AfterFunc(sess.ctx, func() { _ = lc.packet.Close() })
			defer stop()
			_ = lc.packet.SetReadDeadline(time.Now().Add(window))
			buf := make([]byte, udpDatagramSize)
			for {
				n, _, err := lc.packet.ReadFrom(buf)
				if err != nil {
					return
				}
				_ = sess.replies.writeReply(dst, buf[:n])
			}
		})
	}
	wg.Wait()
}

func (m *udpManager) handleTuplePacket(
	flow udpFlowKey,
	route transport.Transport,
	name string,
	payload []byte,
) {
	family := "udp4"
	if flow.dst.Addr().Is6() {
		family = "udp6"
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = route.Close()
		return
	}
	if existing, exists := m.tupleSessions[flow]; exists {
		if existing.lruElem != nil {
			m.lru.MoveToFront(existing.lruElem)
		}
		existing.touch()
		cp := append([]byte(nil), payload...)
		select {
		case existing.sendCh <- cp:
		default:
		}
		m.mu.Unlock()
		_ = route.Close()
		return
	}

	evicted := m.evictLRULocked()
	// #nosec G118 -- cancel is retained by udp4TupleSession and invoked by finishTupleSession/closeAll.
	ctx, cancel := context.WithCancel(m.server.ctx)
	sess := &udp4TupleSession{
		key:     flow,
		family:  family,
		name:    name,
		ctx:     ctx,
		cancel:  cancel,
		sendCh:  make(chan []byte, udpSendQueueSize),
		replies: newReplySocketCache(m.server, flow.client, 1),
	}
	sess.touch()
	sess.lruElem = m.lru.PushFront(sess)
	m.tupleSessions[flow] = sess
	m.server.activeUDP.Store(int64(m.lru.Len()))
	sess.sendCh <- append([]byte(nil), payload...)
	m.server.handlers.Add(1)
	m.mu.Unlock()

	if evicted {
		m.server.noteUDPSessionEvicted()
	}

	go m.runTupleSession(sess, route)
}

func (m *udpManager) finishTupleSession(sess *udp4TupleSession) {
	sess.cancel()
	sess.replies.closeAll()
	m.mu.Lock()
	if m.tupleSessions[sess.key] == sess {
		delete(m.tupleSessions, sess.key)
		if sess.lruElem != nil {
			m.lru.Remove(sess.lruElem)
			sess.lruElem = nil
		}
		m.server.activeUDP.Store(int64(m.lru.Len()))
	}
	m.mu.Unlock()
	m.server.handlers.Done()
}

func (m *udpManager) runTupleSession(sess *udp4TupleSession, route transport.Transport) {
	defer m.finishTupleSession(sess)
	defer utils.Close(route)

	flowCtx, flow := sess.ctx, (*transport.Flow)(nil)
	if transport.CurrentTracker() != nil {
		flowCtx, flow = transport.StartFlow(sess.ctx, transport.FlowMeta{
			Inbound: transport.InboundTPROXY,
			Network: "udp",
			Source:  sess.key.client.String(),
			Target:  sess.key.dst.String(),
		}, nil)
		if sess.name != "" {
			flow.SetSniffed(sess.name, "quic")
		}
		router.NoteFlowRoute(flow, sess.key.dst.Addr().String(), sess.name, route.String())
	}
	defer flow.Finish()

	packet, target, err := dialUDPPacket(flowCtx, route, sess.family, sess.key.dst.String())
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			log.Printf("tproxy: UDP route %s: %v", sess.key.dst, err)
		}
		return
	}
	defer utils.Close(packet)

	sessionCtx, cancel := context.WithCancel(flowCtx)
	defer cancel()
	stopClose := context.AfterFunc(sessionCtx, func() {
		_ = packet.Close()
	})
	defer stopClose()

	timeout := m.server.cfg.UDPIdleTimeout
	errc := make(chan error, 2)

	// Writer: client -> outbound net.PacketConn
	go func() {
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
			case payload := <-sess.sendCh:
				sess.touch()
				_ = packet.SetWriteDeadline(time.Now().Add(timeout))
				n, writeErr := packet.WriteTo(payload, target)
				if n > 0 {
					transport.GlobalStats.AddTx(uint64(n))
					flow.AddTx(uint64(n))
				}
				if writeErr != nil {
					if sessionCtx.Err() != nil {
						errc <- sessionCtx.Err()
						return
					}
					if isTimeout(writeErr) && !time.Now().Before(time.Unix(0, sess.activity.Load()).Add(timeout)) {
						errc <- nil
						return
					}
					errc <- writeErr
					return
				}
				if n != len(payload) {
					errc <- io.ErrShortWrite
					return
				}
			}
		}
	}()

	// Reader: outbound net.PacketConn -> transparent reply socket to client
	go func() {
		readPacket := routePacketReader(packet)
		for {
			if err := sessionCtx.Err(); err != nil {
				errc <- err
				return
			}
			idleUntil := time.Unix(0, sess.activity.Load()).Add(timeout)
			payload, readErr := readPacket(idleUntil)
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
			sess.touch()
			if len(payload) > 0 {
				transport.GlobalStats.AddRx(uint64(len(payload)))
				flow.AddRx(uint64(len(payload)))
			}
			if err := sess.replies.writeReply(sess.key.dst, payload); err != nil && sessionCtx.Err() == nil {
				log.Printf("tproxy: UDP reply %s -> %s failed: %v", sess.key.dst, sess.key.client, err)
			}
		}
	}()

	err1 := <-errc
	cancel()
	err2 := <-errc
	if err := udpFlowError(err1, err2); err != nil {
		log.Printf("tproxy: UDP flow failed: %v", err)
	}
}

func routePacketReader(packet net.PacketConn) func(time.Time) ([]byte, error) {
	if reader, ok := packet.(transport.PacketReader); ok {
		return func(deadline time.Time) ([]byte, error) {
			_ = packet.SetReadDeadline(deadline)
			payload, _, err := reader.ReadPacket()
			return payload, err
		}
	}
	var buf []byte
	return func(deadline time.Time) ([]byte, error) {
		if buf == nil {
			buf = make([]byte, udpDatagramSize)
		}
		_ = packet.SetReadDeadline(deadline)
		n, _, err := packet.ReadFrom(buf)
		return buf[:n], err
	}
}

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
	parsed, err := netip.ParseAddrPort(target)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("invalid udp target %s: %w", target, err)
	}
	return conn, net.UDPAddrFromAddrPort(parsed), nil
}

func isFatalPacketWriteError(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF)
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
