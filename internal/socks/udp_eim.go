package socks

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

// eimSessionEntry tracks one RFC 4787 Endpoint-Independent Mapping session
// shared across all destinations for a (clientAddr, egress, family) tuple.
type eimSessionEntry struct {
	session   transport.MultiPacketConn
	route     transport.Transport
	limiter   *udpResourceLimiter
	clientKey string
	lastSeen  atomic.Int64
	closeOnce sync.Once
}

func (e *eimSessionEntry) Close() {
	e.closeOnce.Do(func() {
		if e.session != nil {
			_ = e.session.Close()
		}
		if e.route != nil {
			_ = e.route.Close()
		}
		e.limiter.release(e.clientKey)
	})
}

type eimSessionTable struct {
	mu      sync.RWMutex
	entries map[string]*eimSessionEntry
}

func (t *eimSessionTable) Load(key string) (*eimSessionEntry, bool) {
	t.mu.RLock()
	entry, ok := t.entries[key]
	t.mu.RUnlock()
	return entry, ok
}

func (t *eimSessionTable) Install(key string, entry *eimSessionEntry, limit int) (actual, evicted *eimSessionEntry, installed bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.entries == nil {
		t.entries = make(map[string]*eimSessionEntry)
	}
	if cur, ok := t.entries[key]; ok {
		return cur, nil, false
	}
	if limit > 0 && len(t.entries) >= limit {
		var oldestKey string
		var oldest *eimSessionEntry
		for k, v := range t.entries {
			if oldest == nil || v.lastSeen.Load() < oldest.lastSeen.Load() {
				oldestKey = k
				oldest = v
			}
		}
		if oldest != nil {
			delete(t.entries, oldestKey)
			evicted = oldest
		}
	}
	t.entries[key] = entry
	return entry, evicted, true
}

func (t *eimSessionTable) DeleteIf(key string, expected *eimSessionEntry) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.entries[key] != expected {
		return false
	}
	delete(t.entries, key)
	return true
}

func (t *eimSessionTable) Drain() []*eimSessionEntry {
	t.mu.Lock()
	entries := make([]*eimSessionEntry, 0, len(t.entries))
	for _, entry := range t.entries {
		entries = append(entries, entry)
	}
	t.entries = nil
	t.mu.Unlock()
	return entries
}

// eimRouteCacheTTL bounds how long a relay reuses one routing decision for a
// (client, destination IP) pair, so a router reload takes effect promptly.
const eimRouteCacheTTL = 30 * time.Second

// eimRouteDecision caches whether datagrams from one client to one destination
// IP use an EIM packet session (and which one) or the legacy 4-tuple path, so
// the router does not build and close a transport for every datagram.
type eimRouteDecision struct {
	eim        bool
	sessionKey string
	expires    int64
}

type eimRouteCache struct {
	mu      sync.Mutex
	entries map[string]eimRouteDecision
}

func (c *eimRouteCache) get(key string, now int64) (eimRouteDecision, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, ok := c.entries[key]
	if !ok {
		return eimRouteDecision{}, false
	}
	if now >= d.expires {
		delete(c.entries, key)
		return eimRouteDecision{}, false
	}
	return d, true
}

func (c *eimRouteCache) put(key string, d eimRouteDecision, limit int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]eimRouteDecision)
	}
	if _, exists := c.entries[key]; !exists && limit > 0 && len(c.entries) >= limit {
		now := time.Now().UnixNano()
		for k, v := range c.entries {
			if now >= v.expires {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= limit {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}
	c.entries[key] = d
}

func (c *eimRouteCache) clear() {
	c.mu.Lock()
	c.entries = nil
	c.mu.Unlock()
}

// packetTargetFromAddrSpec maps a SOCKS5 UDP destination to an EIM packet
// target. Only IP destinations use EIM: a domain target stays on the legacy
// 4-tuple path, which dials "udp" with dual-stack resolution (so IPv6-only
// names work) and lets a proxy egress resolve the name remotely.
func packetTargetFromAddrSpec(spec *AddrSpec) (target transport.PacketTarget, family string, ok bool) {
	if spec == nil || spec.Port == 0 || len(spec.IP) == 0 {
		return transport.PacketTarget{}, "", false
	}
	addr, parsed := netip.AddrFromSlice(spec.IP)
	if !parsed {
		return transport.PacketTarget{}, "", false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		family = "udp4"
	} else {
		family = "udp6"
	}
	return transport.PacketTarget{
		Addr: netip.AddrPortFrom(addr, spec.Port),
		Port: spec.Port,
	}, family, true
}

// tryHandlePacketEIM forwards a SOCKS5 UDP datagram through an EIM
// MultiPacketConn when the resolved route supports PacketSessionDialer.
// It returns handled=false when the caller should fall back to legacy 4-tuple NAT.
func (r *UDPRelay) tryHandlePacketEIM(header *UDPHeader, payload []byte, clientAddr net.Addr) (handled bool) {
	dst, family, ok := packetTargetFromAddrSpec(header.Addr)
	if !ok {
		return false
	}
	select {
	case <-r.done:
		return true
	default:
	}

	host := dst.Addr.Addr().String()
	limit := orDefault(r.maxNATEntries, defaultMaxNATEntries)
	routeKey := clientAddr.String() + "|" + host
	now := time.Now()
	if decision, cached := r.eimRoutes.get(routeKey, now.UnixNano()); cached {
		if !decision.eim {
			return false
		}
		if entry, live := r.eimTable.Load(decision.sessionKey); live {
			return r.writeEIM(entry, payload, dst, header)
		}
	}

	getRoute := r.getRoute
	if getRoute == nil {
		getRoute = router.GetPacketRoute
	}
	route, err := getRoute(host)
	if err != nil {
		// Let the legacy path log/handle route errors identically.
		return false
	}
	expires := now.Add(eimRouteCacheTTL).UnixNano()
	sessionDialer, supportsEIM := route.(transport.PacketSessionDialer)
	if !supportsEIM {
		_ = route.Close()
		r.eimRoutes.put(routeKey, eimRouteDecision{expires: expires}, limit*4)
		return false
	}

	key := fmt.Sprintf("eim|%s|%s|%s", clientAddr.String(), route.String(), family)
	entry, ok := r.eimTable.Load(key)
	if ok {
		_ = route.Close()
	} else {
		var dialErr error
		entry, dialErr = r.getOrCreateEIMSession(key, route, sessionDialer, family, clientAddr)
		if dialErr != nil {
			if errors.Is(dialErr, transport.ErrPacketSessionUnsupported) {
				r.eimRoutes.put(routeKey, eimRouteDecision{expires: expires}, limit*4)
				return false
			}
			log.Printf("socks5: udp eim session %s failed: %v", key, dialErr)
			return true
		}
	}
	r.eimRoutes.put(routeKey, eimRouteDecision{eim: true, sessionKey: key, expires: expires}, limit*4)
	return r.writeEIM(entry, payload, dst, header)
}

func (r *UDPRelay) writeEIM(entry *eimSessionEntry, payload []byte, dst transport.PacketTarget, header *UDPHeader) bool {
	if err := entry.session.WritePacketTo(payload, dst); err != nil {
		log.Printf("socks5: udp eim write to %s: %v", header.Addr.Address(), err)
		return true
	}
	entry.lastSeen.Store(time.Now().UnixNano())
	if len(payload) > 0 {
		transport.GlobalStats.AddTx(uint64(len(payload)))
		r.flow.AddTx(uint64(len(payload)))
	}
	return true
}

func (r *UDPRelay) getOrCreateEIMSession(
	key string,
	route transport.Transport,
	dialer transport.PacketSessionDialer,
	family string,
	clientAddr net.Addr,
) (*eimSessionEntry, error) {
	adoptedRoute := false
	defer func() {
		if !adoptedRoute {
			_ = route.Close()
		}
	}()

	res, err, _ := r.dialGroup.Do(key, func() (any, error) {
		if existing, ok := r.eimTable.Load(key); ok {
			return existing, nil
		}

		limiter := r.natLimiter
		if limiter == nil {
			_, limiter, _ = udpLimiters()
		}
		if !limiter.acquire(r.clientKey) {
			return nil, ErrUDPNATLimit
		}

		ctx := r.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		sess, err := dialer.DialPacketSession(ctx, family, transport.PacketFilteringEIF)
		if err != nil {
			limiter.release(r.clientKey)
			return nil, err
		}

		adoptedRoute = true
		entry := &eimSessionEntry{
			session:   sess,
			route:     route,
			limiter:   limiter,
			clientKey: r.clientKey,
		}
		entry.lastSeen.Store(time.Now().UnixNano())

		limit := orDefault(r.maxNATEntries, defaultMaxNATEntries)
		actual, evicted, installed := r.eimTable.Install(key, entry, limit)
		if evicted != nil {
			evicted.Close()
		}
		if !installed {
			entry.Close()
			return actual, nil
		}

		select {
		case <-r.done:
			r.eimTable.DeleteIf(key, entry)
			entry.Close()
			return nil, net.ErrClosed
		default:
		}

		go r.reverseEIMRelay(entry, key, clientAddr)
		return entry, nil
	})
	if err != nil {
		return nil, err
	}
	return res.(*eimSessionEntry), nil
}

func (r *UDPRelay) reverseEIMRelay(entry *eimSessionEntry, key string, clientAddr net.Addr) {
	defer func() {
		entry.Close()
		r.eimTable.DeleteIf(key, entry)
	}()

	for {
		_ = entry.session.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		payload, peer, err := entry.session.ReadPacketFrom()
		if err != nil {
			select {
			case <-r.done:
				return
			default:
			}
			if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
				if cur, ok := r.eimTable.Load(key); ok && cur == entry {
					if time.Since(time.Unix(0, cur.lastSeen.Load())) < udpIdleTimeout {
						continue
					}
				}
				return
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("socks5: udp eim reverse relay %s: %v", key, err)
			return
		}

		if !peer.IsValid() {
			continue
		}
		spec := &AddrSpec{
			IP:   net.IP(peer.Addr().Unmap().AsSlice()),
			Port: peer.Port(),
		}
		hdr, err := MarshalUDPHeader(spec)
		if err != nil || len(hdr)+len(payload) > udpMaxPacketSize {
			continue
		}
		if cur, ok := r.eimTable.Load(key); ok && cur == entry {
			cur.lastSeen.Store(time.Now().UnixNano())
		}

		frame := make([]byte, len(hdr)+len(payload))
		copy(frame, hdr)
		copy(frame[len(hdr):], payload)
		nw, err := r.relay.WriteTo(frame, clientAddr)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("socks5: udp eim reverse relay write: %v", err)
			continue
		}
		if nw > 0 {
			transport.GlobalStats.AddRx(uint64(nw))
			r.flow.AddRx(uint64(nw))
		}
	}
}
