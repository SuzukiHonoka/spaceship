package dns

import (
	"container/list"
	"math"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// responseCache is a fixed-capacity LRU of direct DNS answers. A zero max
// means the caller does not construct one. Expired entries are dropped on
// read and count as misses.
type responseCache struct {
	mu    sync.Mutex
	max   int
	now   func() time.Time
	items map[string]*cacheEntry
	order *list.List
}

type cacheEntry struct {
	key    string
	wire   []byte
	exp    time.Time
	stored time.Time
	elem   *list.Element
}

func newResponseCache(max int, now func() time.Time) *responseCache {
	if max < 1 {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	return &responseCache{
		max:   max,
		now:   now,
		items: make(map[string]*cacheEntry, max),
		order: list.New(),
	}
}

func (c *responseCache) get(key string) ([]byte, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.items[key]
	if !ok {
		return nil, false
	}
	if !c.now().Before(entry.exp) {
		c.removeLocked(entry)
		return nil, false
	}
	out, ok := adjustCachedTTL(entry.wire, c.now().Sub(entry.stored))
	if !ok {
		c.removeLocked(entry)
		return nil, false
	}
	c.order.MoveToFront(entry.elem)
	return out, true
}

func (c *responseCache) add(key string, wire []byte, ttl time.Duration) {
	if c == nil || ttl <= 0 || len(wire) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	exp := now.Add(ttl)
	if entry, ok := c.items[key]; ok {
		entry.wire = append(entry.wire[:0], wire...)
		entry.exp = exp
		entry.stored = now
		c.order.MoveToFront(entry.elem)
		return
	}
	for c.order.Len() >= c.max {
		oldest, _ := c.order.Back().Value.(*cacheEntry)
		c.removeLocked(oldest)
	}
	entry := &cacheEntry{
		key:    key,
		wire:   append([]byte(nil), wire...),
		exp:    exp,
		stored: now,
	}
	entry.elem = c.order.PushFront(entry)
	c.items[key] = entry
}

func (c *responseCache) flush() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items = make(map[string]*cacheEntry, c.max)
	c.order.Init()
}

// adjustCachedTTL copies wire and subtracts elapsed time from every record
// TTL except OPT. A record whose TTL has reached zero makes the whole answer
// a miss. Elapsed time under one second leaves the bytes unchanged.
func adjustCachedTTL(wire []byte, elapsed time.Duration) ([]byte, bool) {
	if len(wire) < 12 {
		return nil, false
	}
	out := make([]byte, len(wire))
	copy(out, wire)
	// A negative elapsed is a clock step backwards. Casting it to uint32
	// would wrap and expire every cached answer.
	if elapsed < time.Second {
		return out, true
	}
	sec := elapsed / time.Second
	if sec > math.MaxUint32 {
		return nil, false
	}
	seconds := uint32(sec) // #nosec G115 -- bounded to [1, math.MaxUint32]
	msg := new(dns.Msg)
	if err := msg.Unpack(out); err != nil {
		return nil, false
	}
	if !decrementTTLs(msg.Answer, seconds) || !decrementTTLs(msg.Ns, seconds) || !decrementTTLs(msg.Extra, seconds) {
		return nil, false
	}
	packed, err := msg.Pack()
	if err != nil || len(packed) < 12 {
		return nil, false
	}
	return packed, true
}

func decrementTTLs(rrs []dns.RR, seconds uint32) bool {
	for _, rr := range rrs {
		if rr == nil || rr.Header() == nil || rr.Header().Rrtype == dns.TypeOPT {
			continue
		}
		ttl := rr.Header().Ttl
		if ttl <= seconds {
			return false
		}
		rr.Header().Ttl = ttl - seconds
	}
	return true
}

func (c *responseCache) removeLocked(entry *cacheEntry) {
	if entry == nil {
		return
	}
	delete(c.items, entry.key)
	if entry.elem != nil {
		c.order.Remove(entry.elem)
	}
}
