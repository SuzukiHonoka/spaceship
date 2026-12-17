package dns

import (
	"container/list"
	"sync"
	"time"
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
	key  string
	wire []byte
	exp  time.Time
	elem *list.Element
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
	c.order.MoveToFront(entry.elem)
	out := make([]byte, len(entry.wire))
	copy(out, entry.wire)
	return out, true
}

func (c *responseCache) add(key string, wire []byte, ttl time.Duration) {
	if c == nil || ttl <= 0 || len(wire) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	exp := c.now().Add(ttl)
	if entry, ok := c.items[key]; ok {
		entry.wire = append(entry.wire[:0], wire...)
		entry.exp = exp
		c.order.MoveToFront(entry.elem)
		return
	}
	for c.order.Len() >= c.max {
		oldest, _ := c.order.Back().Value.(*cacheEntry)
		c.removeLocked(oldest)
	}
	entry := &cacheEntry{
		key:  key,
		wire: append([]byte(nil), wire...),
		exp:  exp,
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

func (c *responseCache) removeLocked(entry *cacheEntry) {
	if entry == nil {
		return
	}
	delete(c.items, entry.key)
	if entry.elem != nil {
		c.order.Remove(entry.elem)
	}
}
