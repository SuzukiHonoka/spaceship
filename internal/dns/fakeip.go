package dns

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/dnswire"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"github.com/miekg/dns"
)

const (
	DefaultFakeIPv4      = "198.18.0.0/15"
	DefaultFakeIPv6      = "fc00::/18"
	DefaultFakeIPEntries = 16384
	MaxFakeIPEntries     = 65536
	minFakeIPTTL         = time.Second
	maxFakeIPTTL         = 5 * time.Second
)

// PoolConfig is the bounded virtual-address table shared by DNS and TUN.
type PoolConfig struct {
	Prefix4    netip.Prefix
	Prefix6    netip.Prefix
	MaxEntries int
	Reserved   []netip.Addr
}

// Pool maps domains to stable virtual addresses and back. Eviction is CLOCK.
// An address that belongs to the pool but is not currently mapped is stale:
// callers must reject it instead of dialing it.
type Pool struct {
	mu       sync.Mutex
	slots    []fakeSlot
	byDomain map[string]int
	byAddr   map[netip.Addr]int
	clock    int
	has6     bool
	// prefix4, prefix6, and reserved are fixed at NewPool and read without mu.
	prefix4  netip.Prefix
	prefix6  netip.Prefix
	reserved map[netip.Addr]struct{}
}

type fakeSlot struct {
	domain     string
	addr4      netip.Addr
	addr6      netip.Addr
	used       bool
	referenced bool
}

// NewPool allocates every slot address up front. Reserved addresses, such as
// the TUN interface and its peer, are never handed out.
func NewPool(cfg PoolConfig) (*Pool, error) {
	n := cfg.MaxEntries
	if n <= 0 {
		n = DefaultFakeIPEntries
	}
	if n > MaxFakeIPEntries {
		return nil, fmt.Errorf("dns: fake-ip max entries %d exceeds %d", n, MaxFakeIPEntries)
	}
	if !cfg.Prefix4.IsValid() {
		return nil, fmt.Errorf("dns: fake-ip ipv4 range is required")
	}
	reserved := make(map[netip.Addr]struct{}, len(cfg.Reserved))
	for _, addr := range cfg.Reserved {
		reserved[addr.Unmap()] = struct{}{}
	}
	v4, err := takeAddrs(cfg.Prefix4, reserved, n)
	if err != nil {
		return nil, fmt.Errorf("dns: fake-ip ipv4: %w", err)
	}
	var v6 []netip.Addr
	if cfg.Prefix6.IsValid() {
		v6, err = takeAddrs(cfg.Prefix6, reserved, n)
		if err != nil {
			return nil, fmt.Errorf("dns: fake-ip ipv6: %w", err)
		}
	}
	p := &Pool{
		slots:    make([]fakeSlot, n),
		byDomain: make(map[string]int, n),
		byAddr:   make(map[netip.Addr]int, n*2),
		has6:     len(v6) == n,
		prefix4:  cfg.Prefix4.Masked(),
		reserved: reserved,
	}
	if p.has6 {
		p.prefix6 = cfg.Prefix6.Masked()
	}
	for i := range p.slots {
		p.slots[i].addr4 = v4[i]
		if p.has6 {
			p.slots[i].addr6 = v6[i]
		}
	}
	return p, nil
}

// Contains reports whether addr is inside a configured virtual range. Every
// address in the range counts, including those beyond max entries and those
// left by an earlier run, so none of them is dialed. Reserved addresses, such
// as the TUN interface, are outside the pool.
func (p *Pool) Contains(addr netip.Addr) bool {
	if p == nil {
		return false
	}
	addr = addr.Unmap()
	if _, ok := p.reserved[addr]; ok {
		return false
	}
	return p.prefix4.Contains(addr) || (p.has6 && p.prefix6.Contains(addr))
}

// Flush drops every mapping. A virtual address handed out before the flush is
// stale afterwards and is rejected until DNS assigns it again.
func (p *Pool) Flush() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.slots {
		p.slots[i].domain = ""
		p.slots[i].used = false
		p.slots[i].referenced = false
	}
	clear(p.byDomain)
	clear(p.byAddr)
	p.clock = 0
}

// Lookup returns the domain currently mapped to addr.
func (p *Pool) Lookup(addr netip.Addr) (string, bool) {
	if p == nil {
		return "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	idx, ok := p.byAddr[addr.Unmap()]
	if !ok || !p.slots[idx].used {
		return "", false
	}
	p.slots[idx].referenced = true
	return p.slots[idx].domain, true
}

// Assign returns the virtual addresses for domain, allocating a slot if needed.
func (p *Pool) Assign(domain string) (netip.Addr, netip.Addr, bool) {
	if p == nil {
		return netip.Addr{}, netip.Addr{}, false
	}
	domain = normalizeFakeName(domain)
	if domain == "" {
		return netip.Addr{}, netip.Addr{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if idx, ok := p.byDomain[domain]; ok {
		p.slots[idx].referenced = true
		return p.slots[idx].addr4, p.slots[idx].addr6, p.has6
	}
	idx := p.evictLocked()
	slot := &p.slots[idx]
	if slot.used {
		delete(p.byDomain, slot.domain)
		delete(p.byAddr, slot.addr4)
		if p.has6 {
			delete(p.byAddr, slot.addr6)
		}
	}
	slot.domain = domain
	slot.used = true
	slot.referenced = true
	p.byDomain[domain] = idx
	p.byAddr[slot.addr4] = idx
	if p.has6 {
		p.byAddr[slot.addr6] = idx
	}
	return slot.addr4, slot.addr6, p.has6
}

func (p *Pool) evictLocked() int {
	n := len(p.slots)
	for range n {
		idx := p.clock
		p.clock = (p.clock + 1) % n
		slot := &p.slots[idx]
		if !slot.used || !slot.referenced {
			return idx
		}
		slot.referenced = false
	}
	idx := p.clock
	p.clock = (p.clock + 1) % n
	return idx
}

func takeAddrs(prefix netip.Prefix, reserved map[netip.Addr]struct{}, n int) ([]netip.Addr, error) {
	prefix = prefix.Masked()
	if !prefix.IsValid() {
		return nil, fmt.Errorf("invalid prefix")
	}
	out := make([]netip.Addr, 0, n)
	// Skip the network address itself. Interface and peer addresses are reserved.
	for offset := uint64(1); len(out) < n; offset++ {
		addr, ok := addToPrefix(prefix, offset)
		if !ok {
			return nil, fmt.Errorf("range %s has %d usable addresses, need %d", prefix, len(out), n)
		}
		if _, skip := reserved[addr]; skip {
			continue
		}
		out = append(out, addr)
	}
	return out, nil
}

func addToPrefix(prefix netip.Prefix, offset uint64) (netip.Addr, bool) {
	base := prefix.Addr()
	raw := base.As16()
	carry := offset
	for i := 15; i >= 0 && carry > 0; i-- {
		sum := uint64(raw[i]) + (carry & 0xff)
		raw[i] = byte(sum & 0xff) // #nosec G115 -- masked to low byte
		carry = (carry >> 8) + (sum >> 8)
	}
	if carry != 0 {
		return netip.Addr{}, false
	}
	addr := netip.AddrFrom16(raw)
	if base.Is4() {
		addr = addr.Unmap()
	}
	if !prefix.Contains(addr) || addr == prefix.Addr() {
		return netip.Addr{}, false
	}
	return addr, true
}

// Policy decides which names receive a virtual address.
type Policy struct {
	TTL         time.Duration
	Skip        []string
	ServerHosts []string
	// Bypass reports a name that inner answers itself: a blocked name, so
	// inner can refuse it, and a direct name under split DNS.
	Bypass func(name string) bool
}

// FakeIPExchanger answers eligible A and AAAA queries from the pool. Every
// other question is passed to inner. HTTPS and SVCB for an eligible name are
// answered with no records so a browser cannot learn a real address from a hint.
type FakeIPExchanger struct {
	inner  WireExchanger
	pool   *Pool
	policy Policy
}

func NewFakeIPExchanger(inner WireExchanger, pool *Pool, policy Policy) *FakeIPExchanger {
	if policy.TTL < minFakeIPTTL || policy.TTL > maxFakeIPTTL {
		policy.TTL = minFakeIPTTL
	}
	return &FakeIPExchanger{inner: inner, pool: pool, policy: policy}
}

func (e *FakeIPExchanger) Exchange(ctx context.Context, wireQuery []byte, network proto.Network, blockIPv6 bool) ([]byte, error) {
	if e == nil || e.pool == nil || e.inner == nil {
		return nil, fmt.Errorf("dns: fake-ip exchanger is not configured")
	}
	query, err := dnswire.ParseQuery(wireQuery)
	if err != nil || len(query.Question) != 1 {
		return e.inner.Exchange(ctx, wireQuery, network, blockIPv6)
	}
	q := query.Question[0]
	name := q.Name
	switch q.Qtype {
	case dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB:
	default:
		return e.inner.Exchange(ctx, wireQuery, network, blockIPv6)
	}
	if !e.eligible(name) {
		return e.inner.Exchange(ctx, wireQuery, network, blockIPv6)
	}
	if q.Qtype == dns.TypeAAAA && blockIPv6 {
		return e.inner.Exchange(ctx, wireQuery, network, blockIPv6)
	}
	if q.Qtype == dns.TypeHTTPS || q.Qtype == dns.TypeSVCB {
		return e.nodata(query)
	}
	v4, v6, has6 := e.pool.Assign(name)
	if !v4.IsValid() {
		return e.inner.Exchange(ctx, wireQuery, network, blockIPv6)
	}
	if q.Qtype == dns.TypeAAAA {
		if !has6 || !v6.IsValid() {
			return e.nodata(query)
		}
		return e.address(query, v6)
	}
	return e.address(query, v4)
}

func (e *FakeIPExchanger) eligible(name string) bool {
	host := normalizeFakeName(name)
	if host == "" {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	if skipFakeName(host, e.policy.Skip, e.policy.ServerHosts) {
		return false
	}
	if e.policy.Bypass != nil && e.policy.Bypass(host) {
		return false
	}
	return true
}

func (e *FakeIPExchanger) address(query *dns.Msg, addr netip.Addr) ([]byte, error) {
	resp := new(dns.Msg)
	resp.SetReply(query)
	resp.Authoritative = true
	resp.RecursionAvailable = true
	hdr := dns.RR_Header{
		Name:  query.Question[0].Name,
		Class: dns.ClassINET,
		Ttl:   uint32(e.policy.TTL / time.Second), // #nosec G115 -- policy.TTL is clamped to [1s, 5s]
	}
	if addr.Is4() {
		hdr.Rrtype = dns.TypeA
		resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: addr.AsSlice()}}
	} else {
		hdr.Rrtype = dns.TypeAAAA
		resp.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: addr.AsSlice()}}
	}
	return packDNS(resp)
}

func (e *FakeIPExchanger) nodata(query *dns.Msg) ([]byte, error) {
	resp := new(dns.Msg)
	resp.SetReply(query)
	resp.Authoritative = true
	resp.RecursionAvailable = true
	return packDNS(resp)
}

func normalizeFakeName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func skipFakeName(host string, extra, servers []string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".lan") || strings.HasSuffix(host, ".arpa") {
		return true
	}
	if host == "local" || host == "lan" || host == "arpa" {
		return true
	}
	if strings.HasPrefix(host, "stun.") || host == "stun" {
		return true
	}
	switch host {
	case "time.apple.com", "time.windows.com", "time.nist.gov", "pool.ntp.org", "ntp.org":
		return true
	}
	for _, server := range servers {
		server = normalizeFakeName(server)
		if server == "" {
			continue
		}
		if host == server || strings.HasSuffix(host, "."+server) {
			return true
		}
	}
	for _, pattern := range extra {
		if fakePattern(pattern, host) {
			return true
		}
	}
	return false
}

func fakePattern(pattern, host string) bool {
	pattern = normalizeFakeName(pattern)
	if pattern == "" {
		return false
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[2:]
		return host == suffix || strings.HasSuffix(host, "."+suffix)
	}
	if strings.HasSuffix(pattern, ".*") {
		prefix := strings.TrimSuffix(pattern, ".*")
		return host == prefix || strings.HasPrefix(host, prefix+".")
	}
	return host == pattern
}
