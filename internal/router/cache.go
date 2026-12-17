package router

import (
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/utils"
)

// publishedRoutes is an immutable compiled snapshot. Lookups load it without
// taking routesMu. Writers publish a new pointer, bump routeGen, and reset
// the result cache.
type publishedRoutes struct {
	list Routes
	gen  uint64
}

var (
	// routesMu serializes writers. Lookups do not take it.
	routesMu     sync.Mutex
	published    atomic.Pointer[publishedRoutes]
	routeGen     atomic.Uint64
	routeProgram Routes
	table        = newSyncedRoutesTable(maxCacheSize)
)

func loadPublished() (Routes, uint64) {
	p := published.Load()
	if p == nil {
		return nil, 0
	}
	return p.list, p.gen
}

// publishLocked installs compiled and drops cached decisions. routesMu is held.
func publishLocked(compiled Routes) {
	gen := routeGen.Add(1)
	published.Store(&publishedRoutes{list: compiled, gen: gen})
	table.Reset()
}

func AddToFirstRoute(r *Route) error {
	routesMu.Lock()
	defer routesMu.Unlock()
	program := make(Routes, 0, len(routeProgram)+1)
	program = append(program, r)
	program = append(program, routeProgram...)
	return publishProgramLocked(program)
}

func AddToLastRoute(r *Route) error {
	routesMu.Lock()
	defer routesMu.Unlock()
	program := make(Routes, 0, len(routeProgram)+1)
	program = append(program, routeProgram...)
	program = append(program, r)
	return publishProgramLocked(program)
}

func publishProgramLocked(program Routes) error {
	prepared, err := prepareRoutes(program)
	if err != nil {
		return err
	}
	routeProgram = cloneRoutes(program)
	publishLocked(prepared)
	return nil
}

// normalizeRouteKey returns the canonical cache/match key for a destination.
// Hostnames are lowercased and trailing FQDN dots stripped; empty input is kept
// as-is so callers still get a useful error from GetRoute.
func normalizeRouteKey(dst string) string {
	if key := utils.NormalizeHost(dst); key != "" {
		return key
	}
	return dst
}

func GetRoute(dst string) (transport.Transport, error) {
	key := normalizeRouteKey(dst)
	if route, ok := table.Get(key); ok {
		return route.GetTransport()
	}
	routes, gen := loadPublished()
	return routes.getRoute(gen, key)
}

// GetRouteObserved selects a route when dialHost is the IP the client asked
// to reach and name is a hostname recovered from that connection's first
// flight. CIDR rules match the IP. Exact, domain, and regex rules match the
// name, and still match the IP so a literal address in those rules keeps
// working. The first matching rule wins, except that a name selecting direct
// cannot open an address a CIDR or exact-address rule blocks (see
// observedEgress). An empty name, or a name that is itself an IP, selects the
// same route as GetRoute(dialHost).
func GetRouteObserved(dialHost, name string) (transport.Transport, error) {
	ipKey := normalizeRouteKey(dialHost)
	nameKey := normalizeRouteKey(name)
	if nameKey == "" || nameKey == ipKey {
		return GetRoute(ipKey)
	}
	if _, err := netip.ParseAddr(nameKey); err == nil {
		return GetRoute(ipKey)
	}
	key := nameKey + "\x00" + ipKey
	if route, ok := table.Get(key); ok {
		return route.GetTransport()
	}
	routes, gen := loadPublished()
	return routes.getObserved(gen, key, ipKey, nameKey)
}

// MatchEgress is the egress GetRouteObserved would select, without constructing
// its transport. Front ends that already hold an admitted proxy session use it
// so a proxy match does not check another connection out of the pool.
func MatchEgress(dialHost, name string) (Egress, error) {
	ipKey := normalizeRouteKey(dialHost)
	nameKey := normalizeRouteKey(name)
	if nameKey == "" || nameKey == ipKey {
		return matchEgress(ipKey)
	}
	if _, err := netip.ParseAddr(nameKey); err == nil {
		return matchEgress(ipKey)
	}
	key := nameKey + "\x00" + ipKey
	if egress, ok := table.Get(key); ok {
		return egress, nil
	}
	routes, gen := loadPublished()
	return routes.observedEgress(gen, key, ipKey, nameKey)
}

func matchEgress(key string) (Egress, error) {
	if egress, ok := table.Get(key); ok {
		return egress, nil
	}
	routes, gen := loadPublished()
	return routes.findEgress(gen, key, key, func(route *Route) bool { return route.Match(key) })
}

// AnyRouteSupportsUDP reports whether any installed route has an egress capable
// of carrying UDP. When none can, SOCKS5 UDP ASSOCIATE is refused up front so
// clients fall back to TCP rather than holding an association whose every
// datagram would be dropped at dial time.
func AnyRouteSupportsUDP() bool {
	for _, route := range loadPublishedList() {
		if route != nil && route.Destination.SupportsUDP() {
			return true
		}
	}
	return false
}

func loadPublishedList() Routes {
	list, _ := loadPublished()
	return list
}

func GenerateCache() error {
	routesMu.Lock()
	defer routesMu.Unlock()
	return publishProgramLocked(routeProgram)
}

func SetRoutes(r Routes) error {
	prepared, err := prepareRoutes(r)
	if err != nil {
		return err
	}
	routesMu.Lock()
	defer routesMu.Unlock()
	routeProgram = cloneRoutes(r)
	publishLocked(prepared)
	return nil
}

func prepareRoutes(routes Routes) (Routes, error) {
	expanded, err := expandRuleSets(cloneRoutes(routes))
	if err != nil {
		return nil, err
	}
	if err := expanded.GenerateCache(); err != nil {
		return nil, err
	}
	return expanded, nil
}

func cloneRoutes(routes Routes) Routes {
	cloned := make(Routes, len(routes))
	for i, route := range routes {
		cloned[i] = CloneRoute(route)
	}
	return cloned
}
