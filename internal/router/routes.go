package router

import (
	"fmt"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

type Routes []*Route

func (r Routes) GenerateCache() error {
	for i, route := range r {
		if route == nil {
			return fmt.Errorf("route %d is nil", i)
		}
		if err := route.GenerateCache(); err != nil {
			return fmt.Errorf("route %d: %w", i, err)
		}
	}
	return nil
}

func (r Routes) GetRoute(dst string) (transport.Transport, error) {
	// dst is expected to already be a normalizeRouteKey result when called from
	// the package GetRoute entrypoint; normalize again so direct callers are safe.
	key := normalizeRouteKey(dst)
	egress, err := r.findEgress(key, key, func(route *Route) bool { return route.Match(key) })
	if err != nil {
		return nil, err
	}
	return egress.GetTransport()
}

// findEgress returns the first route for which match reports true and caches
// that egress under cacheKey. errKey is the destination named in the error
// when nothing matches. The caller holds routesMu for reading.
func (r Routes) findEgress(cacheKey, errKey string, match func(*Route) bool) (Egress, error) {
	egress, err := r.firstEgress(errKey, match)
	if err != nil {
		return "", err
	}
	egress = r.applyMode(egress, cacheKey)
	table.Set(cacheKey, egress)
	return egress, nil
}

// firstEgress returns the destination of the first route for which match
// reports true. The caller holds routesMu for reading.
func (r Routes) firstEgress(errKey string, match func(*Route) bool) (Egress, error) {
	for i, route := range r {
		if route == nil {
			return "", fmt.Errorf("route %d is nil", i)
		}
		if match(route) {
			return route.Destination, nil
		}
	}
	return "", fmt.Errorf("route not found: %s -> nil", errKey)
}

// getObserved is the transport observedEgress selects. The caller holds
// routesMu for reading.
func (r Routes) getObserved(cacheKey, ipKey, nameKey string) (transport.Transport, error) {
	egress, err := r.observedEgress(cacheKey, ipKey, nameKey)
	if err != nil {
		return nil, err
	}
	return egress.GetTransport()
}

// observedEgress matches name rules against nameKey and CIDR rules against
// ipKey, first match winning, and caches the result under cacheKey. The caller
// holds routesMu for reading.
//
// Direct dials the IP the client supplied, not the recovered name, and that
// name is whatever the client chose to send. So a name rule that selects
// direct cannot open an address that a CIDR or exact-address rule blocks:
// otherwise any client could reach a blocked IP by sending the name of an
// earlier direct rule. The default rule says nothing about the address, so an
// allowlist of direct names in front of a default block keeps working. Proxy
// and forward dial the name itself and are unaffected.
func (r Routes) observedEgress(cacheKey, ipKey, nameKey string) (Egress, error) {
	egress, err := r.firstEgress(nameKey, func(route *Route) bool {
		return matchObserved(route, ipKey, nameKey)
	})
	if err != nil {
		return "", err
	}
	if egress == EgressDirect && r.addressBlocked(ipKey) {
		egress = EgressBlock
	}
	egress = r.applyMode(egress, ipKey)
	table.Set(cacheKey, egress)
	return egress, nil
}

// addressBlocked reports whether the first CIDR or exact rule that matches the
// address ipKey blocks it. The caller holds routesMu for reading.
func (r Routes) addressBlocked(ipKey string) bool {
	for _, route := range r {
		if route == nil {
			continue
		}
		switch route.MatchType {
		case TypeCIDR, TypeExact:
			if route.Match(ipKey) {
				return route.Destination == EgressBlock
			}
		}
	}
	return false
}

// decidedIPEgress is the egress an IP already selects when no earlier name
// rule can outrank that choice. The second result is false when the list ends
// without a decision, and when an exact, domain, or regex rule does not match
// the IP: the recovered name might still match that rule.
func decidedIPEgress(ip string) (Egress, bool) {
	key := normalizeRouteKey(ip)
	routesMu.RLock()
	defer routesMu.RUnlock()
	for _, route := range routesCache {
		if route == nil {
			continue
		}
		switch route.MatchType {
		case TypeCIDR:
			if route.Match(key) {
				return route.Destination, true
			}
		case TypeDefault:
			return route.Destination, true
		default:
			if route.Match(key) {
				return route.Destination, true
			}
			return "", false
		}
	}
	return "", false
}

// IPBlockDecisive reports whether ip is blocked by a rule a recovered name
// cannot outrank. An earlier name rule might still match that name and win,
// so this is false until the flight has been read.
func IPBlockDecisive(ip string) bool {
	egress, ok := decidedIPEgress(ip)
	return ok && egress == EgressBlock
}

// IPNeedsSniff reports whether a front end must read the first client flight
// before dialing or refusing ip. An undecided IP might match an earlier name
// rule once the name is known. Proxy and forward dial that name. Direct,
// blackhole, and block are already settled, so the connection is dialed or
// refused immediately.
func IPNeedsSniff(ip string) bool {
	egress, ok := decidedIPEgress(ip)
	if !ok {
		return true
	}
	egress = effectiveEgress(egress, ip)
	return egress.IsTunnel() || egress == EgressForward
}

// effectiveEgress applies the outbound mode to a decision that was read
// without the mode rewrite. decidedIPEgress stays mode-free so a block rule
// remains decisive.
func effectiveEgress(egress Egress, ip string) Egress {
	routesMu.RLock()
	defer routesMu.RUnlock()
	return routesCache.applyMode(egress, normalizeRouteKey(ip))
}

// AdmitProxyFirst reports whether an IP connection should be authenticated to
// the tunnel before the front end tells the client that connection is open.
// A recovered name may still change which host is dialed. It cannot select
// direct, blackhole, or forward from this table; those wait for the flight,
// because that flight can choose an egress that never touches the tunnel.
func AdmitProxyFirst(ip string) bool {
	_, ok := tunnelToAdmit(ip)
	return ok
}

// tunnelToAdmit is the single tunnel a recovered name cannot replace.
// Block and blackhole do not dial. Any direct, forward, or second tunnel
// that an earlier name rule can still select waits for the flight.
func tunnelToAdmit(ip string) (Egress, bool) {
	key := normalizeRouteKey(ip)
	routesMu.RLock()
	defer routesMu.RUnlock()
	var (
		skips bool
		have  bool
		tag   Egress
	)
	note := func(dest Egress) {
		eff := routesCache.applyMode(dest, key)
		if eff == EgressBlock || eff == EgressBlackHole {
			return
		}
		if !eff.IsTunnel() {
			skips = true
			return
		}
		if !have {
			have = true
			tag = eff
			return
		}
		if tag != eff {
			skips = true
		}
	}
	decide := func(dest Egress) (Egress, bool) {
		if skips {
			return "", false
		}
		eff := routesCache.applyMode(dest, key)
		switch {
		case eff.IsTunnel():
			if have && tag != eff {
				return "", false
			}
			return eff, true
		case eff == EgressBlock || eff == EgressBlackHole:
			if have {
				return tag, true
			}
			return "", false
		default:
			return "", false
		}
	}
	for _, route := range routesCache {
		if route == nil {
			continue
		}
		switch route.MatchType {
		case TypeCIDR:
			if !route.Match(key) {
				continue
			}
			return decide(route.Destination)
		case TypeDefault:
			return decide(route.Destination)
		default:
			if route.Match(key) {
				return decide(route.Destination)
			}
			note(route.Destination)
		}
	}
	if skips || !have {
		return "", false
	}
	return tag, true
}

func matchObserved(route *Route, ipKey, nameKey string) bool {
	switch route.MatchType {
	case TypeCIDR:
		return route.Match(ipKey)
	case TypeDefault:
		return true
	default:
		return route.Match(nameKey) || route.Match(ipKey)
	}
}
