package router

// MatchDomainEgress selects an egress for a DNS name. CIDR rules are skipped:
// a query has no destination address yet, and a client-supplied name must not
// be treated as if it had already been resolved. The bool is false when no
// exact, domain, regex, or default rule matches.
//
// The result is not written to the route cache. That cache mixes IP and name
// decisions, and a domain-only answer is not one of them.
func MatchDomainEgress(fqdn string) (Egress, bool) {
	key := normalizeRouteKey(fqdn)
	routesMu.RLock()
	defer routesMu.RUnlock()
	for _, route := range routesCache {
		if route == nil || route.MatchType == TypeCIDR {
			continue
		}
		if route.Match(key) {
			return routesCache.applyMode(route.Destination, ""), true
		}
	}
	return "", false
}
