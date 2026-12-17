package router

import (
	"fmt"
	"net/netip"
	"strings"
)

// MatchResult is the rule Explain selected. Egress is what a dial would use
// after outbound mode and the observed-address block override. The other
// fields describe the winning rule before that rewrite. Explain does not
// write the route cache.
type MatchResult struct {
	Egress          Egress `json:"egress"`
	RuleIndex       int    `json:"rule_index"`
	RuleName        string `json:"rule_name,omitempty"`
	MatchType       Type   `json:"match_type"`
	RuleSet         string `json:"rule_set,omitempty"`
	MatchedValue    string `json:"matched_value,omitempty"`
	BlockedOverride bool   `json:"blocked_override,omitempty"`
}

// Explain reports the rule that GetRoute would use for target.
func Explain(target string) (MatchResult, error) {
	routes, _ := loadPublished()
	key := normalizeRouteKey(target)
	res, err := routes.explainFirst(key, func(route *Route) (string, bool) {
		return route.matchValue(key)
	})
	if err != nil {
		return MatchResult{}, err
	}
	res.Egress = routes.applyMode(res.Egress, key)
	return res, nil
}

// ExplainObserved reports the rule GetRouteObserved would use. A direct name
// that would open a blocked IP is reported as block with BlockedOverride set.
func ExplainObserved(dialHost, name string) (MatchResult, error) {
	ipKey := normalizeRouteKey(dialHost)
	nameKey := normalizeRouteKey(name)
	if nameKey == "" || nameKey == ipKey {
		return Explain(ipKey)
	}
	if _, err := netip.ParseAddr(nameKey); err == nil {
		return Explain(ipKey)
	}
	routes, _ := loadPublished()
	res, err := routes.explainFirst(nameKey, func(route *Route) (string, bool) {
		if !matchObserved(route, ipKey, nameKey) {
			return "", false
		}
		if value, ok := route.matchValue(nameKey); ok {
			return value, true
		}
		return route.matchValue(ipKey)
	})
	if err != nil {
		return MatchResult{}, err
	}
	if res.Egress == EgressDirect && routes.addressBlocked(ipKey) {
		res.BlockedOverride = true
		res.Egress = EgressBlock
	}
	res.Egress = routes.applyMode(res.Egress, ipKey)
	return res, nil
}

func (r Routes) explainFirst(errKey string, match func(*Route) (string, bool)) (MatchResult, error) {
	for i, route := range r {
		if route == nil {
			continue
		}
		value, ok := match(route)
		if !ok {
			continue
		}
		return MatchResult{
			Egress:       route.Destination,
			RuleIndex:    i,
			RuleName:     route.explainName(),
			MatchType:    route.MatchType,
			RuleSet:      route.RuleSet,
			MatchedValue: value,
		}, nil
	}
	return MatchResult{}, fmt.Errorf("route not found: %s -> nil", errKey)
}

func (r *Route) explainName() string {
	if r.Name != "" {
		return r.Name
	}
	return r.RuleSet
}

// matchValue is the source entry that matched dst. It is only used by
// Explain, so it may allocate. Route.Match stays allocation-free.
func (r *Route) matchValue(dst string) (string, bool) {
	if r == nil {
		return "", false
	}
	switch r.MatchType {
	case TypeDefault:
		return "", true
	case TypeExact:
		host := normalizeRouteKey(dst)
		if r.cache.ExactMap != nil {
			if _, ok := r.cache.ExactMap[host]; ok {
				return host, true
			}
		}
	case TypeRegex:
		for _, regx := range r.cache.RegexpList {
			if regx.MatchString(dst) {
				return regx.String(), true
			}
		}
	case TypeDomain:
		host := normalizeRouteKey(dst)
		if host == "" {
			return "", false
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return "", false
		}
		for candidate := host; r.cache.DomainMap != nil; {
			if _, ok := r.cache.DomainMap[candidate]; ok {
				return candidate, true
			}
			dot := strings.IndexByte(candidate, '.')
			if dot < 0 {
				break
			}
			candidate = candidate[dot+1:]
		}
	case TypeCIDR:
		addr, err := netip.ParseAddr(dst)
		if err != nil {
			return "", false
		}
		for _, prefix := range r.cache.CIDRList {
			if prefix.Contains(addr) {
				return prefix.String(), true
			}
		}
	}
	return "", false
}
