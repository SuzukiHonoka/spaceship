package router

import (
	"net/netip"
	"sync/atomic"
)

// Mode selects how a matched route is turned into an egress.
type Mode int32

const (
	// ModeRule uses the route table as written.
	ModeRule Mode = iota
	// ModeGlobal sends non-LAN, non-blocked traffic to the default outbound.
	ModeGlobal
	// ModeDirect sends non-blocked traffic direct.
	ModeDirect
)

var (
	outboundMode    atomic.Int32
	defaultOutbound atomic.Pointer[string]
)

// SetOutboundMode switches the mode and drops the route cache. In-flight
// connections keep the transport they already checked out.
func SetOutboundMode(mode Mode) {
	switch mode {
	case ModeRule, ModeGlobal, ModeDirect:
	default:
		mode = ModeRule
	}
	routesMu.Lock()
	outboundMode.Store(int32(mode))
	list, _ := loadPublished()
	publishLocked(list)
	routesMu.Unlock()
}

// OutboundMode is the current mode.
func OutboundMode() Mode {
	return Mode(outboundMode.Load())
}

// SetDefaultOutbound is the tag ModeGlobal uses. Empty means "proxy".
// The route cache is cleared so the next lookup sees the new target.
func SetDefaultOutbound(tag string) {
	if tag == "" {
		tag = string(EgressProxy)
	}
	routesMu.Lock()
	defaultOutbound.Store(&tag)
	list, _ := loadPublished()
	publishLocked(list)
	routesMu.Unlock()
}

// DefaultOutbound is the ModeGlobal target.
func DefaultOutbound() string {
	if p := defaultOutbound.Load(); p != nil && *p != "" {
		return *p
	}
	return string(EgressProxy)
}

// applyMode rewrites a matched egress. Block and blackhole always win, and a
// blocked address stays blocked in every mode, including the IPv6 ::/0 rule.
// r is the published snapshot. Mode and the default outbound are atomics.
func (r Routes) applyMode(egress Egress, ipHint string) Egress {
	mode := Mode(outboundMode.Load())
	if mode == ModeRule {
		return egress
	}
	if egress == EgressBlock || egress == EgressBlackHole {
		return egress
	}
	if ip, err := netip.ParseAddr(ipHint); err == nil {
		if r.addressBlocked(ipHint) {
			return EgressBlock
		}
		if mode == ModeGlobal && isLAN(ip) {
			return EgressDirect
		}
	}
	switch mode {
	case ModeDirect:
		return EgressDirect
	case ModeGlobal:
		return Egress(DefaultOutbound())
	default:
		return egress
	}
}

func isLAN(addr netip.Addr) bool {
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast()
}
