package api

import (
	"fmt"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
)

// SetOutboundMode switches rule, global, or direct mode. The route cache is
// dropped. Connections that already checked out a transport keep it.
func (l *Launcher) SetOutboundMode(mode string) error {
	switch mode {
	case "rule":
		router.SetOutboundMode(router.ModeRule)
	case "global":
		router.SetOutboundMode(router.ModeGlobal)
	case "direct":
		router.SetOutboundMode(router.ModeDirect)
	default:
		return fmt.Errorf("outbound mode %q must be rule, global, or direct", mode)
	}
	return nil
}

// OutboundMode is the current mode: "rule", "global", or "direct".
func (l *Launcher) OutboundMode() string {
	switch router.OutboundMode() {
	case router.ModeGlobal:
		return "global"
	case router.ModeDirect:
		return "direct"
	default:
		return "rule"
	}
}

// SelectOutbound sets the active member of a selector group.
func (l *Launcher) SelectOutbound(group, member string) error {
	return router.SelectMember(group, member)
}
