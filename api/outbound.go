package api

import (
	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
)

// SetOutboundMode switches rule, global, or direct mode. The route cache is
// dropped. Connections that already checked out a transport keep it.
func (l *Launcher) SetOutboundMode(mode string) error {
	m, err := router.ParseMode(mode)
	if err != nil {
		return err
	}
	router.SetOutboundMode(m)
	return nil
}

// OutboundMode is the current mode: "rule", "global", or "direct".
func (l *Launcher) OutboundMode() string {
	return router.OutboundMode().String()
}

// SelectOutbound sets the active member of a selector group.
func (l *Launcher) SelectOutbound(group, member string) error {
	return router.SelectMember(group, member)
}
