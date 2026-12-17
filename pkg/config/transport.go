package config

import (
	"errors"
	"fmt"

	"github.com/SuzukiHonoka/spaceship/v2/pkg/config/client"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/config/server"
)

// transportPlan holds the validated carrier settings Apply commits once every
// other check has passed.
type transportPlan struct {
	legacySet       bool
	legacyTransport string
	clientQUIC      *client.QUIC
	serverQUICSet   bool
	serverQUIC      *server.QUIC
}

// normalizeTransports validates transport and quic for the role. It mutates
// only the normalized outbound copies, which Apply commits later.
func (c *MixedConfig) normalizeTransports(outbounds *client.NormalizedOutbounds) (*transportPlan, error) {
	plan := &transportPlan{}
	switch c.Role {
	case RoleServer:
		if c.Transport != "" {
			return nil, errors.New("transport is only valid for the client role")
		}
		if c.Client.QUIC != nil {
			return nil, errors.New("client quic options are only valid for the client role")
		}
		if c.Server.QUIC != nil {
			n, err := server.NormalizeQUIC(c.Server.QUIC, c.Listen)
			if err != nil {
				return nil, err
			}
			if n.Enabled && c.SSL == nil {
				return nil, errors.New("quic requires ssl")
			}
			plan.serverQUICSet, plan.serverQUIC = true, &n
		}
		return plan, nil
	case RoleClient:
		if c.Server.QUIC != nil {
			return nil, errors.New("server quic options are only valid for the server role")
		}
	default:
		return plan, nil
	}

	if c.ServerAddr == "" && c.Transport != "" {
		return nil, errors.New("transport applies to server_addr, which is empty; set transport on each outbound instead")
	}
	usesQUIC := false
	if c.ServerAddr != "" {
		var own *client.QUIC
		if c.Transport == client.TransportQUIC {
			own = c.Client.QUIC
		}
		t, q, err := client.NormalizeTransport("", c.Transport, c.EnableTLS, c.TLSFingerprint, nil, own, nil)
		if err != nil {
			return nil, err
		}
		plan.legacySet, plan.legacyTransport = true, t
		if q != nil {
			usesQUIC = true
			plan.clientQUIC = q
		}
	}
	if outbounds != nil {
		for tag, spec := range outbounds.Outbounds {
			t, q, err := client.NormalizeTransport(fmt.Sprintf("outbound %q ", tag), spec.Transport, spec.EnableTLS, spec.TLSFingerprint, spec.Pool, spec.QUIC, c.Client.QUIC)
			if err != nil {
				return nil, err
			}
			spec.Transport, spec.QUIC = t, q
			usesQUIC = usesQUIC || q != nil
		}
	}
	if c.Client.QUIC != nil {
		if _, err := client.NormalizeQUIC("quic.", c.Client.QUIC); err != nil {
			return nil, err
		}
	}
	if c.Client.QUIC != nil && !usesQUIC {
		return nil, fmt.Errorf("quic requires transport %q on server_addr or an outbound", client.TransportQUIC)
	}
	return plan, nil
}

func (p *transportPlan) commit(c *MixedConfig) {
	if p == nil {
		return
	}
	if p.legacySet {
		c.Transport = p.legacyTransport
		if p.clientQUIC != nil {
			c.Client.QUIC = p.clientQUIC
		}
	}
	if p.serverQUICSet {
		c.Server.QUIC = p.serverQUIC
	}
}
