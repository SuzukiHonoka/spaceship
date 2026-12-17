package tun

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

func (s *Service) lookupFakeIP(addr netip.Addr) (string, bool) {
	table := s.fakeTable()
	if table == nil {
		return "", false
	}
	return table.Lookup(addr)
}

func (s *Service) staleFakeIP(addr netip.Addr) bool {
	table := s.fakeTable()
	if table == nil {
		return false
	}
	if _, ok := table.Lookup(addr); ok {
		return false
	}
	return table.Contains(addr)
}

// fakeDialHost is the host a recovered FakeIP domain is dialed as.
// Tunnel egress receives the domain. Direct egress receives a real address
// from the protected resolver, skipping any answer inside the pool's range.
func (s *Service) fakeDialHost(ctx context.Context, route transport.Transport, fake netip.Addr, domain string) (string, error) {
	if route == nil {
		return "", fmt.Errorf("tun: fake-ip %s has no route", fake)
	}
	if route.String() != "direct" {
		return domain, nil
	}
	ips, err := transport.OutboundResolver().LookupNetIP(ctx, "ip", domain)
	if err != nil {
		return "", fmt.Errorf("tun: resolve %s for direct: %w", domain, err)
	}
	table := s.fakeTable()
	for _, ip := range ips {
		if ip.Unmap().IsUnspecified() {
			continue
		}
		if table != nil && table.Contains(ip) {
			continue
		}
		return ip.String(), nil
	}
	return "", fmt.Errorf("tun: %s resolved only inside the fake-ip pool", domain)
}
