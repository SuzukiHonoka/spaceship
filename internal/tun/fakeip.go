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
// from the protected resolver. The virtual address is never returned.
func fakeDialHost(ctx context.Context, route transport.Transport, fake netip.Addr, domain string) (string, error) {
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
	for _, ip := range ips {
		if ip != fake && !ip.Unmap().IsUnspecified() {
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("tun: %s resolved only to fake-ip %s", domain, fake)
}

// fakePacketTarget rewrites a UDP datagram that is addressed to a live FakeIP.
// Direct egress is resolved here. Tunnel egress carries the domain.
func (s *Service) fakePacketTarget(route transport.Transport, destination netip.AddrPort) (transport.PacketTarget, bool) {
	domain, ok := s.lookupFakeIP(destination.Addr())
	if !ok {
		return transport.PacketTarget{}, false
	}
	if route != nil && route.String() == "direct" {
		host, err := fakeDialHost(s.ctx, route, destination.Addr(), domain)
		if err != nil {
			return transport.PacketTarget{}, false
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return transport.PacketTarget{}, false
		}
		return transport.PacketTarget{Addr: netip.AddrPortFrom(addr, destination.Port()), Port: destination.Port()}, true
	}
	return transport.PacketTarget{Host: domain, Port: destination.Port()}, true
}
