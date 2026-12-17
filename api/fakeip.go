package api

import (
	"net"
	"strings"

	"github.com/SuzukiHonoka/spaceship/v2/internal/dns"
	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/tun"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/config"
)

// installFakeIP wires DNS hijack for service and returns the FakeIP pool it
// installed, or nil when FakeIP is off.
func installFakeIP(service *tun.Service, cfg tun.Config, inner dns.WireExchanger, split bool, hosts []string) (*dns.Pool, error) {
	if service == nil || cfg.FakeIP == nil {
		if inner != nil && service != nil {
			service.SetExchanger(inner)
		}
		return nil, nil
	}
	pool, err := dns.NewPool(dns.PoolConfig{
		Prefix4:    cfg.FakeIP.Prefix4,
		Prefix6:    cfg.FakeIP.Prefix6,
		MaxEntries: cfg.FakeIP.MaxEntries,
		Reserved:   cfg.FakeIP.Reserved,
	})
	if err != nil {
		return nil, err
	}
	if inner == nil {
		inner = dns.NewRPCExchanger()
	}
	ex := dns.NewFakeIPExchanger(inner, pool, dns.Policy{
		TTL:         cfg.FakeIP.TTL,
		Skip:        cfg.FakeIP.Skip,
		ServerHosts: hosts,
		Bypass:      fakeIPBypass(split),
	})
	service.SetExchanger(ex)
	service.SetFakeIP(pool)
	return pool, nil
}

// fakeIPBypass keeps a name on the inner resolver. Block and blackhole names
// always bypass the pool so the resolver refuses them. Direct names bypass it
// under split DNS, which resolves them locally.
func fakeIPBypass(split bool) func(name string) bool {
	return func(name string) bool {
		egress, ok := router.MatchDomainEgress(name)
		if !ok {
			return false
		}
		switch egress {
		case router.EgressBlock, router.EgressBlackHole:
			return true
		case router.EgressDirect:
			return split
		default:
			return false
		}
	}
}

func fakeIPServerHosts(cfg *config.MixedConfig) []string {
	if cfg == nil {
		return nil
	}
	var hosts []string
	add := func(addr string) {
		host := addr
		if h, _, err := net.SplitHostPort(addr); err == nil {
			host = h
		}
		host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		if host == "" || net.ParseIP(host) != nil {
			return
		}
		hosts = append(hosts, host)
	}
	add(cfg.ServerAddr)
	for _, outbound := range cfg.Outbounds {
		if outbound != nil {
			add(outbound.ServerAddr)
		}
	}
	return hosts
}
