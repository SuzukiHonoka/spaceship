package config

import (
	"strings"
	"testing"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
	rpcClient "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
)

func TestOutboundValidationRejectsBeforeApplyMutates(t *testing.T) {
	buffer, service := transport.GetBufferSize(), rpc.GetServiceName()
	router.SetOutboundGroups([]router.GroupSpec{{
		Tag: "stay", Kind: "selector", Members: []string{"keep"},
	}})
	t.Cleanup(func() { router.SetOutboundGroups(nil) })
	cases := []string{
		`{"role":"client","log":"skip","uuid":"u","server_addr":"127.0.0.1:1","buffer":128,"path":"rejected","outbounds":{"direct":{"server_addr":"127.0.0.1:2","uuid":"u"}}}`,
		`{"role":"client","log":"skip","uuid":"u","server_addr":"127.0.0.1:1","buffer":128,"path":"rejected","outbound_groups":{"auto":{"type":"failover","members":["missing"]}}}`,
		`{"role":"client","log":"skip","uuid":"u","buffer":128,"path":"rejected","outbounds":{"a":{"server_addr":"127.0.0.1:1","uuid":"u"},"b":{"server_addr":"127.0.0.1:2","uuid":"u"}},"outbound_groups":{"a-loop":{"type":"failover","members":["b-loop"]},"b-loop":{"type":"failover","members":["a-loop"]}},"default_outbound":"a"}`,
		`{"role":"client","log":"skip","uuid":"u","server_addr":"127.0.0.1:1","buffer":128,"path":"rejected","route":[{"dst":"tokyo","type":"default"}]}`,
		`{"role":"client","log":"skip","uuid":"u","server_addr":"127.0.0.1:1","buffer":128,"path":"rejected","outbounds":{"tokyo":{"server_addr":"127.0.0.1:2","uuid":"u"},"proxy":{"server_addr":"127.0.0.1:3","uuid":"u"}}}`,
	}
	for _, body := range cases {
		cfg, err := NewFromString(body)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.Apply(); err == nil {
			t.Fatalf("invalid outbound config accepted: %s", body)
		}
		if transport.GetBufferSize() != buffer || rpc.GetServiceName() != service {
			t.Fatal("failed Apply changed buffer or service name")
		}
		if got, ok := router.GroupActive("stay"); !ok || got != "keep" {
			t.Fatalf("failed Apply replaced groups: %q ok=%v", got, ok)
		}
	}
}

func TestLegacyServerAddrCoexistsWithNamedOutbound(t *testing.T) {
	buffer := transport.GetBufferSize()
	idle := transport.GetIdleTimeout()
	network := transport.GetNetwork()
	ipv4 := transport.PreferIPv4()
	service := rpc.GetServiceName()
	pool := rpcClient.GetPoolPolicy()
	t.Cleanup(func() {
		router.SetOutboundGroups(nil)
		router.SetDefaultOutbound("")
		router.SetOutboundMode(router.ModeRule)
		_ = router.SetRoutes(router.Routes{router.CloneRoute(router.RouteClientDefault)})
		transport.SetBufferSize(uint16(buffer / 1024))
		transport.SetIdleTimeout(idle)
		transport.SetNetwork(network)
		if ipv4 {
			transport.DisableIPv6()
		} else {
			transport.EnableIPv6()
		}
		rpc.SetServiceName(service)
		rpcClient.SetPoolPolicy(pool)
	})

	cfg, err := NewFromString(`{
		"role":"client","log":"skip","uuid":"legacy","server_addr":"127.0.0.1:1","ipv6":true,
		"outbounds":{"tokyo":{"server_addr":"127.0.0.1:2","uuid":"tokyo-user","tls":true,"tls_fingerprint":"chrome"}},
		"outbound_groups":{"auto":{"type":"failover","members":["proxy","tokyo"],"fail_threshold":2,"probe_interval_seconds":1}},
		"default_outbound":"auto",
		"route":[{"dst":"auto","type":"default"}]
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Apply(); err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultOutbound != "auto" || cfg.Outbounds["tokyo"].UUID != "tokyo-user" {
		t.Fatalf("normalized = default %q tokyo %+v", cfg.DefaultOutbound, cfg.Outbounds["tokyo"])
	}
	if cfg.OutboundGroups["auto"].FailThreshold != 2 || cfg.OutboundGroups["auto"].ProbeIntervalSeconds != 1 {
		t.Fatalf("group = %+v", cfg.OutboundGroups["auto"])
	}
	if !strings.Contains(cfg.Outbounds["tokyo"].ServerAddr, "127.0.0.1:2") {
		t.Fatal(cfg.Outbounds["tokyo"].ServerAddr)
	}
}
