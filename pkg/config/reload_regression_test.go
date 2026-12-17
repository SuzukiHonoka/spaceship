package config

import (
	"fmt"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/redirect"
	"github.com/SuzukiHonoka/spaceship/v2/internal/socks"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
	rpcClient "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
)

func TestFailedApplyPreservesUDPAndRPCPolicy(t *testing.T) {
	socks.SetUDPSettings(socks.UDPSettings{})
	defer socks.SetUDPSettings(socks.UDPSettings{})
	buffer, service := transport.GetBufferSize(), rpc.GetServiceName()
	for _, fields := range []string{
		`"uuid":""`,
		`"uuid":"valid","forward":"invalid://proxy"`,
		`"uuid":"valid","route":[{"egress":"proxy","rules":["cidr:not-a-cidr"]}]`,
	} {
		cfg, err := NewFromString(fmt.Sprintf(`{"role":"client","log":"skip","udp":{"disable":true},"buffer":128,"path":"rejected-service",%s}`, fields))
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.Apply(); err == nil {
			t.Fatal("invalid configuration accepted")
		}
		if socks.UDPDisabled() {
			t.Fatal("failed Apply changed UDP policy")
		}
		if transport.GetBufferSize() != buffer || rpc.GetServiceName() != service {
			t.Fatal("failed Apply changed buffer or RPC policy")
		}
	}
}

func TestRedirectOnlyUsesMarkedSystemResolver(t *testing.T) {
	if !redirect.Supported() {
		t.Skip("Linux redirect only")
	}
	mark, resolver := transport.BypassMark(), transport.OutboundResolver()
	defer func() { transport.SetBypassMark(mark); transport.SetOutboundResolver(resolver) }()
	cfg, err := NewFromString(`{"role":"client","uuid":"valid","log":"skip","ipv6":true,"listen_redirect":"127.0.0.1:12345","redirect":{"bypass_mark":21328}}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Apply(); err != nil {
		t.Fatal(err)
	}
	if got := transport.OutboundResolver(); got.Dial == nil || !got.PreferGo {
		t.Fatal("REDIRECT egress DNS uses unmarked platform resolver")
	}
}

func TestRejectedDNSSplitPreservesPolicy(t *testing.T) {
	socks.SetUDPSettings(socks.UDPSettings{})
	defer socks.SetUDPSettings(socks.UDPSettings{})
	buffer, service := transport.GetBufferSize(), rpc.GetServiceName()
	for _, split := range []string{
		`"enabled":true`,
		`"enabled":true,"direct_server":"dns.example:53"`,
		`"enabled":true,"direct_server":"1.1.1.1","block_rcode":"servfail"`,
		`"enabled":true,"direct_server":"1.1.1.1","cache_size":65537`,
		`"enabled":true,"direct_server":"1.1.1.1","max_in_flight":-1`,
	} {
		cfg, err := NewFromString(`{"role":"client","log":"skip","uuid":"valid","udp":{"disable":true},"buffer":128,"path":"rejected-service","dns_split":{` + split + `}}`)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.Apply(); err == nil {
			t.Fatalf("invalid dns_split accepted: %s", split)
		}
		if socks.UDPDisabled() {
			t.Fatal("failed Apply changed UDP policy")
		}
		if transport.GetBufferSize() != buffer || rpc.GetServiceName() != service {
			t.Fatal("failed Apply changed buffer or RPC policy")
		}
	}
}

func TestDNSSplitNormalizesDirectServer(t *testing.T) {
	cfg, err := NewFromString(`{
		"role":"client",
		"log":"skip",
		"uuid":"valid",
		"dns_split":{"enabled":true,"direct_server":"223.5.5.5"}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Apply(); err != nil {
		t.Fatal(err)
	}
	if cfg.DNSSplit.DirectServer != "223.5.5.5:53" {
		t.Fatalf("direct_server = %q", cfg.DNSSplit.DirectServer)
	}
	if cfg.DNSSplit.BlockRcode != "nxdomain" || cfg.DNSSplit.TimeoutSeconds != 3 || cfg.DNSSplit.MaxInFlight != 256 {
		t.Fatalf("defaults = %+v", cfg.DNSSplit)
	}
	if cfg.DNSSplit.CacheSize != 0 {
		t.Fatalf("cache_size = %d, want 0", cfg.DNSSplit.CacheSize)
	}
}

func TestRejectedFallbackPreservesPolicy(t *testing.T) {
	buffer, service := transport.GetBufferSize(), rpc.GetServiceName()
	for _, body := range []string{
		`{"role":"server","log":"skip","users":[{"uuid":"u"}],"buffer":128,"path":"rejected-service","fallback":{"addr":"127.0.0.1:8080"}}`,
		`{"role":"server","log":"skip","users":[{"uuid":"u"}],"ssl":{"cert":"c","key":"k"},"buffer":128,"path":"rejected-service","fallback":{"addr":"not-an-addr"}}`,
		`{"role":"client","log":"skip","uuid":"valid","buffer":128,"path":"rejected-service","ssl":{"cert":"c","key":"k"},"fallback":{"addr":"127.0.0.1:8080"}}`,
	} {
		cfg, err := NewFromString(body)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.Apply(); err == nil {
			t.Fatalf("invalid fallback accepted: %s", body)
		}
		if transport.GetBufferSize() != buffer || rpc.GetServiceName() != service {
			t.Fatal("failed Apply changed buffer or RPC policy")
		}
	}
}

func TestFallbackNormalizesDefaults(t *testing.T) {
	cfg, err := NewFromString(`{
		"role":"server",
		"log":"skip",
		"users":[{"uuid":"u"}],
		"ssl":{"cert":"c.pem","key":"k.pem"},
		"fallback":{"addr":"127.0.0.1:8080"}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Apply(); err != nil {
		t.Fatal(err)
	}
	if cfg.Fallback.Addr != "127.0.0.1:8080" || cfg.Fallback.MinTLSVersion != "1.2" ||
		cfg.Fallback.DialTimeoutSeconds != 5 || cfg.Fallback.MaxConcurrent != 512 {
		t.Fatalf("fallback = %+v", cfg.Fallback)
	}
}

func TestApplyValidatesSOCKSLimits(t *testing.T) {
	for _, settings := range []string{`"max_connections":-1`, `"max_connections":65537`, `"handshake_timeout":-1`} {
		cfg, err := NewFromString(`{"role":"client","uuid":"valid","socks":{` + settings + `}}`)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.Apply(); err == nil {
			t.Fatal("invalid SOCKS limit accepted")
		}
	}
}

func TestApplyReloadResetsOmittedBufferPathAndIdleTimeout(t *testing.T) {
	oldBuffer := transport.GetBufferSize()
	oldIdle := transport.GetIdleTimeout()
	oldService := rpc.GetServiceName()
	t.Cleanup(func() {
		transport.EnableIPv6()
		transport.SetBufferSize(uint16(oldBuffer / 1024))
		transport.SetIdleTimeout(oldIdle)
		rpc.SetServiceName(oldService)
	})

	custom, err := NewFromString(`{
		"role":"client",
		"log":"skip",
		"uuid":"00000000-0000-0000-0000-000000000001",
		"buffer":64,
		"path":"custom.v1.Tunnel",
		"idle_timeout":45
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := custom.Apply(); err != nil {
		t.Fatal(err)
	}
	if got := transport.GetBufferSize(); got != 64*1024 {
		t.Fatalf("custom buffer = %d, want %d", got, 64*1024)
	}
	if got := rpc.GetServiceName(); got != "custom.v1.Tunnel" {
		t.Fatalf("custom service = %q, want custom.v1.Tunnel", got)
	}
	if got := transport.GetIdleTimeout(); got != 45*time.Second {
		t.Fatalf("custom idle_timeout = %v, want 45s", got)
	}

	reloaded, err := NewFromString(`{
		"role":"client",
		"log":"skip",
		"uuid":"00000000-0000-0000-0000-000000000001"
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := reloaded.Apply(); err != nil {
		t.Fatal(err)
	}
	if got := transport.GetBufferSize(); got != int(transport.DefaultBufferSizeKiB)*1024 {
		t.Fatalf("reloaded buffer = %d, want default %d", got, int(transport.DefaultBufferSizeKiB)*1024)
	}
	if got := rpc.GetServiceName(); got != "proxy.Proxy" {
		t.Fatalf("reloaded service = %q, want default proxy.Proxy", got)
	}
	if got := transport.GetIdleTimeout(); got != transport.DefaultIdleTimeout {
		t.Fatalf("reloaded idle_timeout = %v, want default %v", got, transport.DefaultIdleTimeout)
	}
}

func TestApplyValidatesAndReloadsPoolPolicy(t *testing.T) {
	oldPolicy := rpcClient.GetPoolPolicy()
	t.Cleanup(func() {
		rpcClient.SetPoolPolicy(oldPolicy)
	})

	// Reject server role and invalid negative limits without mutating live policy.
	for _, raw := range []string{
		`{"role":"server","listen":"127.0.0.1:0","users":[{"uuid":"u"}],"pool":{"max_conn_age":60}}`,
		`{"role":"client","uuid":"valid","pool":{"max_conn_age":-1}}`,
		`{"role":"client","uuid":"valid","pool":{"max_conn_bytes_mib":-5}}`,
		`{"role":"client","uuid":"valid","pool":{"max_conn_bytes_mib":9000000000000}}`,
		`{"role":"client","uuid":"valid","pool":{"drain_timeout":-1}}`,
	} {
		cfg, err := NewFromString(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.Apply(); err == nil {
			t.Fatalf("invalid pool config accepted: %s", raw)
		}
	}

	// Valid custom policy applies cleanly.
	custom, err := NewFromString(`{
		"role":"client",
		"log":"skip",
		"uuid":"00000000-0000-0000-0000-000000000001",
		"pool":{
			"disable_degradation_detection":true,
			"max_conn_age":900,
			"max_conn_bytes_mib":256,
			"drain_timeout":45
		}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := custom.Apply(); err != nil {
		t.Fatal(err)
	}
	got := rpcClient.GetPoolPolicy()
	if !got.DisableDegradationDetection || got.MaxConnAge != 900*time.Second ||
		got.MaxConnBytes != 256*1024*1024 || got.DrainTimeout != 45*time.Second {
		t.Fatalf("unexpected applied pool policy: %+v", got)
	}

	// Reloading without "pool" resets back to zero (built-in defaults).
	reloaded, err := NewFromString(`{
		"role":"client",
		"log":"skip",
		"uuid":"00000000-0000-0000-0000-000000000001"
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := reloaded.Apply(); err != nil {
		t.Fatal(err)
	}
	if got := rpcClient.GetPoolPolicy(); got != (rpcClient.PoolPolicy{}) {
		t.Fatalf("reloaded pool policy = %+v, want zero defaults", got)
	}
}

func TestFlowTrackerApplyAndRollback(t *testing.T) {
	prev := transport.SetTracker(nil)
	t.Cleanup(func() { transport.SetTracker(prev) })
	socks.SetUDPSettings(socks.UDPSettings{})
	defer socks.SetUDPSettings(socks.UDPSettings{})

	cfg, err := NewFromString(`{"role":"client","log":"skip","uuid":"valid","flow_tracker":{"enabled":true,"max_active":100}}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Apply(); err != nil {
		t.Fatal(err)
	}
	installed := transport.CurrentTracker()
	if installed == nil {
		t.Fatal("flow_tracker.enabled did not install a tracker")
	}
	if snap := installed.Snapshot(transport.FlowFilter{}); snap.MaxActive != 100 || snap.RecentLimit != 512 {
		t.Fatalf("tracker bounds = %d/%d", snap.MaxActive, snap.RecentLimit)
	}
	if cfg.FlowTracker.Recent != 512 {
		t.Fatalf("normalized recent = %d", cfg.FlowTracker.Recent)
	}

	// A rejected config, including one whose own flow_tracker is invalid,
	// leaves the running tracker in place.
	for _, fields := range []string{
		`"uuid":"valid","flow_tracker":{"enabled":true,"max_active":65537}`,
		`"uuid":"valid","flow_tracker":{"enabled":true,"recent":-1}`,
		`"uuid":"valid","flow_tracker":{"enabled":true,"recent":4097}`,
		`"uuid":"","flow_tracker":{"enabled":false}`,
		`"uuid":"valid","route":[{"egress":"proxy","rules":["cidr:not-a-cidr"]}]`,
	} {
		bad, err := NewFromString(`{"role":"client","log":"skip",` + fields + `}`)
		if err != nil {
			t.Fatal(err)
		}
		if err := bad.Apply(); err == nil {
			t.Fatalf("invalid config accepted: %s", fields)
		}
		if transport.CurrentTracker() != installed {
			t.Fatalf("rejected config changed the tracker: %s", fields)
		}
	}

	// The same bounds keep the tracker and its history.
	again, _ := NewFromString(`{"role":"client","log":"skip","uuid":"valid","flow_tracker":{"enabled":true,"max_active":100}}`)
	if err := again.Apply(); err != nil {
		t.Fatal(err)
	}
	if transport.CurrentTracker() != installed {
		t.Fatal("unchanged flow_tracker replaced the tracker")
	}

	// Dropping the section turns tracking off.
	plain, _ := NewFromString(`{"role":"client","log":"skip","uuid":"valid"}`)
	if err := plain.Apply(); err != nil {
		t.Fatal(err)
	}
	if transport.CurrentTracker() != nil {
		t.Fatal("config without flow_tracker left tracking on")
	}
}

func TestFlowTrackerRejectedForServer(t *testing.T) {
	prev := transport.SetTracker(nil)
	t.Cleanup(func() { transport.SetTracker(prev) })
	cfg, err := NewFromString(`{"role":"server","log":"skip","listen":"127.0.0.1:0","users":[{"uuid":"u"}],"flow_tracker":{"enabled":true}}`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Client == nil || cfg.FlowTracker == nil {
		t.Skip("server role does not decode client sections")
	}
	if err := cfg.Apply(); err == nil {
		t.Fatal("flow_tracker accepted for the server role")
	}
}
