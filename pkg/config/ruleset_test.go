package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
)

func TestRuleSetApplyRejectsUnknownBeforeMutation(t *testing.T) {
	buffer, service := transport.GetBufferSize(), rpc.GetServiceName()
	body := `{"role":"client","log":"skip","uuid":"u","ipv6":true,"buffer":128,"path":"rejected","route":[{"dst":"direct","type":"domain","rule_set":"missing"}]}`
	cfg, err := NewFromString(body)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Apply(); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("Apply() = %v", err)
	}
	if transport.GetBufferSize() != buffer || rpc.GetServiceName() != service {
		t.Fatal("failed Apply changed buffer or service name")
	}
}

func TestRuleSetApplyLoadsTextFile(t *testing.T) {
	t.Cleanup(func() {
		router.RestoreCatalog(nil)
		_ = router.SetRoutes(router.Routes{router.CloneRoute(router.RouteClientDefault)})
		transport.EnableIPv6()
	})
	path := filepath.Join(t.TempDir(), "domains.txt")
	if err := os.WriteFile(path, []byte("applied.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := NewFromString(`{
		"role":"client","log":"skip","uuid":"u","ipv6":true,
		"rule_sets":{"web":{"format":"text","type":"domain","path":` + strconv.Quote(path) + `}},
		"route":[
			{"name":"web","dst":"direct","rule_set":"web"},
			{"dst":"block","type":"default"}
		]
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Apply(); err != nil {
		t.Fatal(err)
	}
	got, err := router.Explain("www.applied.example")
	if err != nil || got.Egress != router.EgressDirect || got.RuleSet != "web" || got.MatchedValue != "applied.example" {
		t.Fatalf("explain = %+v %v", got, err)
	}
}

func TestRuleSetDownloadOutboundKeepsCase(t *testing.T) {
	buffer, service := transport.GetBufferSize(), rpc.GetServiceName()
	path := filepath.Join(t.TempDir(), "domains.txt")
	if err := os.WriteFile(path, []byte("west.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	unknown, err := NewFromString(`{
		"role":"client","log":"skip","uuid":"u","ipv6":true,"buffer":128,"path":"rejected",
		"outbounds":{"US-West":{"server_addr":"127.0.0.1:1","uuid":"11111111-2222-3333-4444-555555555555"}},
		"default_outbound":"US-West",
		"rule_sets":{"web":{"type":"domain","path":` + strconv.Quote(path) + `,"download_outbound":"nope"}},
		"route":[{"dst":"US-West","rule_set":"web"},{"dst":"block","type":"default"}]
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := unknown.Apply(); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("Apply() = %v", err)
	}
	if transport.GetBufferSize() != buffer || rpc.GetServiceName() != service {
		t.Fatal("failed Apply changed buffer or service name")
	}

	t.Cleanup(func() {
		router.RestoreCatalog(nil)
		_ = router.SetRoutes(router.Routes{router.CloneRoute(router.RouteClientDefault)})
		transport.EnableIPv6()
	})
	cfg, err := NewFromString(`{
		"role":"client","log":"skip","uuid":"u","ipv6":true,
		"outbounds":{"US-West":{"server_addr":"127.0.0.1:1","uuid":"11111111-2222-3333-4444-555555555555"}},
		"default_outbound":"US-West",
		"rule_sets":{"web":{"type":"domain","path":` + strconv.Quote(path) + `,"download_outbound":"US-West"}},
		"route":[{"dst":"US-West","rule_set":"web"},{"dst":"block","type":"default"}]
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Apply(); err != nil {
		t.Fatal(err)
	}
	got, err := router.Explain("www.west.example")
	if err != nil || got.Egress != "US-West" || got.RuleSet != "web" {
		t.Fatalf("explain = %+v %v", got, err)
	}
}
