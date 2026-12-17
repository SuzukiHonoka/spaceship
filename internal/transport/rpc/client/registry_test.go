package client

import (
	"strings"
	"testing"
)

func TestInitOutboundsFailureKeepsPreviousRegistry(t *testing.T) {
	t.Cleanup(Destroy)
	if err := Init("127.0.0.1:1", "", false, 0, nil); err != nil {
		t.Fatal(err)
	}
	if getQueue() == nil {
		t.Fatal("proxy pool missing after Init")
	}
	err := InitOutbounds(map[string]OutboundSpec{
		"tokyo": {ServerAddr: "127.0.0.1:2", UUID: "user", TLS: true, TLSFingerprint: "not-a-fingerprint"},
		"osaka": {ServerAddr: "127.0.0.1:3", UUID: "user", Mux: 0},
	})
	if err == nil {
		t.Fatal("InitOutbounds accepted a bad fingerprint")
	}
	if getQueue() == nil {
		t.Fatal("failed InitOutbounds dropped the proxy pool")
	}
	proxy, err := New()
	if err != nil {
		t.Fatalf("proxy pool should still check out: %v", err)
	}
	if err := proxy.Close(); err != nil {
		t.Fatal(err)
	}

	if err := InitOutbounds(map[string]OutboundSpec{
		"primary":   {ServerAddr: "127.0.0.1:4", UUID: "user-a", Mux: 0},
		"secondary": {ServerAddr: "127.0.0.1:5", UUID: "user-b", Mux: 0},
	}); err != nil {
		t.Fatal(err)
	}
	reg := registry.Load()
	primary, secondary := reg.get("primary"), reg.get("secondary")
	if primary == nil || secondary == nil || primary == secondary || primary.queue == secondary.queue {
		t.Fatalf("pools alias: primary=%v secondary=%v", primary, secondary)
	}
	if primary.uuid == secondary.uuid {
		t.Fatal("named pools share a uuid")
	}
	if getQueue() != nil {
		t.Fatal("named-only registry still exposes the proxy pool")
	}
	if _, err := New(); err == nil || !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("New without proxy = %v", err)
	}
	status := GetConnectionStatus()
	if !strings.Contains(status, "primary") || !strings.Contains(status, "secondary") {
		t.Fatalf("status = %q, want both named pools", status)
	}
	if _, _, _ = GetConnectionSummary(); GetDrainingCount() != 0 {
		t.Fatalf("draining = %d", GetDrainingCount())
	}
	primaryClient, err := NewNamed("primary")
	if err != nil {
		t.Fatalf("NewNamed(primary) = %v", err)
	}
	if err := primaryClient.Close(); err != nil {
		t.Fatal(err)
	}

	Destroy()
	if _, err := NewNamed("primary"); err == nil || !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("NewNamed after Destroy = %v", err)
	}
	if GetConnectionStatus() != "Connection pool not initialized" {
		t.Fatalf("status after Destroy = %q", GetConnectionStatus())
	}
}
