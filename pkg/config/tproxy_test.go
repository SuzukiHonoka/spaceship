package config

import (
	"errors"
	"strings"
	"testing"

	"github.com/SuzukiHonoka/spaceship/v2/internal/tproxy"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

func TestNewFromStringParsesTPROXYListener(t *testing.T) {
	cfg, err := NewFromString(`{
		"role":"client",
		"log":"skip",
		"uuid":"00000000-0000-0000-0000-000000000001",
		"listen_tproxy":"0.0.0.0:12346",
		"tproxy":{
			"network":"both",
			"max_connections":2048,
			"max_udp_sessions":512,
			"udp_idle_timeout_seconds":45,
			"udp_mapping":"ad",
			"udp_filtering":"apd",
			"bypass_mark":21328
		}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := cfg.ListenTPROXY, "0.0.0.0:12346"; got != want {
		t.Fatalf("ListenTPROXY = %q, want %q", got, want)
	}
	if cfg.TPROXY == nil || cfg.TPROXY.MaxConnections != 2048 || cfg.TPROXY.MaxUDPSessions != 512 ||
		cfg.TPROXY.Network != "both" || cfg.TPROXY.UDPMapping != "ad" || cfg.TPROXY.UDPFiltering != "apd" {
		t.Fatalf("TPROXY = %+v", cfg.TPROXY)
	}
}

func TestApplyRejectsInertTPROXYSectionWithoutListener(t *testing.T) {
	oldMark := transport.BypassMark()
	t.Cleanup(func() {
		transport.SetBypassMark(oldMark)
		transport.EnableIPv6()
	})
	transport.SetBypassMark(0)

	cfg, err := NewFromString(`{
		"role":"client",
		"log":"skip",
		"uuid":"00000000-0000-0000-0000-000000000001",
		"ipv6":true,
		"tproxy":{"bypass_mark":21328}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Apply(); err == nil || !strings.Contains(err.Error(), "requires listen_tproxy") {
		t.Fatalf("Apply() error = %v, want requires listen_tproxy", err)
	}
	if got := transport.BypassMark(); got != 0 {
		t.Fatalf("inert tproxy section set BypassMark = %#x", got)
	}
}

func TestApplyRejectsTPROXYOnServerRole(t *testing.T) {
	oldMark := transport.BypassMark()
	t.Cleanup(func() {
		transport.SetBypassMark(oldMark)
		transport.EnableIPv6()
	})
	transport.SetBypassMark(0)

	cfg, err := NewFromString(`{
		"role":"server",
		"log":"skip",
		"listen":"0.0.0.0:443",
		"users":[{"uuid":"00000000-0000-0000-0000-000000000001"}],
		"listen_tproxy":"0.0.0.0:12346",
		"tproxy":{"bypass_mark":21328}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Apply(); err == nil || !strings.Contains(err.Error(), "client role") {
		t.Fatalf("Apply() error = %v, want client role error", err)
	}
	if got := transport.BypassMark(); got != 0 {
		t.Fatalf("rejected server config set BypassMark = %#x", got)
	}
}

func TestApplyRejectsTPROXYOnUnsupportedPlatform(t *testing.T) {
	if tproxy.Supported() {
		t.Skip("platform supports TPROXY")
	}
	oldMark := transport.BypassMark()
	t.Cleanup(func() {
		transport.SetBypassMark(oldMark)
		transport.EnableIPv6()
	})
	transport.SetBypassMark(0)

	cfg, err := NewFromString(`{
		"role":"client",
		"log":"skip",
		"uuid":"00000000-0000-0000-0000-000000000001",
		"ipv6":true,
		"listen_tproxy":"0.0.0.0:12346",
		"tproxy":{"bypass_mark":21328}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Apply(); !errors.Is(err, tproxy.ErrUnsupported) {
		t.Fatalf("Apply() error = %v, want ErrUnsupported", err)
	}
	if got := transport.BypassMark(); got != 0 {
		t.Fatalf("rejected tproxy config set BypassMark = %#x", got)
	}
}

func TestApplyRejectsInvalidTPROXYSettings(t *testing.T) {
	oldMark := transport.BypassMark()
	t.Cleanup(func() {
		transport.SetBypassMark(oldMark)
		transport.EnableIPv6()
	})

	cases := []struct {
		name string
		json string
		want error
	}{
		{"invalid network", `{"network":"sctp"}`, tproxy.ErrInvalidNetwork},
		{"bad max_connections", `{"max_connections":-1}`, tproxy.ErrInvalidMaxConnections},
		{"bad max_udp_sessions", `{"max_udp_sessions":999999}`, tproxy.ErrInvalidMaxUDPSessions},
		{"bad udp_mapping", `{"udp_mapping":"bogus"}`, tproxy.ErrInvalidUDPMapping},
		{"bad udp_filtering", `{"udp_filtering":"bogus"}`, tproxy.ErrInvalidUDPFiltering},
		{"bad udp_idle_timeout_seconds", `{"udp_idle_timeout_seconds":-5}`, tproxy.ErrInvalidUDPIdleTimeout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := NewFromString(`{
				"role":"client",
				"log":"skip",
				"uuid":"00000000-0000-0000-0000-000000000001",
				"ipv6":true,
				"listen_tproxy":"0.0.0.0:12346",
				"tproxy":` + tc.json + `
			}`)
			if err != nil {
				t.Fatal(err)
			}
			if err := cfg.Apply(); !errors.Is(err, tc.want) {
				t.Fatalf("Apply() error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestResolveMarkCandidatesAcrossFrontends(t *testing.T) {
	cases := []struct {
		name    string
		cands   []markCandidate
		want    uint32
		wantErr string
	}{
		{
			name: "tproxy defaulted alone",
			cands: []markCandidate{
				{name: "tproxy.bypass_mark", present: true, mark: 0x5350, explicit: false},
			},
			want: 0x5350,
		},
		{
			name: "tproxy explicit 0 disables",
			cands: []markCandidate{
				{name: "tproxy.bypass_mark", present: true, mark: 0, explicit: true},
			},
			want: 0,
		},
		{
			name: "tproxy defaulted yields to tun mark",
			cands: []markCandidate{
				{name: "tun.bypass_mark", present: true, mark: 0x2222, explicit: true},
				{name: "tproxy.bypass_mark", present: true, mark: 0x5350, explicit: false},
			},
			want: 0x2222,
		},
		{
			name: "tproxy explicit conflicts with tun",
			cands: []markCandidate{
				{name: "tun.bypass_mark", present: true, mark: 0x5350, explicit: true},
				{name: "tproxy.bypass_mark", present: true, mark: 0x1111, explicit: true},
			},
			wantErr: "tproxy.bypass_mark 0x1111 conflicts with tun.bypass_mark 0x5350",
		},
		{
			name: "tproxy explicit 0 conflicts with tun",
			cands: []markCandidate{
				{name: "tun.bypass_mark", present: true, mark: 0x5350, explicit: true},
				{name: "tproxy.bypass_mark", present: true, mark: 0, explicit: true},
			},
			wantErr: "tproxy.bypass_mark 0 cannot disable marking while tun.bypass_mark 0x5350 requires it",
		},
		{
			name: "tproxy explicit conflicts with redirect explicit",
			cands: []markCandidate{
				{name: "redirect.bypass_mark", present: true, mark: 0x1234, explicit: true},
				{name: "tproxy.bypass_mark", present: true, mark: 0x5678, explicit: true},
			},
			wantErr: "tproxy.bypass_mark 0x5678 conflicts with redirect.bypass_mark 0x1234",
		},
		{
			name: "redirect defaulted yields to tproxy explicit",
			cands: []markCandidate{
				{name: "redirect.bypass_mark", present: true, mark: 0x5350, explicit: false},
				{name: "tproxy.bypass_mark", present: true, mark: 0x9999, explicit: true},
			},
			want: 0x9999,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveMarkCandidates(tc.cands...)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("resolveMarkCandidates() error = %v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveMarkCandidates() unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("resolveMarkCandidates() = %#x, want %#x", got, tc.want)
			}
		})
	}
}

func TestApply_TPROXYBypassMarkLifecycle(t *testing.T) {
	if !tproxy.Supported() {
		t.Skip("transparent tproxy is Linux-only")
	}
	oldMark := transport.BypassMark()
	oldResolver := transport.OutboundResolver()
	t.Cleanup(func() {
		transport.SetOutboundResolver(oldResolver)
		transport.SetBypassMark(oldMark)
		transport.EnableIPv6()
	})

	apply := func(t *testing.T, section string) *MixedConfig {
		t.Helper()
		transport.SetBypassMark(0)
		cfg, err := NewFromString(`{
			"role":"client",
			"log":"skip",
			"uuid":"00000000-0000-0000-0000-000000000001",
			"ipv6":true,
			"listen_tproxy":"0.0.0.0:12346"` + section + `}`)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.Apply(); err != nil {
			t.Fatalf("Apply() error = %v", err)
		}
		return cfg
	}

	defaulted := apply(t, ``)
	if err := transport.VerifyBypassMark(); err != nil {
		t.Fatalf("Apply() left unusable defaulted mark %#x: %v", transport.BypassMark(), err)
	}
	if defaulted.BypassMarkRequired() {
		t.Fatal("defaulted tproxy mark must not be required")
	}

	explicit := apply(t, `,"tproxy":{"bypass_mark":21328}`)
	if got := transport.BypassMark(); got != 21328 {
		t.Fatalf("explicit BypassMark() = %#x, want 0x5350", got)
	}
	if !explicit.BypassMarkRequired() {
		t.Fatal("explicit non-zero tproxy mark must be required")
	}

	disabled := apply(t, `,"tproxy":{"bypass_mark":0}`)
	if got := transport.BypassMark(); got != 0 {
		t.Fatalf("disabled BypassMark() = %#x, want 0", got)
	}
	if disabled.BypassMarkRequired() {
		t.Fatal("disabled tproxy mark must not be required")
	}
}
