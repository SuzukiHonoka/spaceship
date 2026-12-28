package tproxy

import (
	"errors"
	"testing"
	"time"

	clientcfg "github.com/SuzukiHonoka/spaceship/v2/pkg/config/client"
)

func TestNormalizeConfigDefaults(t *testing.T) {
	cfg, err := NormalizeConfig(Config{})
	if err != nil {
		t.Fatalf("NormalizeConfig() error = %v", err)
	}
	if cfg.Network != NetworkBoth {
		t.Fatalf("Network = %q, want %q", cfg.Network, NetworkBoth)
	}
	if cfg.MaxConnections != DefaultMaxConnections {
		t.Fatalf("MaxConnections = %d, want %d", cfg.MaxConnections, DefaultMaxConnections)
	}
	if cfg.MaxUDPSessions != DefaultMaxUDPSessions {
		t.Fatalf("MaxUDPSessions = %d, want %d", cfg.MaxUDPSessions, DefaultMaxUDPSessions)
	}
	if cfg.UDPIdleTimeout != DefaultUDPIdleTimeout {
		t.Fatalf("UDPIdleTimeout = %s, want %s", cfg.UDPIdleTimeout, DefaultUDPIdleTimeout)
	}
	if cfg.UDPMapping != UDPMappingEIM {
		t.Fatalf("UDPMapping = %q, want %q", cfg.UDPMapping, UDPMappingEIM)
	}
	if cfg.UDPFiltering != UDPFilteringEIF {
		t.Fatalf("UDPFiltering = %q, want %q", cfg.UDPFiltering, UDPFilteringEIF)
	}
}

func TestNormalizeConfigValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		want error
	}{
		{"invalid network", Config{Network: "icmp"}, ErrInvalidNetwork},
		{"negative max_connections", Config{MaxConnections: -1}, ErrInvalidMaxConnections},
		{"excess max_connections", Config{MaxConnections: MaxConnectionsLimit + 1}, ErrInvalidMaxConnections},
		{"negative max_udp_sessions", Config{MaxUDPSessions: -1}, ErrInvalidMaxUDPSessions},
		{"excess max_udp_sessions", Config{MaxUDPSessions: MaxUDPSessionsLimit + 1}, ErrInvalidMaxUDPSessions},
		{"negative udp_idle_timeout", Config{UDPIdleTimeout: -time.Second}, ErrInvalidUDPIdleTimeout},
		{"invalid udp_mapping", Config{UDPMapping: "cone"}, ErrInvalidUDPMapping},
		{"invalid udp_filtering", Config{UDPFiltering: "strict"}, ErrInvalidUDPFiltering},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizeConfig(tc.cfg); !errors.Is(err, tc.want) {
				t.Fatalf("NormalizeConfig(%+v) error = %v, want %v", tc.cfg, err, tc.want)
			}
		})
	}
}

func TestFromClientConfig(t *testing.T) {
	cfg, err := FromClientConfig(nil)
	if err != nil {
		t.Fatalf("FromClientConfig(nil) error = %v", err)
	}
	if cfg.Network != NetworkBoth || cfg.MaxConnections != DefaultMaxConnections {
		t.Fatalf("FromClientConfig(nil) = %+v", cfg)
	}

	raw := &clientcfg.TPROXY{
		Network:               " TCP ",
		MaxConnections:        2048,
		MaxUDPSessions:        512,
		UDPIdleTimeoutSeconds: 45,
		UDPMapping:            "AD",
		UDPFiltering:          "APD",
	}
	cfg, err = FromClientConfig(raw)
	if err != nil {
		t.Fatalf("FromClientConfig() error = %v", err)
	}
	if cfg.Network != NetworkTCP || cfg.MaxConnections != 2048 || cfg.MaxUDPSessions != 512 ||
		cfg.UDPIdleTimeout != 45*time.Second || cfg.UDPMapping != UDPMappingAD || cfg.UDPFiltering != UDPFilteringAPD {
		t.Fatalf("FromClientConfig() = %+v", cfg)
	}

	if _, err := FromClientConfig(&clientcfg.TPROXY{UDPIdleTimeoutSeconds: -1}); !errors.Is(err, ErrInvalidUDPIdleTimeout) {
		t.Fatalf("negative udp_idle_timeout_seconds error = %v, want ErrInvalidUDPIdleTimeout", err)
	}
}
