package api

import (
	"errors"
	"testing"

	"github.com/SuzukiHonoka/spaceship/v2/internal/tproxy"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/config"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/config/client"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/config/server"
)

func TestLaunchRejectsTPROXYOnUnsupportedPlatform(t *testing.T) {
	if tproxy.Supported() {
		t.Skip("platform supports TPROXY")
	}
	oldMark := transport.BypassMark()
	t.Cleanup(func() {
		transport.SetBypassMark(oldMark)
		transport.EnableIPv6()
	})
	transport.SetBypassMark(0)

	launcher := NewLauncher()
	launcher.SkipInternalLogging()
	requiredMark := uint32(21328)
	cfg := &config.MixedConfig{
		Role: config.RoleClient,
		Client: &client.Client{
			ServerAddr:   "127.0.0.1:1",
			UUID:         testUserUUID,
			ListenTPROXY: "127.0.0.1:12346",
			TPROXY:       &client.TPROXY{BypassMark: &requiredMark},
			Mux:          1,
		},
		Server: &server.Server{},
	}

	err := launcher.Launch(cfg)
	if !errors.Is(err, tproxy.ErrUnsupported) {
		t.Fatalf("Launch() error = %v, want ErrUnsupported", err)
	}
	if got := transport.BypassMark(); got != 0 {
		t.Fatalf("unsupported tproxy Launch left BypassMark %#x installed", got)
	}
}
