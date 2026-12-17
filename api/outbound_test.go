package api

import (
	"testing"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
)

func TestLauncherOutboundModeAndSelector(t *testing.T) {
	t.Cleanup(func() {
		router.SetOutboundMode(router.ModeRule)
		router.SetOutboundGroups(nil)
	})
	l := &Launcher{}
	if err := l.SetOutboundMode("direct"); err != nil {
		t.Fatal(err)
	}
	if got := l.OutboundMode(); got != "direct" {
		t.Fatalf("mode = %q", got)
	}
	if err := l.SetOutboundMode("nope"); err == nil {
		t.Fatal("accepted an unknown mode")
	}
	if got := l.OutboundMode(); got != "direct" {
		t.Fatalf("rejected mode changed the switch to %q", got)
	}
	router.SetOutboundGroups([]router.GroupSpec{{
		Tag: "pick", Kind: "selector", Members: []string{"a", "b"},
	}})
	if err := l.SelectOutbound("pick", "b"); err != nil {
		t.Fatal(err)
	}
	if got, ok := router.GroupActive("pick"); !ok || got != "b" {
		t.Fatalf("active = %q ok=%v", got, ok)
	}
}
