package api

import (
	"testing"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
)

func TestFakeIPBypassKeepsBlockedAndDirectNamesReal(t *testing.T) {
	t.Cleanup(func() {
		router.SetOutboundMode(router.ModeRule)
		_ = router.SetRoutes(router.Routes{{MatchType: router.TypeDefault, Destination: router.EgressDirect}})
	})
	if err := router.SetRoutes(router.Routes{
		{Sources: []string{"blocked.example"}, Destination: router.EgressBlock, MatchType: router.TypeDomain},
		{Sources: []string{"hole.example"}, Destination: router.EgressBlackHole, MatchType: router.TypeExact},
		{Sources: []string{"direct.example"}, Destination: router.EgressDirect, MatchType: router.TypeDomain},
		{Destination: router.EgressProxy, MatchType: router.TypeDefault},
	}); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		split bool
		want  bool
	}{
		{"ads.blocked.example", false, true},
		{"ads.blocked.example", true, true},
		{"hole.example", false, true},
		{"hole.example", true, true},
		{"www.direct.example", true, true},
		{"www.direct.example", false, false},
		{"other.example", true, false},
		{"other.example", false, false},
	}
	for _, tc := range cases {
		if got := fakeIPBypass(tc.split)(tc.name); got != tc.want {
			t.Fatalf("fakeIPBypass(split=%v)(%q) = %v, want %v", tc.split, tc.name, got, tc.want)
		}
	}

	// A block rule wins in every outbound mode.
	router.SetOutboundMode(router.ModeGlobal)
	if !fakeIPBypass(false)("ads.blocked.example") {
		t.Fatal("global mode handed a blocked name to the pool")
	}
}

func TestClearRunStateDropsFakeHosts(t *testing.T) {
	l := &Launcher{}
	l.tunMu.Lock()
	l.fakeHosts = []string{"edge.example"}
	l.tunMu.Unlock()
	l.clearRunState()
	l.tunMu.Lock()
	defer l.tunMu.Unlock()
	if l.fakeHosts != nil {
		t.Fatalf("fakeHosts = %v after clearRunState", l.fakeHosts)
	}
}
