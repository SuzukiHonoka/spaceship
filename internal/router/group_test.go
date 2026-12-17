package router

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

func TestFailoverSwitchesAndRecoversWithHysteresis(t *testing.T) {
	g := &groupState{
		tag:       "auto",
		kind:      "failover",
		members:   []string{"primary", "secondary"},
		threshold: 1,
		interval:  time.Second,
	}
	var mu sync.Mutex
	down := map[string]bool{"primary": true}
	g.dial = func(tag string) error {
		mu.Lock()
		defer mu.Unlock()
		if down[tag] {
			return errors.New("down")
		}
		return nil
	}
	next, switched := g.note("primary", errors.New("refused"))
	if !switched || next != "secondary" || g.current() != "secondary" {
		t.Fatalf("after failure active = %q switched = %v next = %q", g.current(), switched, next)
	}
	g.probe()
	if g.current() != "secondary" || g.recoveries != 0 {
		t.Fatalf("failed probe recovered: active=%s recoveries=%d", g.current(), g.recoveries)
	}
	mu.Lock()
	down["primary"] = false
	mu.Unlock()
	g.probe()
	if g.current() != "secondary" || g.recoveries != 1 {
		t.Fatalf("one success must not flap back: active=%s recoveries=%d", g.current(), g.recoveries)
	}
	g.probe()
	if g.current() != "primary" {
		t.Fatalf("two successes should restore primary, active=%s", g.current())
	}
}

func TestGroupTargetResolvesNestedMember(t *testing.T) {
	t.Cleanup(func() { SetOutboundGroups(nil) })
	SetOutboundGroups([]GroupSpec{
		{Tag: "child", Kind: "selector", Members: []string{"leaf"}},
		{Tag: "parent", Kind: "failover", Members: []string{"child", "backup"}, FailThreshold: 1},
	})
	leaf, failover, member, isGroup, err := groupTarget("parent")
	if err != nil || !isGroup || failover != "parent" || member != "child" || leaf != "leaf" {
		t.Fatalf("leaf=%q failover=%q member=%q group=%v err=%v", leaf, failover, member, isGroup, err)
	}
	if _, _, _, isGroup, err = groupTarget("backup"); err != nil || isGroup {
		t.Fatalf("outbound backup group=%v err=%v", isGroup, err)
	}
}

func TestSelectorFailoverNotesInnerGroup(t *testing.T) {
	t.Cleanup(func() { SetOutboundGroups(nil) })
	SetOutboundGroups([]GroupSpec{
		{Tag: "auto", Kind: "failover", Members: []string{"primary", "secondary"}, FailThreshold: 1},
		{Tag: "pick", Kind: "selector", Members: []string{"auto"}},
	})
	if err := SelectMember("pick", "auto"); err != nil {
		t.Fatal(err)
	}
	leaf, failover, member, isGroup, err := groupTarget("pick")
	if err != nil || !isGroup || leaf != "primary" || failover != "auto" || member != "primary" {
		t.Fatalf("leaf=%q failover=%q member=%q group=%v err=%v", leaf, failover, member, isGroup, err)
	}
	next, switched := noteGroupDial(failover, member, errors.New("down"))
	if !switched || next != "secondary" {
		t.Fatalf("inner failover next=%q switched=%v", next, switched)
	}
	if got, _ := GroupActive("auto"); got != "secondary" {
		t.Fatalf("auto active=%q", got)
	}
	if got, _ := GroupActive("pick"); got != "auto" {
		t.Fatalf("selector active=%q", got)
	}
}

func TestSelectMemberSwitchesSelector(t *testing.T) {
	t.Cleanup(func() { SetOutboundGroups(nil) })
	SetOutboundGroups([]GroupSpec{{
		Tag: "pick", Kind: "selector", Members: []string{"a", "b"},
	}})
	if err := SelectMember("pick", "b"); err != nil {
		t.Fatal(err)
	}
	if got, ok := GroupActive("pick"); !ok || got != "b" {
		t.Fatalf("active=%q ok=%v", got, ok)
	}
	if err := SelectMember("pick", "missing"); err == nil {
		t.Fatal("accepted an unknown member")
	}
	if err := SelectMember("nope", "a"); err == nil {
		t.Fatal("accepted an unknown group")
	}
}

func TestURLTestKeepsMemberInsideTolerance(t *testing.T) {
	g := &groupState{
		kind:      "urltest",
		members:   []string{"a", "b"},
		tolerance: time.Hour,
	}
	g.dial = func(string) error { return nil }
	g.probeURLTest()
	if g.current() != "a" {
		t.Fatalf("active = %s, want a when the gap is inside the tolerance", g.current())
	}
}

func TestOutboundModeKeepsBlockedAddresses(t *testing.T) {
	t.Cleanup(func() {
		SetOutboundMode(ModeRule)
		SetDefaultOutbound("")
		_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
	})
	local := routes()
	if err := local.GenerateCache(); err != nil {
		t.Fatal(err)
	}
	if err := SetRoutes(local); err != nil {
		t.Fatal(err)
	}
	SetDefaultOutbound("proxy")
	SetOutboundMode(ModeDirect)
	if _, err := GetRoute("203.0.113.10"); !errors.Is(err, transport.ErrBlocked) {
		t.Fatalf("ModeDirect blocked IP error = %v", err)
	}
	if _, err := GetRoute("2001:db8::1"); !errors.Is(err, transport.ErrBlocked) {
		t.Fatalf("ModeDirect IPv6 error = %v", err)
	}
	tr, err := GetRoute("example.com")
	if err != nil || tr.String() != "direct" {
		t.Fatalf("ModeDirect name = %v %v", tr, err)
	}
	if tr != nil {
		_ = tr.Close()
	}
	SetOutboundMode(ModeGlobal)
	lan, err := GetRoute("192.168.1.5")
	if err != nil || lan.String() != "direct" {
		t.Fatalf("ModeGlobal LAN = %v %v", lan, err)
	}
	if lan != nil {
		_ = lan.Close()
	}
	if got := local.applyMode(EgressProxy, "example.com"); got != EgressProxy {
		t.Fatalf("ModeGlobal name egress = %q", got)
	}
	if got := local.applyMode(EgressProxy, "203.0.113.10"); got != EgressBlock {
		t.Fatalf("ModeGlobal blocked egress = %q", got)
	}
}

func routes() Routes {
	return Routes{
		{MatchType: TypeCIDR, Sources: []string{"::/0"}, Destination: EgressBlock},
		{MatchType: TypeCIDR, Sources: []string{"203.0.113.0/24"}, Destination: EgressBlock},
		{MatchType: TypeDefault, Destination: EgressProxy},
	}
}

func TestOutboundModeConcurrentWithLookup(t *testing.T) {
	t.Cleanup(func() {
		SetOutboundMode(ModeRule)
		_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
	})
	if err := SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				tr, err := GetRoute("example.com")
				if err != nil {
					t.Errorf("GetRoute: %v", err)
					return
				}
				_ = tr.Close()
			}
		}()
	}
	for range 20 {
		SetOutboundMode(ModeDirect)
		SetOutboundMode(ModeRule)
	}
	wg.Wait()
}
