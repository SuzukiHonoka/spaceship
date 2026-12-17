package router

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

func TestNoteFlowRouteRecordsRule(t *testing.T) {
	t.Cleanup(func() {
		SetOutboundMode(ModeRule)
		_ = SetRoutes(Routes{CloneRoute(RouteClientDefault)})
	})
	if err := SetRoutes(Routes{
		{Name: "web", MatchType: TypeDomain, Sources: []string{"flow.example"}, Destination: EgressDirect},
		{MatchType: TypeCIDR, Sources: []string{"10.9.0.0/16"}, Destination: EgressBlock},
		{MatchType: TypeDefault, Destination: EgressProxy},
	}); err != nil {
		t.Fatal(err)
	}
	prev := transport.SetTracker(transport.NewTracker(8, 8))
	t.Cleanup(func() { transport.SetTracker(prev) })

	_, flow := transport.StartFlow(context.Background(), transport.FlowMeta{Target: "a.flow.example:443"}, nil)
	defer flow.Finish()
	NoteFlowRoute(flow, "a.flow.example", "", "direct")
	rec := transport.CurrentTracker().Snapshot(transport.FlowFilter{}).Active[0]
	if rec.Egress != "direct" || rec.MatchedRule != "domain:flow.example" {
		t.Fatalf("record = %+v", rec)
	}
	NoteFlowRoute(flow, "1.1.1.1", "", "proxy")
	if got := transport.CurrentTracker().Snapshot(transport.FlowFilter{}).Active[0].MatchedRule; got != "default" {
		t.Fatalf("default rule = %q", got)
	}
	// A direct name cannot open a blocked address.
	NoteFlowRoute(flow, "10.9.1.1", "x.flow.example", "block")
	if got := transport.CurrentTracker().Snapshot(transport.FlowFilter{}).Active[0].MatchedRule; !strings.Contains(got, "(blocked)") {
		t.Fatalf("blocked override = %q", got)
	}
	SetOutboundMode(ModeGlobal)
	NoteFlowRoute(flow, "1.1.1.1", "", "proxy")
	if got := transport.CurrentTracker().Snapshot(transport.FlowFilter{}).Active[0].MatchedRule; got != "default [global]" {
		t.Fatalf("global mode rule = %q", got)
	}
	NoteFlowRoute(nil, "a.flow.example", "", "direct") // nil flow is a no-op
}

func TestParseModeRoundTrip(t *testing.T) {
	for _, m := range []Mode{ModeRule, ModeGlobal, ModeDirect} {
		got, err := ParseMode(" " + strings.ToUpper(m.String()) + " ")
		if err != nil || got != m {
			t.Fatalf("ParseMode(%s) = %v, %v", m, got, err)
		}
	}
	if _, err := ParseMode("proxy"); err == nil {
		t.Fatal("invalid mode accepted")
	}
}

func TestGroupsListsSelectorState(t *testing.T) {
	SetOutboundGroups([]GroupSpec{{Tag: "pick", Kind: "selector", Members: []string{"a", "b"}}})
	t.Cleanup(func() { SetOutboundGroups(nil) })
	if err := SelectMember("pick", "b"); err != nil {
		t.Fatal(err)
	}
	groups := Groups()
	if len(groups) != 1 || groups[0].Tag != "pick" || groups[0].Kind != "selector" || groups[0].Active != "b" ||
		len(groups[0].Members) != 2 {
		t.Fatalf("groups = %+v", groups)
	}
	groups[0].Members[0] = "mutated"
	if Groups()[0].Members[0] != "a" {
		t.Fatal("Groups aliased member slice")
	}
}

func TestReloadRuleSetsSwapsAllOrNothing(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.txt")
	other := filepath.Join(dir, "other.txt")
	if err := os.WriteFile(good, []byte("old.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("keep.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prevCatalog := CatalogSnapshot()
	t.Cleanup(func() {
		RestoreCatalog(prevCatalog)
		_ = SetRoutes(Routes{CloneRoute(RouteClientDefault)})
	})
	if err := LoadRuleSets(context.Background(), []RuleSetSpec{
		{Name: "good", Format: "text", Type: "domain", Path: good},
		{Name: "other", Format: "text", Type: "domain", Path: other},
	}); err != nil {
		t.Fatal(err)
	}
	if err := SetRoutes(Routes{
		{RuleSet: "good", Destination: EgressDirect},
		{MatchType: TypeDefault, Destination: EgressBlock},
	}); err != nil {
		t.Fatal(err)
	}
	egressOf := func(host string) Egress {
		t.Helper()
		res, err := Explain(host)
		if err != nil {
			t.Fatal(err)
		}
		return res.Egress
	}
	if egressOf("old.example") != EgressDirect || egressOf("new.example") != EgressBlock {
		t.Fatal("initial routes wrong")
	}

	if err := os.WriteFile(good, []byte("new.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := ReloadRuleSets(context.Background())
	if err != nil || n != 2 {
		t.Fatalf("reload = %d, %v", n, err)
	}
	if egressOf("new.example") != EgressDirect || egressOf("old.example") != EgressBlock {
		t.Fatal("reload did not swap the rule set")
	}

	// One broken set keeps every set as it was.
	if err := os.WriteFile(good, []byte("third.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}
	if _, err := ReloadRuleSets(context.Background()); err == nil {
		t.Fatal("reload with a missing file succeeded")
	}
	if egressOf("new.example") != EgressDirect || egressOf("third.example") != EgressBlock {
		t.Fatal("failed reload changed routes")
	}
}
