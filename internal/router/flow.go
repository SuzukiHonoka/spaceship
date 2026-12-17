package router

import (
	"fmt"
	"sort"
	"strings"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

// NoteFlowRoute records a routing decision on a tracked flow. dialHost is the
// address the client asked for and name a recovered or FakeIP name. The rule
// is looked up only for a tracked flow, so an untracked connection pays
// nothing.
func NoteFlowRoute(flow *transport.Flow, dialHost, name, egress string) {
	if flow == nil {
		return
	}
	flow.SetRoute(egress, describeMatch(dialHost, name))
}

func describeMatch(dialHost, name string) string {
	var (
		res MatchResult
		err error
	)
	if name != "" {
		res, err = ExplainObserved(dialHost, name)
	} else {
		res, err = Explain(dialHost)
	}
	if err != nil {
		return ""
	}
	return FormatMatch(res)
}

// FormatMatch renders a match as "type:value", "rule_set:name/type:value",
// or "default". A rewrite by the outbound mode or a block override is noted.
func FormatMatch(res MatchResult) string {
	var b strings.Builder
	switch {
	case res.MatchType == TypeDefault:
		b.WriteString("default")
	case res.RuleSet != "":
		fmt.Fprintf(&b, "rule_set:%s/%s:%s", res.RuleSet, res.MatchType, res.MatchedValue)
	default:
		fmt.Fprintf(&b, "%s:%s", res.MatchType, res.MatchedValue)
	}
	if res.BlockedOverride {
		b.WriteString(" (blocked)")
	}
	if mode := OutboundMode(); mode != ModeRule {
		fmt.Fprintf(&b, " [%s]", mode)
	}
	return b.String()
}

// String is the mode name used by the config and the management API.
func (m Mode) String() string {
	switch m {
	case ModeGlobal:
		return "global"
	case ModeDirect:
		return "direct"
	default:
		return "rule"
	}
}

// ParseMode accepts "rule", "global", or "direct".
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "rule":
		return ModeRule, nil
	case "global":
		return ModeGlobal, nil
	case "direct":
		return ModeDirect, nil
	}
	return ModeRule, fmt.Errorf("outbound mode %q must be rule, global, or direct", s)
}

// GroupInfo describes one outbound group for the management API.
type GroupInfo struct {
	Tag     string   `json:"tag"`
	Kind    string   `json:"kind"`
	Members []string `json:"members"`
	Active  string   `json:"active"`
}

// Groups lists the installed outbound groups in tag order.
func Groups() []GroupInfo {
	groupMu.Lock()
	states := make([]*groupState, 0, len(groupTable))
	for _, g := range groupTable {
		states = append(states, g)
	}
	groupMu.Unlock()
	out := make([]GroupInfo, 0, len(states))
	for _, g := range states {
		out = append(out, GroupInfo{
			Tag:     g.tag,
			Kind:    g.kind,
			Members: append([]string(nil), g.members...),
			Active:  g.current(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tag < out[j].Tag })
	return out
}
