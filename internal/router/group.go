package router

import (
	"context"
	"fmt"
	"sync"
	"time"

	rpcClient "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
)

// GroupSpec is one validated outbound group.
type GroupSpec struct {
	Tag           string
	Kind          string
	Members       []string
	ProbeInterval time.Duration
	FailThreshold int
	Tolerance     time.Duration
}

type groupState struct {
	tag        string
	kind       string
	members    []string
	threshold  int
	tolerance  time.Duration
	interval   time.Duration
	mu         sync.Mutex
	active     int
	fails      int
	recoveries int
	dial       func(tag string) error
}

var (
	groupMu     sync.Mutex
	groupTable  = map[string]*groupState{}
	groupCancel context.CancelFunc
)

// SetOutboundGroups replaces the group table and restarts probes. Nil or an
// empty list stops probing. Safe to call on every successful config apply.
func SetOutboundGroups(specs []GroupSpec) {
	groupMu.Lock()
	defer groupMu.Unlock()
	if groupCancel != nil {
		groupCancel()
		groupCancel = nil
	}
	next := make(map[string]*groupState, len(specs))
	for _, spec := range specs {
		if spec.Tag == "" || len(spec.Members) == 0 {
			continue
		}
		threshold := spec.FailThreshold
		if threshold < 1 {
			threshold = 3
		}
		interval := spec.ProbeInterval
		if interval <= 0 {
			interval = time.Minute
		}
		tolerance := spec.Tolerance
		if tolerance <= 0 {
			tolerance = 30 * time.Millisecond
		}
		g := &groupState{
			tag:       spec.Tag,
			kind:      spec.Kind,
			members:   append([]string(nil), spec.Members...),
			threshold: threshold,
			interval:  interval,
			tolerance: tolerance,
		}
		next[spec.Tag] = g
	}
	groupTable = next
	if len(next) == 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	groupCancel = cancel
	for _, g := range next {
		if g.kind == "failover" || g.kind == "urltest" {
			go g.loop(ctx)
		}
	}
}

// SelectMember sets the active member of a selector group.
func SelectMember(group, member string) error {
	groupMu.Lock()
	g := groupTable[group]
	groupMu.Unlock()
	if g == nil || g.kind != "selector" {
		return fmt.Errorf("selector group %q is not available", group)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, name := range g.members {
		if name == member {
			g.active = i
			g.fails = 0
			return nil
		}
	}
	return fmt.Errorf("group %q has no member %q", group, member)
}

// GroupActive is the outbound tag a group would dial right now.
func GroupActive(group string) (string, bool) {
	groupMu.Lock()
	g := groupTable[group]
	groupMu.Unlock()
	if g == nil {
		return "", false
	}
	return g.current(), true
}

func (g *groupState) current() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.members) == 0 {
		return ""
	}
	if g.active < 0 || g.active >= len(g.members) {
		g.active = 0
	}
	return g.members[g.active]
}

// groupTarget resolves name. isGroup is false when name is not a group.
// leaf is the outbound pool to dial. failoverGroup is the innermost failover
// group on the path, and failoverMember is the member it had selected. A
// selector wrapped around a failover therefore counts failures on the inner
// group. The failover results are empty when the path has no failover group.
func groupTarget(name string) (leaf, failoverGroup, failoverMember string, isGroup bool, err error) {
	seen := make(map[string]struct{}, 4)
	cur := name
	for range 8 {
		groupMu.Lock()
		g := groupTable[cur]
		groupMu.Unlock()
		if g == nil {
			if cur != name {
				return cur, failoverGroup, failoverMember, true, nil
			}
			return "", "", "", false, nil
		}
		if _, ok := seen[cur]; ok {
			return "", "", "", true, fmt.Errorf("outbound group cycle at %q", cur)
		}
		seen[cur] = struct{}{}
		next := g.current()
		if next == "" {
			return "", "", "", true, fmt.Errorf("outbound group %q has no member", cur)
		}
		if g.kind == "failover" {
			failoverGroup = cur
			failoverMember = next
		}
		cur = next
	}
	return "", "", "", true, fmt.Errorf("outbound group %q is too deep", name)
}

// ResolveOutboundTag walks any outbound group name to the active leaf pool tag
// it would dial right now. Non-group tags are returned unchanged.
func ResolveOutboundTag(tag string) (string, error) {
	return resolveDialTag(tag)
}

// resolveDialTag is the pool tag a probe or dial should use. A group name is
// walked to its current leaf. Anything else is returned unchanged.
func resolveDialTag(tag string) (string, error) {
	leaf, _, _, isGroup, err := groupTarget(tag)
	if err != nil {
		return "", err
	}
	if isGroup {
		return leaf, nil
	}
	return tag, nil
}

func noteGroupDial(group, member string, dialErr error) (next string, switched bool) {
	groupMu.Lock()
	g := groupTable[group]
	groupMu.Unlock()
	if g == nil || g.kind != "failover" {
		return member, false
	}
	return g.note(member, dialErr)
}

func (g *groupState) note(member string, dialErr error) (string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active < 0 || g.active >= len(g.members) || g.members[g.active] != member {
		if g.active >= 0 && g.active < len(g.members) {
			return g.members[g.active], false
		}
		return member, false
	}
	if dialErr == nil {
		g.fails = 0
		return member, false
	}
	g.fails++
	if g.fails < g.threshold || len(g.members) < 2 {
		return member, false
	}
	g.fails = 0
	g.recoveries = 0
	g.active = (g.active + 1) % len(g.members)
	return g.members[g.active], true
}

func (g *groupState) loop(ctx context.Context) {
	ticker := time.NewTicker(g.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.probe()
		}
	}
}

func (g *groupState) probe() {
	if g.kind == "urltest" {
		g.probeURLTest()
		return
	}
	if g.kind != "failover" {
		return
	}
	g.mu.Lock()
	if g.active == 0 || len(g.members) == 0 {
		g.mu.Unlock()
		return
	}
	target := g.members[0]
	need := g.threshold
	if need < 2 {
		need = 2
	}
	g.mu.Unlock()

	err := g.dialTag(target)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active == 0 || len(g.members) == 0 || g.members[0] != target {
		return
	}
	if err != nil {
		g.recoveries = 0
		return
	}
	g.recoveries++
	if g.recoveries >= need {
		g.active = 0
		g.fails = 0
		g.recoveries = 0
	}
}

func (g *groupState) probeURLTest() {
	type sample struct {
		idx int
		rtt time.Duration
	}
	samples := make([]sample, 0, len(g.members))
	for i, member := range g.members {
		start := time.Now()
		if err := g.dialTag(member); err != nil {
			continue
		}
		samples = append(samples, sample{idx: i, rtt: time.Since(start)})
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	best := -1
	var bestRTT time.Duration
	var activeRTT time.Duration
	haveActive := false
	for _, s := range samples {
		if best < 0 || s.rtt < bestRTT {
			best = s.idx
			bestRTT = s.rtt
		}
		if s.idx == g.active {
			activeRTT = s.rtt
			haveActive = true
		}
	}
	if best < 0 || best == g.active {
		return
	}
	// Move only when the active member failed or the winner is faster by
	// more than the tolerance. A small RTT wobble does not flap the group.
	if !haveActive || bestRTT+g.tolerance < activeRTT {
		g.active = best
		g.fails = 0
	}
}

func (g *groupState) dialTag(tag string) error {
	if g.dial != nil {
		return g.dial(tag)
	}
	target, err := resolveDialTag(tag)
	if err != nil {
		return err
	}
	return rpcClient.Probe(target)
}
