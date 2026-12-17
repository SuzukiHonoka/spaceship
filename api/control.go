package api

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/dns"
	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	rpcClient "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
)

// The in-process control surface. Wails and mobile embedders call these
// directly; the loopback management API is a thin layer over the same calls.

// ErrFlowTrackerDisabled is returned when a call needs flow_tracker.
var ErrFlowTrackerDisabled = errors.New("flow tracker is disabled; set flow_tracker.enabled")

// ErrConnectionNotFound is returned by CloseConnection for an unknown id.
var ErrConnectionNotFound = errors.New("connection not found or already closed")

// ConnectionFilter narrows SnapshotConnections. Empty fields match all.
type ConnectionFilter = transport.FlowFilter

// ConnectionSnapshot is the tracker state: active flows oldest first and
// recently closed flows newest first.
type ConnectionSnapshot = transport.FlowSnapshot

// SnapshotConnections copies the tracked flows. Enabled is false when
// flow_tracker is off.
func (l *Launcher) SnapshotConnections(filter ConnectionFilter) ConnectionSnapshot {
	return transport.CurrentTracker().Snapshot(filter)
}

// CloseConnection ends an active tracked flow: its context is canceled and
// its client connection closed.
func (l *Launcher) CloseConnection(id uint64) error {
	t := transport.CurrentTracker()
	if t == nil {
		return ErrFlowTrackerDisabled
	}
	if !t.Kill(id) {
		return ErrConnectionNotFound
	}
	return nil
}

// TestRoute is a dry run of the route table for a host or IP.
func (l *Launcher) TestRoute(target string) (router.MatchResult, error) {
	return router.Explain(target)
}

// TestRouteObserved is a dry run for an IP whose connection carried name.
func (l *Launcher) TestRouteObserved(ip, name string) (router.MatchResult, error) {
	return router.ExplainObserved(ip, name)
}

// DNSFlushResult reports what FlushDNS cleared.
type DNSFlushResult struct {
	SplitCaches int `json:"split_caches"`
	FakeIPPools int `json:"fakeip_pools"`
}

// FlushDNS drops cached split-DNS answers and every FakeIP mapping. A virtual
// address an application still holds is refused until DNS assigns it again,
// so applications re-resolve.
func (l *Launcher) FlushDNS() DNSFlushResult {
	l.tunMu.Lock()
	splits := uniqueSplits(l.dnsSplit, l.listenSplit)
	var pools []*dns.Pool
	if l.fakePool != nil {
		pools = append(pools, l.fakePool)
	}
	if l.tunSess != nil && l.tunSess.pool != nil {
		pools = append(pools, l.tunSess.pool)
	}
	l.tunMu.Unlock()
	for _, s := range splits {
		s.Flush()
	}
	for _, p := range pools {
		p.Flush()
	}
	return DNSFlushResult{SplitCaches: len(splits), FakeIPPools: len(pools)}
}

func uniqueSplits(in ...*dns.SplitExchanger) []*dns.SplitExchanger {
	var out []*dns.SplitExchanger
	for _, s := range in {
		if s == nil {
			continue
		}
		dup := false
		for _, o := range out {
			dup = dup || o == s
		}
		if !dup {
			out = append(out, s)
		}
	}
	return out
}

// ReloadRoutes re-reads every rule set and swaps them in at once. A failure
// keeps the previous rule sets. It returns the number of sets reloaded.
func (l *Launcher) ReloadRoutes(ctx context.Context) (int, error) {
	return router.ReloadRuleSets(ctx)
}

// OutboundProbe is one pool's probe result.
type OutboundProbe struct {
	Tag       string  `json:"tag"`
	OK        bool    `json:"ok"`
	LatencyMs float64 `json:"latency_ms"`
	Error     string  `json:"error,omitempty"`
}

// maxProbeConcurrency bounds dials started by one ProbeOutbounds call.
const maxProbeConcurrency = 4

// ProbeOutbounds dials every live pool until it is ready, at most four at a
// time, and reports the time each took. A ready pool answers at once. ctx
// stops probes that have not started yet and ends those already waiting.
func (l *Launcher) ProbeOutbounds(ctx context.Context) []OutboundProbe {
	tags := rpcClient.PoolTags()
	out := make([]OutboundProbe, len(tags))
	sem := make(chan struct{}, maxProbeConcurrency)
	var wg sync.WaitGroup
	for i, tag := range tags {
		out[i].Tag = tag
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			out[i].Error = ctx.Err().Error()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			start := time.Now()
			err := rpcClient.ProbeContext(ctx, tag)
			out[i].LatencyMs = float64(time.Since(start).Microseconds()) / 1000
			if err != nil {
				out[i].Error = err.Error()
				return
			}
			out[i].OK = true
		}()
	}
	wg.Wait()
	sort.Slice(out, func(a, b int) bool { return out[a].Tag < out[b].Tag })
	return out
}

// OutboundGroups lists the outbound groups and their active members.
func (l *Launcher) OutboundGroups() []router.GroupInfo {
	return router.Groups()
}
