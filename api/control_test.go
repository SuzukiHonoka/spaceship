package api

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/dns"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

func TestFlushDNSClearsSplitCachesAndFakeIPPools(t *testing.T) {
	l := NewLauncher()
	if got := l.FlushDNS(); got != (DNSFlushResult{}) {
		t.Fatalf("idle launcher flush = %+v", got)
	}
	direct, err := dns.NewDirectExchanger("127.0.0.1:53", time.Second, 1)
	if err != nil {
		t.Fatal(err)
	}
	split, err := dns.NewSplitExchanger(dns.SplitConfig{Direct: direct, CacheSize: 16})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := dns.NewPool(dns.PoolConfig{Prefix4: netip.MustParsePrefix("198.18.0.0/24"), MaxEntries: 64})
	if err != nil {
		t.Fatal(err)
	}
	dynamicPool, err := dns.NewPool(dns.PoolConfig{Prefix4: netip.MustParsePrefix("198.19.0.0/24"), MaxEntries: 64})
	if err != nil {
		t.Fatal(err)
	}
	addr, _, _ := pool.Assign("flush.example")
	if _, ok := pool.Lookup(addr); !ok {
		t.Fatal("assign failed")
	}
	dynAddr, _, _ := dynamicPool.Assign("dyn.example")
	l.tunMu.Lock()
	// The same resolver serving listen_dns and TUN is flushed once.
	l.dnsSplit = split
	l.listenSplit = split
	l.fakePool = pool
	l.tunSess = &tunSession{pool: dynamicPool, done: make(chan struct{})}
	l.tunMu.Unlock()
	t.Cleanup(func() {
		l.tunMu.Lock()
		l.tunSess = nil
		l.tunMu.Unlock()
	})

	got := l.FlushDNS()
	if got.SplitCaches != 1 || got.FakeIPPools != 2 {
		t.Fatalf("flush = %+v", got)
	}
	if _, ok := pool.Lookup(addr); ok {
		t.Fatal("embedded FakeIP pool kept its mapping")
	}
	if _, ok := dynamicPool.Lookup(dynAddr); ok {
		t.Fatal("dynamic FakeIP pool kept its mapping")
	}
}

func TestConnectionControls(t *testing.T) {
	l := NewLauncher()
	prev := transport.SetTracker(nil)
	t.Cleanup(func() { transport.SetTracker(prev) })
	if err := l.CloseConnection(1); !errors.Is(err, ErrFlowTrackerDisabled) {
		t.Fatalf("close with tracking off = %v", err)
	}
	if snap := l.SnapshotConnections(ConnectionFilter{}); snap.Enabled {
		t.Fatal("snapshot enabled without a tracker")
	}
	transport.SetTracker(transport.NewTracker(4, 4))
	ctx, flow := transport.StartFlow(context.Background(), transport.FlowMeta{Target: "x:1"}, nil)
	defer flow.Finish()
	if snap := l.SnapshotConnections(ConnectionFilter{}); len(snap.Active) != 1 {
		t.Fatalf("snapshot = %+v", snap)
	}
	if err := l.CloseConnection(flow.ID() + 100); !errors.Is(err, ErrConnectionNotFound) {
		t.Fatalf("close unknown = %v", err)
	}
	if err := l.CloseConnection(flow.ID()); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() == nil {
		t.Fatal("CloseConnection did not cancel the flow")
	}
}

func TestProbeOutboundsWithoutPools(t *testing.T) {
	if got := NewLauncher().ProbeOutbounds(context.Background()); len(got) != 0 {
		t.Fatalf("probe = %+v", got)
	}
}
