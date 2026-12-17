package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// withTracker installs t for the test and restores the previous tracker.
func withTracker(tb testing.TB, t *Tracker) *Tracker {
	tb.Helper()
	prev := SetTracker(t)
	tb.Cleanup(func() { SetTracker(prev) })
	return t
}

type flowCloser struct{ n atomic.Int32 }

func (c *flowCloser) Close() error { c.n.Add(1); return nil }

func TestTrackerDisabledIsPassThrough(t *testing.T) {
	withTracker(t, nil)
	ctx := context.Background()
	got, flow := StartFlow(ctx, FlowMeta{Inbound: InboundSOCKS5, Network: "tcp", Target: "a:1"}, nil)
	if got != ctx || flow != nil {
		t.Fatal("disabled tracker changed the context or returned a flow")
	}
	if FlowFromContext(ctx) != nil {
		t.Fatal("flow found without tracking")
	}
	// Every method is safe on a nil flow.
	flow.AddTx(1)
	flow.AddRx(1)
	flow.SetTarget("x")
	flow.SetSniffed("h", "tls")
	flow.SetRoute("direct", "default")
	flow.SetPoolConn(1)
	flow.SetCloser(&flowCloser{})
	flow.Kill()
	flow.Finish()
	if flow.ID() != 0 {
		t.Fatal("nil flow id")
	}
	var tr *Tracker
	if snap := tr.Snapshot(FlowFilter{}); snap.Enabled || snap.Active == nil || snap.Closed == nil {
		t.Fatalf("nil tracker snapshot = %+v", snap)
	}
	if tr.Kill(1) || tr.ActiveCount() != 0 {
		t.Fatal("nil tracker reported a flow")
	}
}

func TestFlowLifecycleRecordsMetadataAndBytes(t *testing.T) {
	tr := withTracker(t, NewTracker(8, 8))
	closer := &flowCloser{}
	ctx, flow := StartFlow(context.Background(), FlowMeta{
		Inbound: InboundHTTP, Network: "tcp", Source: "127.0.0.1:1000", Target: "example.com:443",
	}, closer)
	if flow == nil || FlowFromContext(ctx) != flow {
		t.Fatal("flow not attached to context")
	}
	flow.SetSniffed("example.com", "tls")
	flow.SetRoute("proxy", "domain:example.com")
	flow.SetPoolConn(0)
	flow.AddTx(10)
	flow.AddRx(20)

	snap := tr.Snapshot(FlowFilter{})
	if snap.ActiveCount != 1 || len(snap.Active) != 1 || len(snap.Closed) != 0 {
		t.Fatalf("snapshot = %+v", snap)
	}
	rec := snap.Active[0]
	if rec.ID != flow.ID() || !rec.Active || rec.Inbound != InboundHTTP || rec.Target != "example.com:443" ||
		rec.SniffedHost != "example.com" || rec.SniffedProto != "tls" || rec.Egress != "proxy" ||
		rec.MatchedRule != "domain:example.com" || rec.PoolConnID == nil || *rec.PoolConnID != 0 ||
		rec.TxBytes != 10 || rec.RxBytes != 20 || rec.EndTime != nil {
		t.Fatalf("active record = %+v", rec)
	}

	flow.Finish()
	flow.Finish()
	if ctx.Err() == nil {
		t.Fatal("Finish did not release the flow context")
	}
	if closer.n.Load() != 0 {
		t.Fatal("Finish closed the client connection; the front end owns it")
	}
	snap = tr.Snapshot(FlowFilter{})
	if snap.ActiveCount != 0 || len(snap.Closed) != 1 || snap.ClosedTotal != 1 || snap.Started != 1 {
		t.Fatalf("after finish = %+v", snap)
	}
	if c := snap.Closed[0]; c.Active || c.EndTime == nil || c.TxBytes != 10 || c.RxBytes != 20 {
		t.Fatalf("closed record = %+v", c)
	}
	if liveFlows.Load() != 0 {
		t.Fatalf("live flows = %d", liveFlows.Load())
	}
}

func TestFlowKillCancelsContextAndClosesClient(t *testing.T) {
	tr := withTracker(t, NewTracker(8, 8))
	closer := &flowCloser{}
	ctx, flow := StartFlow(context.Background(), FlowMeta{Inbound: InboundSOCKS5, Network: "tcp"}, closer)
	if !tr.Kill(flow.ID()) {
		t.Fatal("Kill did not find the flow")
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("Kill did not cancel the flow context")
	}
	if closer.n.Load() != 1 {
		t.Fatalf("client closed %d times", closer.n.Load())
	}
	flow.Kill()
	if closer.n.Load() != 1 {
		t.Fatal("second Kill closed again")
	}
	late := &flowCloser{}
	flow.SetCloser(late)
	if late.n.Load() != 1 {
		t.Fatal("closer set after Kill was not closed")
	}
	// Still active until the front end finishes.
	if tr.ActiveCount() != 1 {
		t.Fatal("killed flow left the table before Finish")
	}
	flow.Finish()
	if tr.Kill(flow.ID()) {
		t.Fatal("Kill found a finished flow")
	}
}

func TestTrackerActiveCapLeavesExtraFlowsUntracked(t *testing.T) {
	tr := withTracker(t, NewTracker(2, 4))
	var flows []*Flow
	for range 2 {
		_, f := StartFlow(context.Background(), FlowMeta{}, nil)
		if f == nil {
			t.Fatal("flow under the cap was not tracked")
		}
		flows = append(flows, f)
	}
	ctx := context.Background()
	got, extra := StartFlow(ctx, FlowMeta{}, nil)
	if extra != nil || got != ctx {
		t.Fatal("flow over the cap was tracked")
	}
	if snap := tr.Snapshot(FlowFilter{}); snap.Untracked != 1 || snap.ActiveCount != 2 {
		t.Fatalf("snapshot = %+v", snap)
	}
	flows[0].Finish()
	if _, f := StartFlow(context.Background(), FlowMeta{}, nil); f == nil {
		t.Fatal("freed slot was not reused")
	} else {
		f.Finish()
	}
	flows[1].Finish()
}

func TestTrackerRingWrapsNewestFirst(t *testing.T) {
	tr := withTracker(t, NewTracker(16, 4))
	for i := range 10 {
		_, f := StartFlow(context.Background(), FlowMeta{Target: fmt.Sprintf("t%d:1", i)}, nil)
		f.Finish()
	}
	snap := tr.Snapshot(FlowFilter{})
	if len(snap.Closed) != 4 || snap.ClosedTotal != 10 {
		t.Fatalf("closed = %d total %d", len(snap.Closed), snap.ClosedTotal)
	}
	for i, want := range []string{"t9:1", "t8:1", "t7:1", "t6:1"} {
		if snap.Closed[i].Target != want {
			t.Fatalf("closed[%d] = %s, want %s", i, snap.Closed[i].Target, want)
		}
	}
	if snap := tr.Snapshot(FlowFilter{Limit: 2}); len(snap.Closed) != 2 || snap.Closed[0].Target != "t9:1" {
		t.Fatalf("limited = %+v", snap.Closed)
	}
}

func TestTrackerFilter(t *testing.T) {
	tr := withTracker(t, NewTracker(16, 16))
	_, a := StartFlow(context.Background(), FlowMeta{Inbound: InboundSOCKS5, Network: "tcp", Target: "1.2.3.4:443"}, nil)
	a.SetSniffed("Video.Example.com", "tls")
	a.SetRoute("proxy", "")
	_, b := StartFlow(context.Background(), FlowMeta{Inbound: InboundTUN, Network: "udp", Target: "8.8.8.8:53"}, nil)
	b.SetRoute("direct", "")
	defer a.Finish()
	defer b.Finish()
	cases := []struct {
		q    FlowFilter
		want uint64
	}{
		{FlowFilter{Egress: "PROXY"}, a.ID()},
		{FlowFilter{Host: "example"}, a.ID()},
		{FlowFilter{Host: "8.8.8"}, b.ID()},
		{FlowFilter{Inbound: "tun"}, b.ID()},
		{FlowFilter{Network: "tcp"}, a.ID()},
	}
	for _, c := range cases {
		snap := tr.Snapshot(c.q)
		if len(snap.Active) != 1 || snap.Active[0].ID != c.want {
			t.Fatalf("filter %+v = %+v", c.q, snap.Active)
		}
	}
	if snap := tr.Snapshot(FlowFilter{Egress: "none"}); len(snap.Active) != 0 || snap.ActiveCount != 2 {
		t.Fatalf("non-matching filter = %+v", snap)
	}
}

func TestTrackerDeltaCursor(t *testing.T) {
	tr := withTracker(t, NewTracker(16, 2))
	id, seq := tr.Cursor()
	_, a := StartFlow(context.Background(), FlowMeta{Target: "a:1"}, nil)
	_, b := StartFlow(context.Background(), FlowMeta{Target: "b:1"}, nil)
	d := tr.Delta(id, seq)
	if len(d.Opened) != 2 || len(d.Closed) != 0 || d.ActiveCount != 2 {
		t.Fatalf("delta = %+v", d)
	}
	id, seq = d.LastID, d.LastSeq
	if d := tr.Delta(id, seq); len(d.Opened) != 0 || len(d.Closed) != 0 {
		t.Fatalf("empty delta = %+v", d)
	}
	a.Finish()
	b.Finish()
	_, c := StartFlow(context.Background(), FlowMeta{Target: "c:1"}, nil)
	c.Finish()
	// Three closed, ring of two: the oldest is missed.
	d = tr.Delta(id, seq)
	if len(d.Opened) != 0 || len(d.Closed) != 2 || d.Missed != 1 {
		t.Fatalf("delta after close = %+v", d)
	}
	if d.Closed[0].Target != "b:1" || d.Closed[1].Target != "c:1" {
		t.Fatalf("closed order = %s, %s", d.Closed[0].Target, d.Closed[1].Target)
	}
}

func TestConfigureTracker(t *testing.T) {
	prev := SetTracker(nil)
	t.Cleanup(func() { SetTracker(prev) })
	ConfigureTracker(true, 0, 0)
	first := CurrentTracker()
	if first == nil || first.maxActive != DefaultTrackerMaxActive || first.recentCap != DefaultTrackerRecent {
		t.Fatalf("defaults = %+v", first)
	}
	ConfigureTracker(true, DefaultTrackerMaxActive, DefaultTrackerRecent)
	if CurrentTracker() != first {
		t.Fatal("unchanged settings replaced the tracker")
	}
	ConfigureTracker(true, 1<<30, 1<<30)
	clamped := CurrentTracker()
	if clamped == first || clamped.maxActive != MaxTrackerMaxActive || clamped.recentCap != MaxTrackerRecent {
		t.Fatalf("clamped = %d/%d", clamped.maxActive, clamped.recentCap)
	}
	ConfigureTracker(false, 0, 0)
	if CurrentTracker() != nil {
		t.Fatal("disable left a tracker")
	}
}

func TestCopyWithContextCountsFlowBytes(t *testing.T) {
	withTracker(t, NewTracker(8, 8))
	ctx, flow := StartFlow(context.Background(), FlowMeta{}, nil)
	defer flow.Finish()
	payload := bytes.Repeat([]byte{1}, 100_000)
	if err := CopyWithContext(ctx, nil, writerOnly{io.Discard}, readerOnly{bytes.NewReader(payload)}, DirectionOut); err != nil {
		t.Fatal(err)
	}
	if err := CopyWithContext(ctx, nil, writerOnly{io.Discard}, readerOnly{bytes.NewReader(payload[:300])}, DirectionIn); err != nil {
		t.Fatal(err)
	}
	if flow.tx.Load() != 100_000 || flow.rx.Load() != 300 {
		t.Fatalf("tx %d rx %d", flow.tx.Load(), flow.rx.Load())
	}
}

func TestCopyWithContextCountsSplicedAndPrefixedFlowBytes(t *testing.T) {
	withTracker(t, NewTracker(8, 8))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	received := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			received <- -1
			return
		}
		n, _ := io.Copy(io.Discard, c)
		_ = c.Close()
		received <- int(n)
	}()
	dst, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srcLn.Close() }()
	go func() {
		c, err := srcLn.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write(bytes.Repeat([]byte{2}, 5000))
		_ = c.Close()
	}()
	srcConn, err := net.Dial("tcp", srcLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srcConn.Close() }()

	ctx, flow := StartFlow(context.Background(), FlowMeta{}, nil)
	defer flow.Finish()
	src := WithPrefix(srcConn, []byte("hello"))
	if err := CopyWithContext(ctx, nil, dst, src, DirectionOut); err != nil {
		t.Fatal(err)
	}
	_ = dst.Close()
	if got := <-received; got != 5005 {
		t.Fatalf("received %d", got)
	}
	if flow.tx.Load() != 5005 {
		t.Fatalf("flow tx = %d, want 5005", flow.tx.Load())
	}
}

func TestTrackerConcurrentStartUpdateKillSnapshot(t *testing.T) {
	tr := withTracker(t, NewTracker(64, 32))
	stop := make(chan struct{})
	var workers, reader sync.WaitGroup
	for w := range 8 {
		workers.Go(func() {
			for i := range 300 {
				fctx, f := StartFlow(context.Background(), FlowMeta{Target: fmt.Sprintf("w%d-%d:1", w, i)}, &flowCloser{})
				if f == nil {
					continue
				}
				f.SetRoute("direct", "default")
				f.AddTx(1)
				f.AddRx(2)
				if FlowFromContext(fctx) != f {
					t.Error("wrong flow in context")
				}
				f.Finish()
			}
		})
	}
	reader.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			snap := tr.Snapshot(FlowFilter{})
			for _, r := range snap.Active {
				tr.Kill(r.ID)
			}
			_ = tr.Delta(0, 0)
			runtime.Gosched()
		}
	})
	workers.Wait()
	close(stop)
	reader.Wait()
	snap := tr.Snapshot(FlowFilter{})
	if snap.ActiveCount != 0 || snap.ClosedTotal != snap.Started || snap.Started+snap.Untracked != 2400 {
		t.Fatalf("final snapshot active %d closed %d started %d untracked %d",
			snap.ActiveCount, snap.ClosedTotal, snap.Started, snap.Untracked)
	}
	if len(snap.Closed) != 32 {
		t.Fatalf("ring holds %d", len(snap.Closed))
	}
	if liveFlows.Load() != 0 {
		t.Fatalf("live flows = %d", liveFlows.Load())
	}
}

func TestTrackerHotPathDoesNotAllocate(t *testing.T) {
	withTracker(t, nil)
	ctx := context.Background()
	if n := testing.AllocsPerRun(100, func() {
		if FlowFromContext(ctx) != nil {
			t.Fatal("unexpected flow")
		}
	}); n != 0 {
		t.Fatalf("FlowFromContext disabled allocs = %v", n)
	}
	withTracker(t, NewTracker(4, 4))
	fctx, flow := StartFlow(ctx, FlowMeta{}, nil)
	defer flow.Finish()
	if n := testing.AllocsPerRun(100, func() {
		f := FlowFromContext(fctx)
		f.AddTx(1)
		f.AddRx(1)
		f.add(DirectionOut, 1)
	}); n != 0 {
		t.Fatalf("flow update allocs = %v", n)
	}
}

func TestStartFlowAfterParentCanceled(t *testing.T) {
	tr := withTracker(t, NewTracker(4, 4))
	parent, cancel := context.WithCancel(context.Background())
	cancel()
	ctx, flow := StartFlow(parent, FlowMeta{}, nil)
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatal("flow context outlived its parent")
	}
	flow.Finish()
	if tr.ActiveCount() != 0 {
		t.Fatal("finished flow still active")
	}
}

// BenchmarkCopyWithContextTracker compares the buffered copy with tracking
// off and with the bytes counted on a tracked flow.
func BenchmarkCopyWithContextTracker(b *testing.B) {
	for _, mode := range []string{"off", "on"} {
		for _, size := range []int{1024, 16384, 1 << 20} {
			b.Run(fmt.Sprintf("%s/%d", mode, size), func(b *testing.B) {
				ctx := context.Background()
				if mode == "on" {
					withTracker(b, NewTracker(4, 4))
					var flow *Flow
					ctx, flow = StartFlow(ctx, FlowMeta{}, nil)
					b.Cleanup(flow.Finish)
				} else {
					withTracker(b, nil)
				}
				payload := bytes.Repeat([]byte{0x5a}, size)
				b.SetBytes(int64(size))
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					if err := CopyWithContext(ctx, nil, writerOnly{io.Discard}, readerOnly{bytes.NewReader(payload)}, DirectionIn); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func TestTrackedSpliceCountsWhileStreamOpen(t *testing.T) {
	withTracker(t, NewTracker(8, 8))
	// dst: a TCP connection whose peer discards.
	sink, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sink.Close() }()
	go func() {
		c, err := sink.Accept()
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
	}()
	dst, err := net.Dial("tcp", sink.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dst.Close() }()
	// src: a TCP connection whose peer we write to and keep open.
	feedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = feedLn.Close() }()
	feedCh := make(chan net.Conn, 1)
	go func() {
		c, err := feedLn.Accept()
		if err != nil {
			feedCh <- nil
			return
		}
		feedCh <- c
	}()
	src, err := net.Dial("tcp", feedLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	feed := <-feedCh
	if feed == nil {
		t.Fatal("accept failed")
	}

	ctx, flow := StartFlow(context.Background(), FlowMeta{}, nil)
	defer flow.Finish()
	done := make(chan error, 1)
	go func() { done <- CopyWithContext(ctx, nil, dst, src, DirectionIn) }()

	// Several kernel-copy chunks on Linux; buffered copies count per write.
	const total = 3 * (64 << 10)
	if _, err := feed.Write(bytes.Repeat([]byte{7}, total)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for flow.rx.Load() < total {
		if time.Now().After(deadline) {
			t.Fatalf("rx while open = %d, want %d", flow.rx.Load(), total)
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = feed.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if flow.rx.Load() != total {
		t.Fatalf("final rx = %d", flow.rx.Load())
	}
}
