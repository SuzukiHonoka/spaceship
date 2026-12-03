package client

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
)

func TestTrackedConnAccountingWriteStallAndTCPInfo(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	serverReady := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			serverReady <- c
		}
	}()

	tracker := newConnTracker()
	dial := tracker.wrapDialer(func(ctx context.Context, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	})
	rawConn, err := dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawConn.Close() }()

	srvConn := <-serverReady
	defer func() { _ = srvConn.Close() }()

	payload := []byte("hello-tracked-tcp-telemetry")
	if _, err := rawConn.Write(payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(srvConn, buf); err != nil {
		t.Fatal(err)
	}
	if _, err := srvConn.Write(buf); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(rawConn, buf); err != nil {
		t.Fatal(err)
	}

	snap := tracker.snapshot()
	if !snap.Connected {
		t.Fatal("snapshot reported disconnected on live socket")
	}
	if snap.Gen != 1 {
		t.Fatalf("gen = %d, want 1", snap.Gen)
	}
	if snap.BytesTx != uint64(len(payload)) || snap.BytesRx != uint64(len(payload)) {
		t.Fatalf("bytes = (tx:%d, rx:%d), want (%d, %d)", snap.BytesTx, snap.BytesRx, len(payload), len(payload))
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		if !snap.Socket.Supported {
			t.Fatalf("expected kernel TCP socket info to be supported on %s", runtime.GOOS)
		}
		if snap.Socket.SegsOut == 0 {
			t.Fatalf("expected non-zero SegsOut after loopback traffic, got %+v", snap.Socket)
		}
	}

	// Verify write-stall tracking when Write blocks on a slow underlying conn.
	blockStarted := make(chan struct{})
	releaseWrite := make(chan struct{})
	stalling := &blockingWriteConn{
		started: blockStarted,
		release: releaseWrite,
	}
	tc := newTrackedConn(stalling, 2, time.Now(), time.Millisecond)
	writeDone := make(chan struct{})
	go func() {
		_, _ = tc.Write([]byte("x"))
		close(writeDone)
	}()
	<-blockStarted
	time.Sleep(30 * time.Millisecond)
	if stall := tc.writeStallDuration(time.Now()); stall < 20*time.Millisecond {
		t.Fatalf("writeStallDuration = %v, want >= 20ms", stall)
	}
	close(releaseWrite)
	<-writeDone
	if stall := tc.writeStallDuration(time.Now()); stall != 0 {
		t.Fatalf("writeStallDuration after unblock = %v, want 0", stall)
	}
}

type blockingWriteConn struct {
	net.Conn
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *blockingWriteConn) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	<-c.release
	return len(p), nil
}

func (c *blockingWriteConn) Close() error { return nil }

func TestGracefulDrainReplacesActiveSlotAndPreservesInFlight(t *testing.T) {
	q := NewConnQueue(1, newQueueTestParams())
	q.skipReadyWait = true
	var freshFlags []bool
	q.newWrapperWithFresh = func(freshTLS bool) (*ConnWrapper, error) {
		freshFlags = append(freshFlags, freshTLS)
		return newQueueTestWrapper(t, 0), nil
	}
	defer q.Destroy()

	old := newQueueTestWrapper(t, 1)
	q.Add(old)

	gotOld, doneOld, err := q.GetConn()
	if err != nil {
		t.Fatal(err)
	}
	if gotOld != old {
		t.Fatalf("initial checkout got %p, want %p", gotOld, old)
	}

	replacement, rotated, err := q.rotateConn(context.Background(), old, rotateReasonDegraded, true)
	if err != nil || !rotated {
		t.Fatalf("rotateConn = (%v, %v, %v), want rotated", replacement, rotated, err)
	}
	if len(freshFlags) != 1 || !freshFlags[0] {
		t.Fatalf("freshTLS flags = %v, want [true]", freshFlags)
	}
	if old.getState() == connectivity.Shutdown {
		t.Fatal("old wrapper closed immediately while an in-flight stream was still active")
	}
	if got := q.GetDrainingCount(); got != 1 {
		t.Fatalf("draining count = %d, want 1", got)
	}

	// New checkouts must route exclusively to the replacement wrapper.
	gotNew, doneNew, err := q.GetConn()
	if err != nil {
		t.Fatal(err)
	}
	if gotNew != replacement {
		t.Fatalf("new checkout routed to %p, want replacement %p", gotNew, replacement)
	}
	if err := doneNew(); err != nil {
		t.Fatal(err)
	}

	// Releasing the last in-flight stream on old must close it asynchronously.
	if err := doneOld(); err != nil {
		t.Fatal(err)
	}
	waitCondition(t, 2*time.Second, "old draining wrapper closed", func() bool {
		return old.getState() == connectivity.Shutdown && q.GetDrainingCount() == 0
	})
}

func TestGracefulDrainRaceStress(t *testing.T) {
	q := NewConnQueue(2, newQueueTestParams())
	q.skipReadyWait = true
	var created []*ConnWrapper
	var createdMu sync.Mutex
	q.newWrapperWithFresh = func(bool) (*ConnWrapper, error) {
		w := newQueueTestWrapper(t, 0)
		createdMu.Lock()
		created = append(created, w)
		createdMu.Unlock()
		return w, nil
	}
	defer q.Destroy()

	for range 2 {
		w := newQueueTestWrapper(t, 0)
		created = append(created, w)
		q.Add(w)
	}

	const workers = 48
	const iters = 40
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for range iters {
				_, done, err := q.GetConn()
				if err != nil {
					t.Errorf("GetConn: %v", err)
					return
				}
				runtime.Gosched()
				if err := done(); err != nil {
					t.Errorf("done: %v", err)
					return
				}
			}
		})
	}

	// Concurrently rotate active slots while checkouts and releases churn.
	wg.Go(func() {
		for range 12 {
			q.mu.RLock()
			var target *ConnWrapper
			if len(q.Conn) > 0 {
				target = q.Conn[0]
			}
			q.mu.RUnlock()
			if target != nil {
				_, _, _ = q.rotateConn(context.Background(), target, rotateReasonDegraded, true)
			}
			time.Sleep(time.Millisecond)
		}
	})

	wg.Wait()

	waitCondition(t, 3*time.Second, "all draining wrappers closed", func() bool {
		return q.GetDrainingCount() == 0
	})

	// Every wrapper that is no longer in q.Conn must be ShutDown.
	q.mu.RLock()
	active := make(map[*ConnWrapper]bool, len(q.Conn))
	for _, w := range q.Conn {
		active[w] = true
	}
	q.mu.RUnlock()

	createdMu.Lock()
	defer createdMu.Unlock()
	for _, w := range created {
		if !active[w] && w.getState() != connectivity.Shutdown {
			t.Fatalf("retired wrapper %d stayed in state %s instead of Shutdown", w.ID, w.getState())
		}
	}
}

func TestRotateAbortsWhenReplacementNotReady(t *testing.T) {
	q := NewConnQueue(1, newQueueTestParams())
	q.readyWaitTimeout = 40 * time.Millisecond
	// Do NOT set skipReadyWait: newQueueTestWrapper never reaches READY.
	defer q.Destroy()

	old := newQueueTestWrapper(t, 1)
	q.Add(old)

	_, rotated, err := q.rotateConn(context.Background(), old, rotateReasonDegraded, true)
	if err == nil || rotated {
		t.Fatalf("expected failed rotation when replacement never becomes ready, got rotated=%v err=%v", rotated, err)
	}
	if old.draining.Load() || old.getState() == connectivity.Shutdown {
		t.Fatal("failed rotation harmed existing active wrapper")
	}
	if q.Conn[0] != old {
		t.Fatal("existing wrapper was unexpectedly replaced")
	}
}

func TestDefaultPolicyDrainsPassively(t *testing.T) {
	if got := DefaultPoolPolicy().DrainTimeout; got != 0 {
		t.Fatalf("DefaultPoolPolicy().DrainTimeout = %v, want 0 (passive drain)", got)
	}

	params := newQueueTestParams()
	params.Policy = PoolPolicy{
		DisableDegradationDetection: true,
	}
	q := NewConnQueue(1, params)
	q.skipReadyWait = true
	q.newWrapperWithFresh = func(bool) (*ConnWrapper, error) {
		return newQueueTestWrapper(t, 0), nil
	}
	defer q.Destroy()

	old := newQueueTestWrapper(t, 1)
	q.Add(old)
	_, doneOld, err := q.GetConn()
	if err != nil {
		t.Fatal(err)
	}

	if _, rotated, err := q.rotateConn(context.Background(), old, rotateReasonDegraded, true); err != nil || !rotated {
		t.Fatalf("rotateConn failed: rotated=%v err=%v", rotated, err)
	}
	q.mu.RLock()
	timer, present := q.draining[old]
	q.mu.RUnlock()
	if !present {
		t.Fatal("expected old wrapper in draining map")
	}
	if timer != nil {
		t.Fatal("expected nil forced-close timer under default passive drain policy")
	}
	if old.getState() == connectivity.Shutdown {
		t.Fatal("old wrapper closed while stream still active")
	}

	if err := doneOld(); err != nil {
		t.Fatal(err)
	}
	waitCondition(t, 2*time.Second, "passive drain close after Done", func() bool {
		return old.getState() == connectivity.Shutdown && q.GetDrainingCount() == 0
	})
}

func TestDrainTimeoutForceClosesStalledWrapper(t *testing.T) {
	params := newQueueTestParams()
	params.Policy = PoolPolicy{
		DisableDegradationDetection: true,
		DrainTimeout:                40 * time.Millisecond,
	}
	q := NewConnQueue(1, params)
	q.skipReadyWait = true
	q.newWrapperWithFresh = func(bool) (*ConnWrapper, error) {
		return newQueueTestWrapper(t, 0), nil
	}
	defer q.Destroy()

	old := newQueueTestWrapper(t, 1)
	q.Add(old)
	_, doneOld, err := q.GetConn()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = doneOld() }()

	if _, rotated, err := q.rotateConn(context.Background(), old, rotateReasonDegraded, true); err != nil || !rotated {
		t.Fatalf("rotateConn failed: rotated=%v err=%v", rotated, err)
	}
	waitCondition(t, 2*time.Second, "drain timeout forced close", func() bool {
		return old.getState() == connectivity.Shutdown && q.GetDrainingCount() == 0
	})
}

func TestDestroyStopsHealthMonitorAndDrainingWrappers(t *testing.T) {
	baseline := runtime.NumGoroutine()
	params := newQueueTestParams()
	params.Policy = PoolPolicy{
		CheckInterval: 10 * time.Millisecond,
		DrainTimeout:  time.Minute,
	}
	q := NewConnQueue(2, params)
	q.skipReadyWait = true
	if err := q.Init(); err != nil {
		t.Fatal(err)
	}
	// Hold one reservation and rotate so a draining wrapper + timer exist at Destroy.
	w, done, err := q.GetConn()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = done() }()
	if _, _, err := q.rotateConn(context.Background(), w, rotateReasonDegraded, true); err != nil {
		t.Fatal(err)
	}
	q.Destroy()

	if w.getState() != connectivity.Shutdown {
		t.Fatalf("draining wrapper state after Destroy = %s, want Shutdown", w.getState())
	}
	waitCondition(t, 3*time.Second, "goroutines returned to baseline", func() bool {
		return runtime.NumGoroutine() <= baseline+1
	})
}

// startReadyTestServer starts a tiny loopback TCP+gRPC server so wrappers in
// health unit tests transition to real connectivity.Ready quickly.
func startReadyTestServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = ln.Close()
	})
	return ln.Addr().String()
}

func newReadyTestParams(addr string, policy PoolPolicy) *Params {
	p := NewParams(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	p.Policy = policy
	return p
}

func TestHealthDetectorHysteresisAndPerFlowRotation(t *testing.T) {
	addr := startReadyTestServer(t)
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	policy := PoolPolicy{
		CheckInterval:        5 * time.Second,
		MinEvalAge:           15 * time.Second,
		RetransRateThreshold: 0.05,
		StrikeLimit:          3,
		SlotCooldown:         60 * time.Second,
	}
	q := NewConnQueue(2, newReadyTestParams(addr, policy))
	q.nowFn = func() time.Time { return now }

	var freshCalls []bool
	q.newWrapperWithFresh = func(fresh bool) (*ConnWrapper, error) {
		freshCalls = append(freshCalls, fresh)
		w, err := newConnWrapper(q.Params, fresh)
		if err != nil {
			return nil, err
		}
		w.Connect()
		return w, nil
	}

	var snapsMu sync.Mutex
	snaps := make(map[*ConnWrapper]tcpSnapshot)
	q.snapshotFn = func(w *ConnWrapper) tcpSnapshot {
		snapsMu.Lock()
		defer snapsMu.Unlock()
		return snaps[w]
	}

	// Manually add 2 ready wrappers without starting the background ticker loop
	// so we drive evaluateOnce deterministically.
	w1, err := q.Dial()
	if err != nil {
		t.Fatal(err)
	}
	w2, err := q.Dial()
	if err != nil {
		t.Fatal(err)
	}
	q.Add(w1)
	q.Add(w2)
	defer q.Destroy()

	waitCondition(t, 5*time.Second, "both wrappers READY", func() bool {
		return w1.getState() == connectivity.Ready && w2.getState() == connectivity.Ready
	})

	mon := newHealthMonitor(q, policy)
	setSnap := func(w *ConnWrapper, s tcpSnapshot) {
		snapsMu.Lock()
		snaps[w] = s
		snapsMu.Unlock()
	}

	// Tick 0: both healthy, establish baseline & previous counters.
	setSnap(w1, tcpSnapshot{
		Connected: true, Gen: 1, Age: 30 * time.Second, DialRTT: 20 * time.Millisecond,
		BytesTx: 10000, BytesRx: 10000,
		Socket: tcpSocketInfo{Supported: true, RTT: 20 * time.Millisecond, SegsOut: 100, TotalRetrans: 0},
	})
	setSnap(w2, tcpSnapshot{
		Connected: true, Gen: 1, Age: 30 * time.Second, DialRTT: 20 * time.Millisecond,
		BytesTx: 10000, BytesRx: 10000,
		Socket: tcpSocketInfo{Supported: true, RTT: 20 * time.Millisecond, SegsOut: 100, TotalRetrans: 0},
	})
	mon.evaluateOnce(context.Background())

	// Tick 1: single transient retrans spike on w1 (10% = 10/100) -> 1 strike, NO rotation.
	now = now.Add(5 * time.Second)
	setSnap(w1, tcpSnapshot{
		Connected: true, Gen: 1, Age: 35 * time.Second, DialRTT: 20 * time.Millisecond,
		BytesTx: 20000, BytesRx: 20000,
		Socket: tcpSocketInfo{Supported: true, RTT: 25 * time.Millisecond, SegsOut: 200, TotalRetrans: 10},
	})
	setSnap(w2, tcpSnapshot{
		Connected: true, Gen: 1, Age: 35 * time.Second, DialRTT: 20 * time.Millisecond,
		BytesTx: 20000, BytesRx: 20000,
		Socket: tcpSocketInfo{Supported: true, RTT: 20 * time.Millisecond, SegsOut: 200, TotalRetrans: 0},
	})
	mon.evaluateOnce(context.Background())
	if q.Conn[0] != w1 || q.Conn[1] != w2 {
		t.Fatal("single transient spike prematurely rotated connection")
	}

	// Tick 2: healthy recovery on w1 resets strike counter.
	now = now.Add(5 * time.Second)
	setSnap(w1, tcpSnapshot{
		Connected: true, Gen: 1, Age: 40 * time.Second, DialRTT: 20 * time.Millisecond,
		BytesTx: 30000, BytesRx: 30000,
		Socket: tcpSocketInfo{Supported: true, RTT: 20 * time.Millisecond, SegsOut: 300, TotalRetrans: 10},
	})
	setSnap(w2, tcpSnapshot{
		Connected: true, Gen: 1, Age: 40 * time.Second, DialRTT: 20 * time.Millisecond,
		BytesTx: 30000, BytesRx: 30000,
		Socket: tcpSocketInfo{Supported: true, RTT: 20 * time.Millisecond, SegsOut: 300, TotalRetrans: 0},
	})
	mon.evaluateOnce(context.Background())
	if w1.degradedStrikes.Load() != 0 {
		t.Fatalf("healthy tick did not reset strikes: got %d", w1.degradedStrikes.Load())
	}

	// Ticks 3, 4, 5: sustained 8% packet loss on w1 while w2 stays clean -> must rotate w1 ONLY on strike 3.
	segs := uint64(300)
	retrans := uint64(10)
	for strike := 1; strike <= 3; strike++ {
		now = now.Add(5 * time.Second)
		segs += 100
		retrans += 8
		setSnap(w1, tcpSnapshot{
			Connected: true, Gen: 1, Age: time.Duration(40+strike*5) * time.Second, DialRTT: 20 * time.Millisecond,
			BytesTx: segs * 100, BytesRx: segs * 100,
			Socket: tcpSocketInfo{Supported: true, RTT: 30 * time.Millisecond, SegsOut: segs, TotalRetrans: retrans},
		})
		setSnap(w2, tcpSnapshot{
			Connected: true, Gen: 1, Age: time.Duration(40+strike*5) * time.Second, DialRTT: 20 * time.Millisecond,
			BytesTx: segs * 100, BytesRx: segs * 100,
			Socket: tcpSocketInfo{Supported: true, RTT: 20 * time.Millisecond, SegsOut: segs, TotalRetrans: 0},
		})
		mon.evaluateOnce(context.Background())
		if strike < 3 && q.Conn[0] != w1 {
			t.Fatalf("rotated too early on strike %d", strike)
		}
	}

	if q.Conn[0] == w1 {
		t.Fatal("w1 was not rotated after 3 consecutive degradation strikes")
	}
	if q.Conn[1] != w2 {
		t.Fatal("healthy peer w2 was unexpectedly rotated")
	}
	if len(freshCalls) == 0 || !freshCalls[len(freshCalls)-1] {
		t.Fatalf("expected degradation replacement to request freshTLS=true, got %v", freshCalls)
	}
}

func TestHealthDetectorCanaryBackoffWhenAllDegraded(t *testing.T) {
	addr := startReadyTestServer(t)
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	policy := PoolPolicy{
		CheckInterval:        5 * time.Second,
		MinEvalAge:           10 * time.Second,
		RTTInflationFactor:   3.0,
		RTTInflationMinDelta: 150 * time.Millisecond,
		StrikeLimit:          2,
		SlotCooldown:         10 * time.Second,
		CanaryCooldownBase:   30 * time.Second,
		CanaryCooldownMax:    2 * time.Minute,
	}
	q := NewConnQueue(2, newReadyTestParams(addr, policy))
	q.nowFn = func() time.Time { return now }

	var rotations atomic.Int32
	q.newWrapperWithFresh = func(fresh bool) (*ConnWrapper, error) {
		if fresh {
			rotations.Add(1)
		}
		w, err := newConnWrapper(q.Params, fresh)
		if err != nil {
			return nil, err
		}
		w.Connect()
		return w, nil
	}

	var degradedAll atomic.Bool
	var tickCounter atomic.Uint64
	q.snapshotFn = func(w *ConnWrapper) tcpSnapshot {
		step := tickCounter.Load()
		rtt := 20 * time.Millisecond
		if degradedAll.Load() {
			rtt = 350 * time.Millisecond
		}
		return tcpSnapshot{
			Connected: true, Gen: 1, Age: 30 * time.Second, DialRTT: 20 * time.Millisecond,
			BytesTx: 50000 + step*10000, BytesRx: 50000 + step*10000,
			HeaderRTT: rtt, HeaderRTTSamples: 5 + step,
			Socket: tcpSocketInfo{Supported: true, RTT: rtt, SegsOut: 200 + step*20},
		}
	}

	w1, _ := q.Dial()
	w2, _ := q.Dial()
	q.Add(w1)
	q.Add(w2)
	defer q.Destroy()

	waitCondition(t, 5*time.Second, "both wrappers READY", func() bool {
		return w1.getState() == connectivity.Ready && w2.getState() == connectivity.Ready
	})

	mon := newHealthMonitor(q, policy)
	// Establish healthy 20ms baseline.
	tickCounter.Add(1)
	mon.evaluateOnce(context.Background())

	// Degrade ALL flows (including any newly dialed canary) to 350ms.
	degradedAll.Store(true)
	for range 2 {
		now = now.Add(5 * time.Second)
		tickCounter.Add(1)
		mon.evaluateOnce(context.Background())
	}
	if got := rotations.Load(); got != 1 {
		t.Fatalf("rotations = %d after whole-pool degradation, want exactly 1 canary", got)
	}

	// Advance through canary evaluation window: canary is also 350ms -> must fail
	// and engage 30s cooldown so NO second rotation happens.
	for range 4 {
		now = now.Add(5 * time.Second)
		tickCounter.Add(1)
		mon.evaluateOnce(context.Background())
	}
	if got := rotations.Load(); got != 1 {
		t.Fatalf("rotations = %d during canary failure & cooldown, want 1", got)
	}
	if mon.canaryCooldownUntil.Before(now) {
		t.Fatalf("expected active canary cooldown after failed canary, got %v vs now %v", mon.canaryCooldownUntil, now)
	}
}

func TestHealthDetectorProactiveAgeAndBytesRotation(t *testing.T) {
	addr := startReadyTestServer(t)
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	policy := PoolPolicy{
		DisableDegradationDetection: true,
		MaxConnAge:                  10 * time.Minute,
		MaxConnBytes:                1024 * 1024,
	}
	q := NewConnQueue(2, newReadyTestParams(addr, policy))
	q.nowFn = func() time.Time { return now }

	w1, _ := q.Dial()
	w2, _ := q.Dial()
	q.Add(w1)
	q.Add(w2)
	defer q.Destroy()

	waitCondition(t, 5*time.Second, "both wrappers READY", func() bool {
		return w1.getState() == connectivity.Ready && w2.getState() == connectivity.Ready
	})

	var snapsMu sync.Mutex
	snaps := map[*ConnWrapper]tcpSnapshot{
		w1: {Connected: true, Gen: 1, Age: 20 * time.Minute, BytesTx: 100}, // exceeds maxAge even with +20% jitter
		w2: {Connected: true, Gen: 1, Age: 1 * time.Minute, BytesTx: 2 * 1024 * 1024},
	}
	q.snapshotFn = func(w *ConnWrapper) tcpSnapshot {
		snapsMu.Lock()
		defer snapsMu.Unlock()
		return snaps[w]
	}

	mon := newHealthMonitor(q, policy)
	// First tick rotates at most one wrapper (staggered): w1 by age.
	mon.evaluateOnce(context.Background())
	if q.Conn[0] == w1 {
		t.Fatal("w1 was not proactively rotated after exceeding maxAge")
	}
	if q.Conn[1] != w2 {
		t.Fatal("proactive rotations were not staggered to one per tick")
	}

	// Second tick rotates w2 by bytes.
	mon.evaluateOnce(context.Background())
	if q.Conn[1] == w2 {
		t.Fatal("w2 was not proactively rotated after exceeding maxBytes")
	}
}

func TestAdmitTimeoutOnDegradedWrapperDoesNotPoisonServer(t *testing.T) {
	resetEarlyAdmitLegacy()
	oldTimeout := earlyAdmitProbeNanos.Swap(int64(25 * time.Millisecond))
	t.Cleanup(func() {
		earlyAdmitProbeNanos.Store(oldTimeout)
		resetEarlyAdmitLegacy()
	})

	// Build a Client whose Proxy stream blocks Header() until canceled, and mark
	// its wrapper as degraded.
	w := &ConnWrapper{ID: 1}
	w.degradedStrikes.Store(2)

	c := &Client{
		ProxyClient: &blockingHeaderProxyClient{},
		DoneFunc:    func() error { return nil },
		wrapper:     w,
	}
	if _, err := c.Admit(context.Background()); !errors.Is(err, ErrEarlyAdmitUnavailable) {
		t.Fatalf("Admit error = %v, want ErrEarlyAdmitUnavailable", err)
	}
	if got := earlyAdmitLegacyUntil.Load(); got != 0 {
		t.Fatalf("degraded wrapper timeout poisoned server-wide earlyAdmitLegacyUntil = %d, want 0", got)
	}
}

type blockingHeaderProxyClient struct {
	proto.ProxyClient
}

func (b *blockingHeaderProxyClient) Proxy(ctx context.Context, _ ...grpc.CallOption) (proto.Proxy_ProxyClient, error) {
	return &blockingHeaderStream{ctx: ctx}, nil
}

type blockingHeaderStream struct {
	proto.Proxy_ProxyClient
	ctx context.Context
}

func (s *blockingHeaderStream) Header() (metadata.MD, error) {
	<-s.ctx.Done()
	return nil, s.ctx.Err()
}

func (s *blockingHeaderStream) Recv() (*proto.ProxyDST, error) {
	return nil, s.ctx.Err()
}

func waitCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("condition %q never satisfied within %s", desc, timeout)
}

func TestObserveAdmissionHeaderIgnoresLegacyHeaders(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	tracker := newConnTracker()
	tracker.nowFn = func() time.Time { return now }
	tracker.gen.Store(1)
	tracker.headerRTTGen.Store(1)

	// Legacy server headers without x-spaceship-admitted must be ignored.
	tracker.observeAdmissionHeader(1, metadata.MD{"content-type": {"application/grpc"}}, 900*time.Millisecond)
	if got := tracker.headerRTTSamples.Load(); got != 0 {
		t.Fatalf("legacy header without x-spaceship-admitted recorded %d samples, want 0", got)
	}

	// Modern server admission header must be recorded.
	tracker.observeAdmissionHeader(1, metadata.MD{"x-spaceship-admitted": {"1"}}, 900*time.Millisecond)
	if got := tracker.headerRTTSamples.Load(); got != 1 {
		t.Fatalf("admitted header recorded %d samples, want 1", got)
	}
	if got := time.Duration(tracker.headerRTTNs.Load()); got != 900*time.Millisecond {
		t.Fatalf("recorded header RTT = %v, want 900ms", got)
	}
}

func TestHealthDetectorIgnoresStaleHeaderRTTAndDrainingUnacked(t *testing.T) {
	addr := startReadyTestServer(t)
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	policy := PoolPolicy{
		CheckInterval:        5 * time.Second,
		MinEvalAge:           10 * time.Second,
		RTTInflationFactor:   3.0,
		RTTInflationMinDelta: 150 * time.Millisecond,
		StrikeLimit:          2,
	}
	q := NewConnQueue(2, newReadyTestParams(addr, policy))
	q.nowFn = func() time.Time { return now }

	w1, _ := q.Dial()
	w2, _ := q.Dial()
	q.Add(w1)
	q.Add(w2)
	defer q.Destroy()
	waitCondition(t, 5*time.Second, "both READY", func() bool {
		return w1.getState() == connectivity.Ready && w2.getState() == connectivity.Ready
	})

	var snapsMu sync.Mutex
	snaps := map[*ConnWrapper]tcpSnapshot{
		w1: {
			Connected: true, Gen: 1, Age: 30 * time.Second, DialRTT: 20 * time.Millisecond,
			BytesTx: 10000, BytesRx: 10000, HeaderRTT: 500 * time.Millisecond, HeaderRTTSamples: 1,
			Socket: tcpSocketInfo{Supported: true, RTT: 20 * time.Millisecond, SegsOut: 100, Unacked: 100000},
		},
		w2: {
			Connected: true, Gen: 1, Age: 30 * time.Second, DialRTT: 20 * time.Millisecond,
			BytesTx: 10000, BytesRx: 10000,
			Socket: tcpSocketInfo{Supported: true, RTT: 20 * time.Millisecond, SegsOut: 100},
		},
	}
	q.snapshotFn = func(w *ConnWrapper) tcpSnapshot {
		snapsMu.Lock()
		defer snapsMu.Unlock()
		return snaps[w]
	}

	mon := newHealthMonitor(q, policy)
	// Tick 0: baseline established.
	mon.evaluateOnce(context.Background())

	// Ticks 1..4: w1 has a STALE 500ms HeaderRTT from 2 minutes ago (no new
	// HeaderRTTSamples), live kernel Socket.RTT is 20ms, and Unacked is steadily
	// draining downward -> must NOT accumulate strikes or rotate!
	staleHeaderTime := now.Add(-2 * time.Minute)
	for step := uint64(1); step <= 4; step++ {
		now = now.Add(5 * time.Second)
		snapsMu.Lock()
		snaps[w1] = tcpSnapshot{
			Connected: true, Gen: 1, Age: time.Duration(30+step*5) * time.Second, DialRTT: 20 * time.Millisecond,
			BytesTx: 10000 + step*4096, BytesRx: 10000,
			HeaderRTT: 500 * time.Millisecond, HeaderRTTSamples: 1, HeaderRTTAt: staleHeaderTime,
			Socket: tcpSocketInfo{Supported: true, RTT: 20 * time.Millisecond, SegsOut: 100 + step*5, Unacked: 100000 - step*20000},
		}
		snapsMu.Unlock()
		mon.evaluateOnce(context.Background())
	}

	if q.Conn[0] != w1 {
		t.Fatal("stale HeaderRTT or draining Unacked queue falsely rotated healthy connection")
	}
	if got := w1.degradedStrikes.Load(); got != 0 {
		t.Fatalf("healthy connection accumulated %d strikes, want 0", got)
	}
}

func TestHealthDetectorSingleHeaderRTTSpikeDoesNotRotate(t *testing.T) {
	addr := startReadyTestServer(t)
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	policy := PoolPolicy{
		CheckInterval:        5 * time.Second,
		MinEvalAge:           15 * time.Second,
		RTTInflationFactor:   3.0,
		RTTInflationMinDelta: 150 * time.Millisecond,
		StrikeLimit:          3,
	}
	q := NewConnQueue(2, newReadyTestParams(addr, policy))
	q.nowFn = func() time.Time { return now }

	w1, _ := q.Dial()
	w2, _ := q.Dial()
	q.Add(w1)
	q.Add(w2)
	defer q.Destroy()
	waitCondition(t, 5*time.Second, "both READY", func() bool {
		return w1.getState() == connectivity.Ready && w2.getState() == connectivity.Ready
	})

	var snapsMu sync.Mutex
	snaps := map[*ConnWrapper]tcpSnapshot{
		w1: {
			Connected: true, Gen: 1, Age: 30 * time.Second, DialRTT: 140 * time.Millisecond,
			BytesTx: 10000, BytesRx: 10000, HeaderRTT: 140 * time.Millisecond, HeaderRTTSamples: 1, HeaderRTTAt: now,
			Socket: tcpSocketInfo{Supported: true, RTT: 140 * time.Millisecond, SegsOut: 100},
		},
		w2: {
			Connected: true, Gen: 1, Age: 30 * time.Second, DialRTT: 140 * time.Millisecond,
			BytesTx: 10000, BytesRx: 10000,
			Socket: tcpSocketInfo{Supported: true, RTT: 140 * time.Millisecond, SegsOut: 100},
		},
	}
	q.snapshotFn = func(w *ConnWrapper) tcpSnapshot {
		snapsMu.Lock()
		defer snapsMu.Unlock()
		return snaps[w]
	}

	mon := newHealthMonitor(q, policy)
	mon.evaluateOnce(context.Background())

	// Tick 1: one transient 1.2s HeaderRTT sample arrives on w1 -> 1 strike.
	now = now.Add(5 * time.Second)
	spikeAt := now
	snapsMu.Lock()
	snaps[w1] = tcpSnapshot{
		Connected: true, Gen: 1, Age: 35 * time.Second, DialRTT: 140 * time.Millisecond,
		BytesTx: 20000, BytesRx: 20000, HeaderRTT: 1200 * time.Millisecond, HeaderRTTSamples: 2, HeaderRTTAt: spikeAt,
		Socket: tcpSocketInfo{Supported: true, RTT: 145 * time.Millisecond, SegsOut: 120},
	}
	snaps[w2] = tcpSnapshot{
		Connected: true, Gen: 1, Age: 35 * time.Second, DialRTT: 140 * time.Millisecond,
		BytesTx: 20000, BytesRx: 20000,
		Socket: tcpSocketInfo{Supported: true, RTT: 140 * time.Millisecond, SegsOut: 120},
	}
	snapsMu.Unlock()
	mon.evaluateOnce(context.Background())
	if got := w1.degradedStrikes.Load(); got != 1 {
		t.Fatalf("strikes after single spike = %d, want 1", got)
	}

	// Ticks 2..4: no new HeaderRTT sample arrives (HeaderRTTSamples stays 2,
	// HeaderRTTAt is still only 5-15s old), while live Socket.RTT is healthy
	// and data keeps flowing. Must NOT accumulate extra strikes or rotate w1.
	for step := uint64(2); step <= 4; step++ {
		now = now.Add(5 * time.Second)
		snapsMu.Lock()
		snaps[w1] = tcpSnapshot{
			Connected: true, Gen: 1, Age: time.Duration(30+step*5) * time.Second, DialRTT: 140 * time.Millisecond,
			BytesTx: 20000 + step*4096, BytesRx: 20000 + step*4096,
			HeaderRTT: 1200 * time.Millisecond, HeaderRTTSamples: 2, HeaderRTTAt: spikeAt,
			Socket: tcpSocketInfo{Supported: true, RTT: 145 * time.Millisecond, SegsOut: 120 + step*10},
		}
		snaps[w2] = tcpSnapshot{
			Connected: true, Gen: 1, Age: time.Duration(30+step*5) * time.Second, DialRTT: 140 * time.Millisecond,
			BytesTx: 20000 + step*4096, BytesRx: 20000 + step*4096,
			Socket: tcpSocketInfo{Supported: true, RTT: 140 * time.Millisecond, SegsOut: 120 + step*10},
		}
		snapsMu.Unlock()
		mon.evaluateOnce(context.Background())
	}

	if q.Conn[0] != w1 {
		t.Fatal("single transient HeaderRTT spike falsely rotated healthy connection")
	}
	if got := w1.degradedStrikes.Load(); got != 1 {
		t.Fatalf("strikes after single spike without new samples = %d, want 1", got)
	}

	// Once freshWindow (20s) expires without further slow samples, strikes decay to 0.
	now = now.Add(10 * time.Second)
	snapsMu.Lock()
	snaps[w1] = tcpSnapshot{
		Connected: true, Gen: 1, Age: 60 * time.Second, DialRTT: 140 * time.Millisecond,
		BytesTx: 50000, BytesRx: 50000,
		HeaderRTT: 1200 * time.Millisecond, HeaderRTTSamples: 2, HeaderRTTAt: spikeAt,
		Socket: tcpSocketInfo{Supported: true, RTT: 145 * time.Millisecond, SegsOut: 180},
	}
	snapsMu.Unlock()
	mon.evaluateOnce(context.Background())
	if got := w1.degradedStrikes.Load(); got != 0 {
		t.Fatalf("strikes did not decay back to 0 after freshWindow: got %d", got)
	}
}

func TestHealthDetectorIdlePeerDoesNotBypassCanary(t *testing.T) {
	addr := startReadyTestServer(t)
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	policy := PoolPolicy{
		CheckInterval:        5 * time.Second,
		MinEvalAge:           15 * time.Second,
		RTTInflationFactor:   3.0,
		RTTInflationMinDelta: 150 * time.Millisecond,
		StrikeLimit:          2,
		SlotCooldown:         60 * time.Second,
		CanaryCooldownBase:   30 * time.Second,
		CanaryCooldownMax:    2 * time.Minute,
	}
	q := NewConnQueue(2, newReadyTestParams(addr, policy))
	q.nowFn = func() time.Time { return now }

	w1, _ := q.Dial()
	w2, _ := q.Dial()
	q.Add(w1)
	q.Add(w2)
	defer q.Destroy()
	waitCondition(t, 5*time.Second, "both READY", func() bool {
		return w1.getState() == connectivity.Ready && w2.getState() == connectivity.Ready
	})

	var snapsMu sync.Mutex
	snaps := map[*ConnWrapper]tcpSnapshot{
		w1: {
			Connected: true, Gen: 1, Age: 30 * time.Second, DialRTT: 100 * time.Millisecond,
			BytesTx: 50000, BytesRx: 50000,
			Socket: tcpSocketInfo{Supported: true, RTT: 100 * time.Millisecond, SegsOut: 200},
		},
		w2: {
			Connected: true, Gen: 1, Age: 30 * time.Second, DialRTT: 100 * time.Millisecond,
			BytesTx: 50000, BytesRx: 50000,
			Socket: tcpSocketInfo{Supported: true, RTT: 100 * time.Millisecond, SegsOut: 200},
		},
	}
	q.snapshotFn = func(w *ConnWrapper) tcpSnapshot {
		snapsMu.Lock()
		defer snapsMu.Unlock()
		return snaps[w]
	}

	mon := newHealthMonitor(q, policy)
	// Tick 0 & 1: both peers carry healthy traffic so w2 satisfies hasProvenTraffic.
	mon.evaluateOnce(context.Background())
	now = now.Add(5 * time.Second)
	snapsMu.Lock()
	snaps[w1] = tcpSnapshot{
		Connected: true, Gen: 1, Age: 35 * time.Second, DialRTT: 100 * time.Millisecond,
		BytesTx: 60000, BytesRx: 60000,
		Socket: tcpSocketInfo{Supported: true, RTT: 100 * time.Millisecond, SegsOut: 220},
	}
	snaps[w2] = tcpSnapshot{
		Connected: true, Gen: 1, Age: 35 * time.Second, DialRTT: 100 * time.Millisecond,
		BytesTx: 60000, BytesRx: 60000,
		Socket: tcpSocketInfo{Supported: true, RTT: 100 * time.Millisecond, SegsOut: 220},
	}
	snapsMu.Unlock()
	mon.evaluateOnce(context.Background())

	// Advance 30s with w2 completely idle (no byte/seg deltas) while w1 sees
	// sustained 900ms RTT across 2 ticks. Because w2 has been idle beyond
	// peerFreshWindow, w1 must rotate as a CANARY rather than bypassing canary.
	now = now.Add(30 * time.Second)
	for step := uint64(1); step <= 2; step++ {
		now = now.Add(5 * time.Second)
		snapsMu.Lock()
		snaps[w1] = tcpSnapshot{
			Connected: true, Gen: 1, Age: time.Duration(65+step*5) * time.Second, DialRTT: 100 * time.Millisecond,
			BytesTx: 60000 + step*10000, BytesRx: 60000 + step*10000,
			Socket: tcpSocketInfo{Supported: true, RTT: 900 * time.Millisecond, SegsOut: 220 + step*20},
		}
		snaps[w2] = tcpSnapshot{
			Connected: true, Gen: 1, Age: time.Duration(65+step*5) * time.Second, DialRTT: 100 * time.Millisecond,
			BytesTx: 60000, BytesRx: 60000, // idle
			Socket: tcpSocketInfo{Supported: true, RTT: 100 * time.Millisecond, SegsOut: 220},
		}
		snapsMu.Unlock()
		mon.evaluateOnce(context.Background())
	}

	if q.Conn[0] == w1 {
		t.Fatal("degraded w1 was not rotated")
	}
	if mon.canaryWrapper == nil {
		t.Fatal("idle peer w2 falsely counted as healthy peer and bypassed canary verification")
	}
}
