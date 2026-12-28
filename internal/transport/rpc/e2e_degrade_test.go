package rpc_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/server"
	serverconfig "github.com/SuzukiHonoka/spaceship/v2/pkg/config/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// ispFaultRelay sits between the spaceship client and server and simulates
// per-5-tuple ISP QoS / stateful DPI degradation behaviors (latency inflation,
// write pauses / stalls, volume-triggered throttling, or whole-path congestion)
// while keeping connections alive so baseline HTTP/2 keepalive still succeeds.
type ispFaultRelay struct {
	listener net.Listener
	server   string

	mu          sync.Mutex
	conns       []*ispRelayedConn
	closed      bool
	defaultRule ispFaultRule

	// Optional stateful DPI rule: once any single 5-tuple relays more than
	// volumeLimit bytes, automatically apply volumeDelay to that 5-tuple.
	volumeLimit atomic.Int64
	volumeDelay atomic.Int64 // nanoseconds
}

type ispFaultRule struct {
	delayNs atomic.Int64
	paused  atomic.Bool
	unpause chan struct{} // closed and replaced on resume
}

type ispRelayedConn struct {
	id       int
	client   net.Conn
	upstream net.Conn
	bytes    atomic.Int64
	rule     ispFaultRule
	pauseMu  sync.Mutex
}

func startISPFaultRelay(t testing.TB, serverAddr string) *ispFaultRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &ispFaultRelay{
		listener: ln,
		server:   serverAddr,
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		r.mu.Lock()
		r.closed = true
		conns := append([]*ispRelayedConn(nil), r.conns...)
		r.mu.Unlock()
		_ = ln.Close()
		for _, c := range conns {
			c.resume()
			_ = c.client.Close()
			_ = c.upstream.Close()
		}
		wg.Wait()
	})

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", serverAddr)
			if err != nil {
				_ = c.Close()
				continue
			}
			rc := &ispRelayedConn{
				client:   c,
				upstream: up,
			}
			rc.rule.delayNs.Store(r.defaultRule.delayNs.Load())
			r.mu.Lock()
			if r.closed {
				r.mu.Unlock()
				_ = c.Close()
				_ = up.Close()
				continue
			}
			rc.id = len(r.conns)
			r.conns = append(r.conns, rc)
			r.mu.Unlock()

			wg.Go(func() {
				r.pump(rc, up, c)
				_ = up.Close()
				_ = c.Close()
			})
			wg.Go(func() {
				r.pump(rc, c, up)
				_ = c.Close()
				_ = up.Close()
			})
		}
	}()
	return r
}

func (r *ispFaultRelay) addr() string { return r.listener.Addr().String() }

func (r *ispFaultRelay) connCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.conns)
}

func (r *ispFaultRelay) busiestSince(before []int64) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	bestIdx := 0
	var bestDelta int64 = -1
	for i, c := range r.conns {
		var prev int64
		if i < len(before) {
			prev = before[i]
		}
		if d := c.bytes.Load() - prev; d > bestDelta {
			bestDelta = d
			bestIdx = i
		}
	}
	return bestIdx
}

func (r *ispFaultRelay) snapshotBytes() []int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]int64, len(r.conns))
	for i, c := range r.conns {
		out[i] = c.bytes.Load()
	}
	return out
}

func (r *ispFaultRelay) setConnDelay(idx int, delay time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if idx >= 0 && idx < len(r.conns) {
		r.conns[idx].rule.delayNs.Store(delay.Nanoseconds())
	}
}

func (r *ispFaultRelay) setAllDelay(delay time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.defaultRule.delayNs.Store(delay.Nanoseconds())
	for _, c := range r.conns {
		c.rule.delayNs.Store(delay.Nanoseconds())
	}
}

func (r *ispFaultRelay) pauseConn(idx int) {
	r.mu.Lock()
	var target *ispRelayedConn
	if idx >= 0 && idx < len(r.conns) {
		target = r.conns[idx]
	}
	r.mu.Unlock()
	if target != nil {
		target.pause()
	}
}

func (r *ispFaultRelay) resumeConn(idx int) {
	r.mu.Lock()
	var target *ispRelayedConn
	if idx >= 0 && idx < len(r.conns) {
		target = r.conns[idx]
	}
	r.mu.Unlock()
	if target != nil {
		target.resume()
	}
}

func (rc *ispRelayedConn) pause() {
	rc.pauseMu.Lock()
	defer rc.pauseMu.Unlock()
	if rc.rule.paused.Load() {
		return
	}
	rc.rule.unpause = make(chan struct{})
	rc.rule.paused.Store(true)
}

func (rc *ispRelayedConn) resume() {
	rc.pauseMu.Lock()
	defer rc.pauseMu.Unlock()
	if !rc.rule.paused.Load() {
		return
	}
	rc.rule.paused.Store(false)
	if rc.rule.unpause != nil {
		close(rc.rule.unpause)
		rc.rule.unpause = nil
	}
}

func (rc *ispRelayedConn) waitIfPaused() {
	if !rc.rule.paused.Load() {
		return
	}
	rc.pauseMu.Lock()
	ch := rc.rule.unpause
	rc.pauseMu.Unlock()
	if ch != nil {
		<-ch
	}
}

func (r *ispFaultRelay) pump(rc *ispRelayedConn, dst io.Writer, src io.Reader) {
	buf := make([]byte, 32*1024)
	for {
		rc.waitIfPaused()
		n, err := src.Read(buf)
		if n > 0 {
			total := rc.bytes.Add(int64(n))
			delay := time.Duration(rc.rule.delayNs.Load())
			if limit := r.volumeLimit.Load(); limit > 0 && total > limit {
				if vDelay := time.Duration(r.volumeDelay.Load()); vDelay > delay {
					delay = vDelay
				}
			}
			if delay > 0 {
				time.Sleep(delay)
			}
			rc.waitIfPaused()
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func setTestPoolPolicy(t testing.TB, policy client.PoolPolicy) {
	t.Helper()
	old := client.GetPoolPolicy()
	client.SetPoolPolicy(policy)
	t.Cleanup(func() { client.SetPoolPolicy(old) })
}

func startHoldEchoTarget(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func sendEchoRoundTrip(t testing.TB, echoAddr string, payload []byte) {
	t.Helper()
	c, err := client.New()
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	defer func() { _ = c.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srcR, srcW := io.Pipe()
	gotCh := make(chan []byte, 1)
	dst := &signalWriter{want: len(payload), done: gotCh}
	proxyErr := make(chan error, 1)
	go func() {
		proxyErr <- c.Proxy(ctx, echoAddr, make(chan string, 1), dst, srcR)
	}()
	if _, err := srcW.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	select {
	case got := <-gotCh:
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), len(payload))
		}
	case err := <-proxyErr:
		t.Fatalf("Proxy ended early: %v", err)
	case <-ctx.Done():
		t.Fatalf("echo timed out")
	}
	_ = srcW.Close()
	if err := <-proxyErr; err != nil {
		t.Fatalf("Proxy returned error: %v", err)
	}
}

func sendConcurrentProbes(t testing.TB, echoAddr string, count int, payload []byte) {
	t.Helper()
	var wg sync.WaitGroup
	for range count {
		wg.Go(func() {
			sendEchoRoundTrip(t, echoAddr, payload)
		})
	}
	wg.Wait()
}

// TestEndToEnd_ISPPerFlowLatencyDegradationRotatesGracefully reproduces an ISP
// shaper inflating RTT on one long-lived TCP 5-tuple while keeping HTTP/2
// keepalive alive. It verifies:
//  1. The detector spots the degraded connection via client<->server admission
//     RTT vs. the healthy peer.
//  2. The pool rotates the degraded connection onto a fresh TCP socket.
//  3. A long-lived in-flight Proxy stream already running on the degraded
//     connection completes cleanly with zero errors while draining.
//  4. Once the in-flight stream closes, the draining socket closes automatically.
func TestEndToEnd_ISPPerFlowLatencyDegradationRotatesGracefully(t *testing.T) {
	routeAllDirect(t)
	echoAddr := startHoldEchoTarget(t)
	relay := startISPFaultRelay(t, startProxyServer(t))

	setTestPoolPolicy(t, client.PoolPolicy{
		CheckInterval:        100 * time.Millisecond,
		MinEvalAge:           150 * time.Millisecond,
		RTTInflationFactor:   3.0,
		RTTInflationMinDelta: 120 * time.Millisecond,
		StrikeLimit:          2,
		SlotCooldown:         2 * time.Second,
		DrainTimeout:         10 * time.Second,
	})

	connectClientWithMux(t, relay.addr(), 2)
	waitPool(t, 5*time.Second, "became ready", allReady(2))

	// Warm both connections concurrently so each establishes a fast (~1ms) baseline RTT.
	for range 2 {
		sendConcurrentProbes(t, echoAddr, 2, []byte("warm-baseline"))
	}
	if got := relay.connCount(); got != 2 {
		t.Fatalf("initial relay connections = %d, want 2", got)
	}

	// Open a long-lived active Proxy stream on one of the two connections and
	// keep it open across the degradation + rotation window.
	beforeLong := relay.snapshotBytes()
	longClient, err := client.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = longClient.Close() }()

	longCtx, longCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer longCancel()
	longSrcR, longSrcW := io.Pipe()
	longDstR, longDstW := io.Pipe()
	longDone := make(chan error, 1)
	go func() {
		defer func() { _ = longSrcR.Close() }()
		longDone <- longClient.Proxy(longCtx, echoAddr, make(chan string, 1), longDstW, longSrcR)
	}()

	// Prove the long-lived stream is alive and identify its exact relay socket.
	msg1 := bytes.Repeat([]byte("before-isp-degradation-"), 32)
	if _, err := longSrcW.Write(msg1); err != nil {
		t.Fatal(err)
	}
	got1 := make([]byte, len(msg1))
	if _, err := io.ReadFull(longDstR, got1); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got1, msg1) {
		t.Fatalf("pre-rotation echo mismatch")
	}
	degradedIdx := relay.busiestSince(beforeLong)

	// Inject ISP latency degradation (+180ms each direction = ~360ms RTT) on
	// the exact socket hosting longClient; the other socket and any fresh
	// socket stay fast.
	relay.setConnDelay(degradedIdx, 180*time.Millisecond)

	// Drive 2 concurrent probe sessions per wave so BOTH pooled connections
	// receive fresh Proxy admissions (since longClient holds load=1 on the
	// degraded connection, single-stream probes would always pick the load=0 peer).
	deadline := time.Now().Add(8 * time.Second)
	for relay.connCount() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("degraded connection was never rotated; relay conns=%d, pool=%s",
				relay.connCount(), poolStates())
		}
		sendConcurrentProbes(t, echoAddr, 3, []byte("probe-traffic"))
		time.Sleep(80 * time.Millisecond)
	}

	// The long-lived in-flight stream must STILL be alive and able to complete
	// its transfer cleanly while hosted on the now-draining socket!
	msg2 := []byte("after-rotation-still-alive")
	if _, err := longSrcW.Write(msg2); err != nil {
		t.Fatalf("in-flight stream write failed after rotation: %v", err)
	}
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(longDstR, got2); err != nil {
		t.Fatalf("in-flight stream read failed after rotation: %v", err)
	}
	if !bytes.Equal(got2, msg2) {
		t.Fatalf("post-rotation echo = %q, want %q", got2, msg2)
	}

	// Close the in-flight stream cleanly and release its reservation.
	_ = longSrcW.Close()
	if err := <-longDone; err != nil {
		t.Fatalf("in-flight stream ended with error: %v", err)
	}
	_ = longDstR.Close()
	_ = longClient.Close()

	// Draining count must drop to 0 once the in-flight stream finishes.
	drainDeadline := time.Now().Add(3 * time.Second)
	for client.GetDrainingCount() != 0 {
		if time.Now().After(drainDeadline) {
			t.Fatalf("draining count remained %d after in-flight stream closed", client.GetDrainingCount())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestEndToEnd_ISPWriteStallTriggersRotation simulates an ISP middlebox that
// freezes/stalls a single TCP 5-tuple's send window while keeping the socket
// open (no FIN/RST). The client must detect the write stall and rotate the
// stalled connection onto a fresh TCP socket so new traffic immediately recovers.
func TestEndToEnd_ISPWriteStallTriggersRotation(t *testing.T) {
	routeAllDirect(t)
	echoAddr := startHoldEchoTarget(t)
	relay := startISPFaultRelay(t, startProxyServer(t))

	setTestPoolPolicy(t, client.PoolPolicy{
		CheckInterval:       60 * time.Millisecond,
		MinEvalAge:          50 * time.Millisecond,
		WriteStallThreshold: 200 * time.Millisecond,
		StrikeLimit:         2,
		SlotCooldown:        2 * time.Second,
		DrainTimeout:        200 * time.Millisecond,
	})

	connectClientWithMux(t, relay.addr(), 2)
	waitPool(t, 5*time.Second, "became ready", allReady(2))
	// Establish healthy traffic on both connections first.
	for range 2 {
		sendEchoRoundTrip(t, echoAddr, []byte("init"))
	}

	// Pause connection #0 in the relay so its TCP buffers fill and Write stalls.
	relay.pauseConn(0)
	defer relay.resumeConn(0)

	// Push bulk data on multiple streams so whichever lands on conn #0 fills
	// the loopback TCP send buffer and triggers WriteStall.
	stallCtx, stallCancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer stallCancel()
	var writers sync.WaitGroup
	for range 2 {
		c, err := client.New()
		if err != nil {
			t.Fatal(err)
		}
		pr, pw := io.Pipe()
		writers.Go(func() {
			defer func() {
				_ = pr.Close()
				_ = c.Close()
			}()
			_ = c.Proxy(stallCtx, echoAddr, make(chan string, 1), io.Discard, pr)
		})
		writers.Go(func() {
			defer func() { _ = pw.Close() }()
			chunk := bytes.Repeat([]byte("A"), 256*1024)
			for stallCtx.Err() == nil {
				if _, err := pw.Write(chunk); err != nil {
					return
				}
			}
		})
	}

	deadline := time.Now().Add(5 * time.Second)
	for relay.connCount() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("write-stalled connection was never rotated; relay conns=%d", relay.connCount())
		}
		time.Sleep(25 * time.Millisecond)
	}

	stallCancel()
	relay.resumeConn(0)
	writers.Wait()

	// Fresh traffic must succeed immediately through the healthy pool.
	sendEchoRoundTrip(t, echoAddr, []byte("recovered-after-stall"))
}

// TestEndToEnd_ISPVolumeShaperProactiveRotation reproduces a stateful DPI/QoS
// shaper that penalizes any TCP 5-tuple after a byte quota, verifying that
// proactive MaxConnBytes rotation transparently rotates onto fresh TCP sockets.
func TestEndToEnd_ISPVolumeShaperProactiveRotation(t *testing.T) {
	routeAllDirect(t)
	echoAddr := startHoldEchoTarget(t)
	relay := startISPFaultRelay(t, startProxyServer(t))
	// ISP degrades any single 5-tuple once it exceeds 512 KiB.
	relay.volumeLimit.Store(512 * 1024)
	relay.volumeDelay.Store((400 * time.Millisecond).Nanoseconds())

	setTestPoolPolicy(t, client.PoolPolicy{
		DisableDegradationDetection: true,
		CheckInterval:               50 * time.Millisecond,
		MaxConnBytes:                128 * 1024, // rotate proactively well before 512 KiB
	})

	connectClientWithMux(t, relay.addr(), 1)
	waitPool(t, 5*time.Second, "became ready", allReady(1))

	payload := bytes.Repeat([]byte("V"), 96*1024)
	for range 4 {
		sendEchoRoundTrip(t, echoAddr, payload)
		time.Sleep(80 * time.Millisecond)
	}

	if got := relay.connCount(); got < 2 {
		t.Fatalf("expected proactive volume rotation to open fresh TCP sockets, got %d total connections", got)
	}
}

// TestEndToEnd_ISPWholePathDegradationCanaryCooldown reproduces whole-path or
// server-IP throttling where freshly dialed TCP connections suffer the exact
// same latency degradation. Verifies the pool dials at most 1 canary and then
// engages cooldown instead of thrashing the server with reconnect storms.
func TestEndToEnd_ISPWholePathDegradationCanaryCooldown(t *testing.T) {
	routeAllDirect(t)
	echoAddr := startHoldEchoTarget(t)
	relay := startISPFaultRelay(t, startProxyServer(t))

	setTestPoolPolicy(t, client.PoolPolicy{
		CheckInterval:        80 * time.Millisecond,
		MinEvalAge:           120 * time.Millisecond,
		RTTInflationFactor:   3.0,
		RTTInflationMinDelta: 100 * time.Millisecond,
		StrikeLimit:          2,
		SlotCooldown:         200 * time.Millisecond,
		CanaryCooldownBase:   5 * time.Second,
		CanaryCooldownMax:    10 * time.Second,
	})

	connectClientWithMux(t, relay.addr(), 2)
	waitPool(t, 5*time.Second, "became ready", allReady(2))
	for range 2 {
		sendConcurrentProbes(t, echoAddr, 2, []byte("fast-baseline"))
	}

	// Degrade EVERY connection including future dials.
	relay.setAllDelay(140 * time.Millisecond)

	// Drive traffic across both connections until at least one rotation happens
	// and the canary has been evaluated. Under whole-path degradation with
	// mux=2, at most one slot may rotate while its peer's first delayed probe is
	// still in flight, followed by at most one canary rotation (<= 4 total
	// connections), after which exponential cooldown must halt all rotations.
	deadline := time.Now().Add(6 * time.Second)
	for relay.connCount() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("expected canary rotation under whole-path degradation, got %d conns", relay.connCount())
		}
		sendConcurrentProbes(t, echoAddr, 2, []byte("degraded-probe"))
		time.Sleep(50 * time.Millisecond)
	}

	// Give the canary a couple probe waves to observe the degraded path and
	// engage the 5s cooldown.
	for range 2 {
		sendConcurrentProbes(t, echoAddr, 2, []byte("canary-eval"))
		time.Sleep(100 * time.Millisecond)
	}
	countAtCooldown := relay.connCount()
	if countAtCooldown > 4 {
		t.Fatalf("too many rotations before cooldown engaged: relay conns = %d, want <= 4", countAtCooldown)
	}

	// Continue driving traffic across several check intervals: cooldown must
	// completely prevent any reconnect storm.
	for range 6 {
		sendConcurrentProbes(t, echoAddr, 2, []byte("still-degraded"))
		time.Sleep(100 * time.Millisecond)
	}
	if got := relay.connCount(); got != countAtCooldown {
		t.Fatalf("reconnect storm occurred during canary cooldown: relay conns grew from %d to %d", countAtCooldown, got)
	}
}

// TestEndToEnd_DegradedReplacementUsesFreshTLSHandshake verifies that a
// degradation-triggered replacement disables TLS session ticket resumption
// (DidResume == false) so stateful DPI cannot link the replacement 5-tuple to
// the previously degraded connection.
func TestEndToEnd_DegradedReplacementUsesFreshTLSHandshake(t *testing.T) {
	routeAllDirect(t)
	echoAddr := startHoldEchoTarget(t)
	certPath, keyPath := generateTestCert(t)

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2"},
	}

	// Observe TLS DidResume on every server-side handshake.
	var (
		hsMu       sync.Mutex
		handshakes []bool
	)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	observingCreds := &observingTLSCreds{
		TransportCredentials: credentials.NewTLS(tlsCfg),
		onHandshake: func(didResume bool) {
			hsMu.Lock()
			handshakes = append(handshakes, didResume)
			hsMu.Unlock()
		},
	}

	// Spin up a minimal gRPC server using the real spaceship DynamicProxyServer
	// plus our TLS handshake observer.
	grpcSrv := grpc.NewServer(grpc.Creds(observingCreds))
	realCtx, realCancel := context.WithCancel(context.Background())
	t.Cleanup(realCancel)
	realSrv, err := server.NewServer(realCtx, serverconfig.Users{{UUID: testUUID}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	server.NewDynamicProxyServer(realSrv).RegisterWithGRPC(grpcSrv)
	go func() { _ = grpcSrv.Serve(rawLn) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = rawLn.Close()
	})

	relay := startISPFaultRelay(t, rawLn.Addr().String())
	setTestPoolPolicy(t, client.PoolPolicy{
		CheckInterval:        80 * time.Millisecond,
		MinEvalAge:           120 * time.Millisecond,
		RTTInflationFactor:   3.0,
		RTTInflationMinDelta: 120 * time.Millisecond,
		StrikeLimit:          2,
		SlotCooldown:         2 * time.Second,
	})

	client.SetUUID(testUUID)
	// Use standard crypto/tls ("none") so Go's TLS 1.3 session cache behavior is
	// deterministic and directly observable via DidResume.
	if err := client.Init(relay.addr(), testTLSHost, true, 2, []string{certPath}, "none"); err != nil {
		t.Fatalf("client.Init TLS: %v", err)
	}
	t.Cleanup(client.Destroy)
	waitPool(t, 5*time.Second, "TLS pool ready", allReady(2))

	for range 2 {
		sendConcurrentProbes(t, echoAddr, 2, []byte("tls-baseline"))
	}

	// Degrade connection #0 to force a freshTLS=true replacement handshake.
	relay.setConnDelay(0, 180*time.Millisecond)
	deadline := time.Now().Add(8 * time.Second)
	for relay.connCount() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("TLS degraded connection was not rotated; conns=%d", relay.connCount())
		}
		sendConcurrentProbes(t, echoAddr, 2, []byte("tls-probe"))
		time.Sleep(80 * time.Millisecond)
	}

	// The relay counts a connection when it accepts the TCP socket, before the
	// server finishes that connection's TLS handshake. Wait for the handshake
	// itself to be observed instead of reading the count immediately.
	handshakeCount := func() int {
		hsMu.Lock()
		defer hsMu.Unlock()
		return len(handshakes)
	}
	hsDeadline := time.Now().Add(5 * time.Second)
	for handshakeCount() < 3 && time.Now().Before(hsDeadline) {
		time.Sleep(10 * time.Millisecond)
	}

	hsMu.Lock()
	defer hsMu.Unlock()
	if len(handshakes) < 3 {
		t.Fatalf("observed %d TLS handshakes, want >= 3", len(handshakes))
	}
	if handshakes[len(handshakes)-1] {
		t.Fatalf("degradation replacement reused a TLS session ticket (DidResume=true); handshakes=%v", handshakes)
	}
}

type observingTLSCreds struct {
	credentials.TransportCredentials
	onHandshake func(didResume bool)
}

func (o *observingTLSCreds) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := o.TransportCredentials.ServerHandshake(raw)
	if err == nil {
		if tlsInfo, ok := info.(credentials.TLSInfo); ok && o.onHandshake != nil {
			o.onHandshake(tlsInfo.State.DidResume)
		}
	}
	return conn, info, err
}

func (o *observingTLSCreds) Clone() credentials.TransportCredentials {
	return &observingTLSCreds{TransportCredentials: o.TransportCredentials.Clone(), onHandshake: o.onHandshake}
}

// TestEndToEnd_SuspectedConnectionIsAvoidedAndReplacedWithoutTraffic verifies
// that one bad health sample keeps new sessions off a connection, and that the
// monitor's own pings then replace it although no session uses it any more.
func TestEndToEnd_SuspectedConnectionIsAvoidedAndReplacedWithoutTraffic(t *testing.T) {
	routeAllDirect(t)
	echoAddr := startHoldEchoTarget(t)
	relay := startISPFaultRelay(t, startProxyServer(t))

	setTestPoolPolicy(t, client.PoolPolicy{
		CheckInterval:        300 * time.Millisecond,
		MinEvalAge:           150 * time.Millisecond,
		RTTInflationFactor:   3.0,
		RTTInflationMinDelta: 120 * time.Millisecond,
		StrikeLimit:          3,
		SlotCooldown:         2 * time.Second,
		DrainTimeout:         10 * time.Second,
	})

	connectClientWithMux(t, relay.addr(), 2)
	waitPool(t, 5*time.Second, "became ready", allReady(2))
	for range 2 {
		sendConcurrentProbes(t, echoAddr, 2, []byte("warm-baseline"))
	}

	before := relay.snapshotBytes()
	sendEchoRoundTrip(t, echoAddr, bytes.Repeat([]byte("locate"), 64))
	relay.setConnDelay(relay.busiestSince(before), 180*time.Millisecond)

	suspected := func(details []client.ConnectionDetail) bool {
		for _, d := range details {
			if d.HealthStatus == "degraded" {
				return true
			}
		}
		return false
	}
	deadline := time.Now().Add(8 * time.Second)
	for !suspected(client.GetConnectionDetails()) {
		if time.Now().After(deadline) {
			t.Fatalf("degraded connection was never suspected: %s", poolStates())
		}
		sendConcurrentProbes(t, echoAddr, 2, []byte("probe-traffic"))
	}

	// Both connections are free, so load alone would pick the slow one again.
	start := time.Now()
	sendEchoRoundTrip(t, echoAddr, []byte("must-avoid-the-suspect"))
	if elapsed := time.Since(start); elapsed > 300*time.Millisecond {
		t.Fatalf("new session took %s, it used the suspected connection", elapsed)
	}

	// No more sessions from here on.
	deadline = time.Now().Add(8 * time.Second)
	for relay.connCount() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("suspected connection was never replaced: %s", poolStates())
		}
		time.Sleep(20 * time.Millisecond)
	}
	waitPool(t, 5*time.Second, "recovered", func(d []client.ConnectionDetail) bool {
		return allReady(2)(d) && !suspected(d)
	})
}
