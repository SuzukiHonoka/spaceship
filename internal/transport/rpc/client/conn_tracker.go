package client

import (
	"context"
	"net"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
	"google.golang.org/grpc/metadata"
)

// tcpSnapshot is a point-in-time health and traffic summary of a pooled gRPC
// wrapper's underlying TCP transport.
type tcpSnapshot struct {
	Connected        bool
	Gen              uint64
	DialedAt         time.Time
	Age              time.Duration
	DialRTT          time.Duration
	BytesTx          uint64
	BytesRx          uint64
	WriteStall       time.Duration
	HeaderRTT        time.Duration
	HeaderRTTSamples uint64
	HeaderRTTAt      time.Time
	Socket           tcpSocketInfo
}

// trackedConn wraps the raw transport net.Conn beneath TLS/HTTP2 so each
// ConnWrapper can inspect on-wire encrypted byte counts, TCP write stalls, and
// kernel TCP_INFO telemetry without touching gRPC or TLS internals.
type trackedConn struct {
	net.Conn
	gen      uint64
	dialedAt time.Time
	dialRTT  time.Duration

	bytesTx       atomic.Uint64
	bytesRx       atomic.Uint64
	writeInFlight atomic.Int32
	writeStart    atomic.Int64 // UnixNano of earliest active Write, 0 when idle
	closed        atomic.Bool
}

func newTrackedConn(raw net.Conn, gen uint64, dialedAt time.Time, dialRTT time.Duration) *trackedConn {
	return &trackedConn{
		Conn:     raw,
		gen:      gen,
		dialedAt: dialedAt,
		dialRTT:  dialRTT,
	}
}

func (c *trackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.bytesRx.Add(uint64(n))
	}
	return n, err
}

func (c *trackedConn) Write(p []byte) (int, error) {
	if c.writeInFlight.Add(1) == 1 {
		c.writeStart.Store(time.Now().UnixNano())
	}
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.bytesTx.Add(uint64(n))
	}
	if c.writeInFlight.Add(-1) == 0 {
		c.writeStart.Store(0)
	}
	return n, err
}

func (c *trackedConn) Close() error {
	c.closed.Store(true)
	c.writeStart.Store(0)
	return c.Conn.Close()
}

func (c *trackedConn) Unwrap() net.Conn {
	return c.Conn
}

func (c *trackedConn) SyscallConn() (syscall.RawConn, error) {
	sc, ok := c.Conn.(syscall.Conn)
	if !ok {
		return nil, syscall.ENOTSUP
	}
	return sc.SyscallConn()
}

func (c *trackedConn) writeStallDuration(now time.Time) time.Duration {
	start := c.writeStart.Load()
	if start <= 0 || c.writeInFlight.Load() <= 0 {
		return 0
	}
	d := now.Sub(time.Unix(0, start))
	if d < 0 {
		return 0
	}
	return d
}

// connTracker tracks the active TCP transport and RPC admission RTT for one
// ConnWrapper across internal grpc-go reconnects.
type connTracker struct {
	active atomic.Pointer[trackedConn]
	gen    atomic.Uint64

	// headerRTTNs is an EWMA of client->server admission header round-trip time
	// for Proxy streams on the current TCP generation. Measured once per stream
	// (rate-limited) rather than via grpc.WithStatsHandler so data-plane chunks
	// pay zero per-message allocations.
	headerRTTGen        atomic.Uint64
	headerRTTNs         atomic.Int64
	headerRTTSamples    atomic.Uint64
	headerRTTAtNs       atomic.Int64
	headerProbeLastNs   atomic.Int64
	headerProbeInFlight atomic.Bool

	// nowFn overrides wall-clock reads in tests; nil uses time.Now.
	nowFn func() time.Time
	// readSocketFn overrides OS TCP_INFO reads in tests; nil uses readTCPSocketInfo.
	readSocketFn func(net.Conn) tcpSocketInfo
}

func newConnTracker() *connTracker {
	return &connTracker{}
}

func (t *connTracker) now() time.Time {
	if t.nowFn != nil {
		return t.nowFn()
	}
	return time.Now()
}

func (t *connTracker) wrapDialer(base func(context.Context, string) (net.Conn, error)) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		start := t.now()
		raw, err := base(ctx, addr)
		if err != nil {
			return nil, err
		}
		end := t.now()
		dialRTT := end.Sub(start)
		if dialRTT < 0 {
			dialRTT = 0
		}
		applyTCPUserTimeout(raw, rpc.GeneralTimeout)
		gen := t.gen.Add(1)
		tc := newTrackedConn(raw, gen, end, dialRTT)
		t.active.Store(tc)
		// Reset per-TCP-generation header RTT state.
		t.headerRTTGen.Store(gen)
		t.headerRTTNs.Store(0)
		t.headerRTTSamples.Store(0)
		t.headerRTTAtNs.Store(0)
		return tc, nil
	}
}

func (t *connTracker) recordHeaderRTT(gen uint64, d time.Duration) {
	if d <= 0 || gen == 0 || t.headerRTTGen.Load() != gen {
		return
	}
	sample := d.Nanoseconds()
	for {
		prev := t.headerRTTNs.Load()
		var next int64
		if prev == 0 {
			next = sample
		} else {
			// EWMA with alpha = 0.3: fast enough to react within 2-3 samples
			// while smoothing single-packet jitter.
			next = (prev*7 + sample*3) / 10
		}
		if t.headerRTTNs.CompareAndSwap(prev, next) {
			t.headerRTTSamples.Add(1)
			t.headerRTTAtNs.Store(t.now().UnixNano())
			return
		}
	}
}

func (t *connTracker) snapshot() tcpSnapshot {
	tc := t.active.Load()
	if tc == nil || tc.closed.Load() {
		return tcpSnapshot{}
	}
	now := t.now()
	age := now.Sub(tc.dialedAt)
	if age < 0 {
		age = 0
	}
	readSocket := readTCPSocketInfo
	if t.readSocketFn != nil {
		readSocket = t.readSocketFn
	}
	snap := tcpSnapshot{
		Connected:  true,
		Gen:        tc.gen,
		DialedAt:   tc.dialedAt,
		Age:        age,
		DialRTT:    tc.dialRTT,
		BytesTx:    tc.bytesTx.Load(),
		BytesRx:    tc.bytesRx.Load(),
		WriteStall: tc.writeStallDuration(now),
		Socket:     readSocket(tc.Conn),
	}
	if t.headerRTTGen.Load() == tc.gen {
		snap.HeaderRTT = time.Duration(t.headerRTTNs.Load())
		snap.HeaderRTTSamples = t.headerRTTSamples.Load()
		if at := t.headerRTTAtNs.Load(); at > 0 {
			snap.HeaderRTTAt = time.Unix(0, at)
		}
	}
	return snap
}

// observeAdmissionHeader records client<->server RTT only when md carries the
// modern server's immediate pre-dial admission header ("x-spaceship-admitted").
// Legacy servers send headers only after dialing the destination target, which
// would conflate target latency with client<->server link latency.
func (t *connTracker) observeAdmissionHeader(gen uint64, md metadata.MD, elapsed time.Duration) {
	if len(md.Get("x-spaceship-admitted")) == 0 {
		return
	}
	t.recordHeaderRTT(gen, elapsed)
}

// tryStartHeaderProbe rate-limits out-of-band stream.Header() probes on the
// direct Proxy() path to at most one in-flight probe per connection and at most
// once per minInterval, keeping short-stream churn overhead negligible.
func (t *connTracker) tryStartHeaderProbe(minInterval time.Duration) (uint64, time.Time, bool) {
	gen := t.gen.Load()
	if gen == 0 {
		return 0, time.Time{}, false
	}
	if !t.headerProbeInFlight.CompareAndSwap(false, true) {
		return 0, time.Time{}, false
	}
	now := t.now()
	nowNs := now.UnixNano()
	last := t.headerProbeLastNs.Load()
	if last > 0 && nowNs-last < minInterval.Nanoseconds() {
		t.headerProbeInFlight.Store(false)
		return 0, time.Time{}, false
	}
	t.headerProbeLastNs.Store(nowNs)
	return gen, now, true
}

func (t *connTracker) finishHeaderProbe() {
	t.headerProbeInFlight.Store(false)
}
