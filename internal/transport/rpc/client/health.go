package client

import (
	"context"
	"fmt"
	"log"
	"math"
	"math/rand/v2"
	"time"

	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/status"
)

const (
	// minDeltaSegs avoids noisy retransmit ratios on nearly-idle sockets (e.g.
	// 1 retransmitted keepalive packet out of 2 segments).
	minDeltaSegs uint64 = 10

	// unackedStallStrikeTicks counts consecutive check ticks with unacked TCP
	// bytes and zero forward progress before treating the socket as stalled.
	unackedStallStrikeTicks = 2

	// suspectProbePings is how many pings a suspected connection gets per check
	// tick: enough segments for the retransmission signal (minDeltaSegs).
	suspectProbePings = 8

	// suspectProbeTimeout ends a ping. It is recorded as the sample, so it must
	// stay well above RTTInflationMinDelta and any plausible baseline.
	suspectProbeTimeout = 2 * time.Second
)

type wrapperHealthState struct {
	gen               uint64
	prevSegsOut       uint64
	prevRetrans       uint64
	prevBytesTx       uint64
	prevBytesRx       uint64
	prevHeaderSamples uint64
	prevUnacked       uint64
	hasPrev           bool

	baselineRTT       time.Duration
	strikes           int
	unackedStallTicks int

	lastRetransRate       float64
	lastEffectiveRTT      time.Duration
	lastSampleBad         bool
	lastBadReason         string
	lastHealthyActivityAt time.Time
}

type healthMonitor struct {
	q      *ConnQueue
	policy PoolPolicy

	states          map[*ConnWrapper]*wrapperHealthState
	slotLastRotated map[int]time.Time
	poolBaselineRTT time.Duration

	// Canary verification state when no healthy peer exists in the pool.
	canaryWrapper            *ConnWrapper
	canaryStartedAt          time.Time
	canaryDegradedRefRTT     time.Duration
	canaryDegradedRefRetrans float64
	canaryNeedHeaderSample   bool
	canaryNeedRetransSample  bool
	canaryBackoff            time.Duration
	canaryCooldownUntil      time.Time
}

func newHealthMonitor(q *ConnQueue, policy PoolPolicy) *healthMonitor {
	return &healthMonitor{
		q:               q,
		policy:          normalizePoolPolicy(policy),
		states:          make(map[*ConnWrapper]*wrapperHealthState),
		slotLastRotated: make(map[int]time.Time),
	}
}

func (q *ConnQueue) startHealthMonitor() {
	q.mu.Lock()
	if q.shutdown || q.healthStop != nil {
		q.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	mon := newHealthMonitor(q, q.effectivePolicy())
	q.health = mon
	q.healthStop = cancel
	q.healthDone = done
	q.mu.Unlock()

	go func() {
		defer close(done)
		mon.run(ctx)
	}()
}

func (m *healthMonitor) run(ctx context.Context) {
	interval := m.policy.CheckInterval
	if interval <= 0 {
		interval = defaultHealthCheckInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.evaluateOnce(ctx)
		}
	}
}

func (m *healthMonitor) evaluateOnce(ctx context.Context) {
	now := m.q.now()

	m.q.mu.RLock()
	if m.q.shutdown {
		m.q.mu.RUnlock()
		return
	}
	wrappers := make([]*ConnWrapper, 0, len(m.q.Conn))
	for _, w := range m.q.Conn {
		if w != nil && !w.draining.Load() {
			wrappers = append(wrappers, w)
		}
	}
	m.q.mu.RUnlock()

	activeSet := make(map[*ConnWrapper]struct{}, len(wrappers))
	readyEntries := make([]readyEval, 0, len(wrappers))

	for _, w := range wrappers {
		activeSet[w] = struct{}{}
		if w.getState() != connectivity.Ready {
			continue
		}
		snap := m.q.snapshotWrapper(w)
		if !snap.Connected {
			continue
		}
		st := m.stateFor(w, snap)
		readyEntries = append(readyEntries, readyEval{w: w, snap: snap, st: st})
	}

	// Prune state for wrappers that have left the active pool.
	for w := range m.states {
		if _, ok := activeSet[w]; !ok {
			delete(m.states, w)
		}
	}

	if len(readyEntries) == 0 {
		return
	}

	// Pass 1: update per-wrapper telemetry, baselines, and degradation strikes.
	var (
		proactiveTarget *ConnWrapper
		proactiveReason rotateReason
		proactiveDetail string
	)
	for _, e := range readyEntries {
		m.updateWrapperMetrics(now, e.w, e.snap, e.st)
		if !m.policy.DisableDegradationDetection && e.w.isSuspectedDegraded() {
			e.w.probeSuspect(ctx, e.snap.Gen)
		}

		if proactiveTarget == nil {
			if e.w.maxAge > 0 && e.snap.Age >= e.w.maxAge {
				proactiveTarget = e.w
				proactiveReason = rotateReasonAge
				proactiveDetail = fmt.Sprintf("age=%s >= %s", e.snap.Age.Round(time.Second), e.w.maxAge.Round(time.Second))
			} else if e.w.maxBytes > 0 && e.snap.BytesTx+e.snap.BytesRx >= e.w.maxBytes {
				proactiveTarget = e.w
				proactiveReason = rotateReasonBytes
				proactiveDetail = fmt.Sprintf("bytes=%d >= %d", e.snap.BytesTx+e.snap.BytesRx, e.w.maxBytes)
			}
		}
	}

	// Pass 2: reactive degradation detection + pool-relative / canary checks.
	if !m.policy.DisableDegradationDetection {
		if rotated := m.handleDegraded(ctx, now, readyEntries); rotated {
			return
		}
	}

	// Pass 3: staggered proactive age/volume rotation (at most one per tick).
	if proactiveTarget != nil {
		if _, rotated, err := m.q.rotateConn(ctx, proactiveTarget, proactiveReason, true); err != nil {
			log.Printf("rpc: proactive rotation (%s) for connection %d deferred: %v", proactiveReason, proactiveTarget.ID, err)
		} else if rotated {
			log.Printf("rpc: proactively rotated connection %d (%s: %s)", proactiveTarget.ID, proactiveReason, proactiveDetail)
		}
	}
}

func (m *healthMonitor) stateFor(w *ConnWrapper, snap tcpSnapshot) *wrapperHealthState {
	st, ok := m.states[w]
	if !ok || st.gen != snap.Gen {
		st = &wrapperHealthState{gen: snap.Gen}
		m.states[w] = st
		w.degradedStrikes.Store(0)
		w.lastRetransBits.Store(0)
	}
	return st
}

func (m *healthMonitor) updateWrapperMetrics(now time.Time, w *ConnWrapper, snap tcpSnapshot, st *wrapperHealthState) {
	// Compute sliding-window deltas since the previous tick.
	var (
		dSegs          uint64
		dRetrans       uint64
		dBytes         uint64
		dHeaderSamples uint64
		retransRate    float64
		hasRetrans     bool
	)
	prevUnacked := st.prevUnacked
	if st.hasPrev {
		if snap.BytesTx >= st.prevBytesTx {
			dBytes += snap.BytesTx - st.prevBytesTx
		}
		if snap.BytesRx >= st.prevBytesRx {
			dBytes += snap.BytesRx - st.prevBytesRx
		}
		if snap.HeaderRTTSamples >= st.prevHeaderSamples {
			dHeaderSamples = snap.HeaderRTTSamples - st.prevHeaderSamples
		}
		if snap.Socket.Supported && snap.Socket.SegsOut >= st.prevSegsOut && snap.Socket.TotalRetrans >= st.prevRetrans {
			dSegs = snap.Socket.SegsOut - st.prevSegsOut
			dRetrans = snap.Socket.TotalRetrans - st.prevRetrans
			if dSegs >= minDeltaSegs {
				retransRate = float64(dRetrans) / float64(dSegs)
				hasRetrans = true
				st.lastRetransRate = retransRate
				w.lastRetransBits.Store(math.Float64bits(retransRate))
			}
		}
	}

	st.prevBytesTx = snap.BytesTx
	st.prevBytesRx = snap.BytesRx
	st.prevHeaderSamples = snap.HeaderRTTSamples
	if snap.Socket.Supported {
		st.prevSegsOut = snap.Socket.SegsOut
		st.prevRetrans = snap.Socket.TotalRetrans
		st.prevUnacked = snap.Socket.Unacked
	}
	hadPrev := st.hasPrev
	st.hasPrev = true

	// Choose the freshest reliable RTT sample for this tick:
	// - Include HeaderRTT while it is fresh (arrived this tick or within the
	//   bounded freshness window), or when kernel TCP_INFO is unavailable.
	// - Strike increments from HeaderRTT require a newly arrived sample
	//   (dHeaderSamples > 0) so a single transient spike cannot accumulate
	//   multiple strikes across ticks, while strikes are held (not decayed)
	//   during the freshness window so slow probes spanning multiple ticks can
	//   still accumulate strikes.
	freshWindow := max(4*m.policy.CheckInterval, 2*time.Second)
	headerArrived := dHeaderSamples > 0 || (!hadPrev && snap.HeaderRTTSamples > 0)
	headerFresh := headerArrived || (!snap.HeaderRTTAt.IsZero() && now.Sub(snap.HeaderRTTAt) <= freshWindow)
	effRTT := snap.Socket.RTT
	if (headerFresh || !snap.Socket.Supported || effRTT == 0) && snap.HeaderRTT > effRTT {
		effRTT = snap.HeaderRTT
	}
	if effRTT == 0 {
		effRTT = snap.DialRTT
	}
	st.lastEffectiveRTT = effRTT

	// Initialize per-wrapper baseline RTT from initial healthy observations.
	if st.baselineRTT == 0 {
		switch {
		case snap.DialRTT > 0 && effRTT > 0:
			st.baselineRTT = min(snap.DialRTT, effRTT)
		case effRTT > 0:
			st.baselineRTT = effRTT
		case snap.DialRTT > 0:
			st.baselineRTT = snap.DialRTT
		}
	}

	// Skip strike evaluation during initial warm-up grace unless there is a
	// clear sustained write stall.
	inWarmup := snap.Age < m.policy.MinEvalAge

	bad := false
	reason := ""

	// Signal 1: kernel TCP retransmission rate spike.
	if !inWarmup && hasRetrans && retransRate >= m.policy.RetransRateThreshold {
		bad = true
		reason = fmt.Sprintf("retrans=%.1f%% (%d/%d segs)", retransRate*100, dRetrans, dSegs)
	}

	// Signal 2: RTT inflation relative to baseline. Only charge a strike when
	// the inflated RTT signal itself was freshly observed this tick: live
	// kernel Socket.RTT with socket traffic, or a newly arrived HeaderRTT
	// sample.
	refBaseline := minPositiveDuration(st.baselineRTT, m.poolBaselineRTT)
	hasActivity := dBytes > 0 || dSegs > 0 || dHeaderSamples > 0
	var headerPending bool
	if !bad && !inWarmup && effRTT > 0 && refBaseline > 0 && hasActivity {
		rttLimit := max(
			time.Duration(float64(refBaseline)*m.policy.RTTInflationFactor),
			refBaseline+m.policy.RTTInflationMinDelta,
		)
		socketInflated := snap.Socket.Supported && snap.Socket.RTT >= rttLimit && (dBytes > 0 || dSegs > 0)
		headerInflated := headerArrived && snap.HeaderRTT >= rttLimit
		if socketInflated || headerInflated {
			bad = true
			reason = fmt.Sprintf("rtt=%s vs baseline %s", effRTT.Round(time.Millisecond), refBaseline.Round(time.Millisecond))
		} else if headerFresh && snap.HeaderRTT >= rttLimit {
			headerPending = true
		}
	}

	// Signal 3: sustained TCP write stall or unacked send queue making zero
	// forward drain progress (if Unacked is decreasing, ACKs are arriving).
	if !bad && snap.WriteStall >= m.policy.WriteStallThreshold {
		bad = true
		reason = fmt.Sprintf("write_stall=%s", snap.WriteStall.Round(time.Millisecond))
	}
	if !bad && !inWarmup && hadPrev && snap.Socket.Supported &&
		snap.Socket.Unacked > 0 && snap.Socket.Unacked >= prevUnacked && dBytes == 0 {
		st.unackedStallTicks++
		if st.unackedStallTicks >= unackedStallStrikeTicks {
			bad = true
			reason = fmt.Sprintf("unacked_stall=%d", snap.Socket.Unacked)
		}
	} else {
		st.unackedStallTicks = 0
	}

	st.lastSampleBad = bad
	if bad {
		st.lastBadReason = reason
		st.strikes++
		w.degradedStrikes.Store(int32(st.strikes)) // #nosec G115 -- strikes is a small non-negative tick counter
		return
	}

	// Healthy tick: decay strikes by 1 (leaky-bucket hysteresis). A single
	// transient spike still recovers to 0 on the next healthy tick, while
	// sustained noisy random packet loss (which occasionally dips below the
	// threshold on one tick) does not lose all accumulated evidence.
	if hasActivity || hasRetrans {
		if !headerPending {
			st.lastHealthyActivityAt = now
			if st.strikes > 0 {
				st.strikes--
				w.degradedStrikes.Store(int32(st.strikes)) // #nosec G115 -- strikes is a small non-negative tick counter
			}
			if st.strikes == 0 {
				st.lastBadReason = ""
			}
		}
	}
	if effRTT > 0 && (hasActivity || !hadPrev) {
		if st.baselineRTT == 0 || effRTT < st.baselineRTT {
			st.baselineRTT = effRTT
		} else if effRTT > st.baselineRTT {
			// Slow upward adaptation (~1% per healthy tick) so a permanent
			// route shift does not leave a stale low baseline forever.
			st.baselineRTT += (effRTT - st.baselineRTT) / 100
		}
		if m.poolBaselineRTT == 0 || effRTT < m.poolBaselineRTT {
			m.poolBaselineRTT = effRTT
		} else if st.strikes == 0 {
			m.poolBaselineRTT += (effRTT - m.poolBaselineRTT) / 200
		}
	}
}

// probeSuspect pings a suspected connection in the background. The picker keeps
// new sessions away from it, so without pings nothing would ever confirm the
// suspicion, which replaces the connection, or clear it.
func (w *ConnWrapper) probeSuspect(ctx context.Context, gen uint64) {
	if w.ClientConn == nil || w.tracker == nil || !w.probing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer w.probing.Store(false)
		c := w.proxyClient()
		for range suspectProbePings {
			pingCtx, cancel := context.WithTimeout(ctx, suspectProbeTimeout)
			start := time.Now()
			_, err := c.Ping(pingCtx, &proto.PingRequest{})
			elapsed := time.Since(start)
			cancel()
			if ctx.Err() != nil || w.draining.Load() {
				return
			}
			switch status.Code(err) {
			case codes.OK, codes.Unimplemented: // an older server's refusal is a round trip too
				w.tracker.recordHeaderRTT(gen, elapsed)
			case codes.DeadlineExceeded:
				w.tracker.recordHeaderRTT(gen, elapsed)
				return
			default:
				return
			}
		}
	}()
}

type readyEval struct {
	w    *ConnWrapper
	snap tcpSnapshot
	st   *wrapperHealthState
}

func (m *healthMonitor) handleDegraded(ctx context.Context, now time.Time, entries []readyEval) bool {

	// Step 1: evaluate any in-flight canary replacement before making new moves.
	if m.canaryWrapper != nil {
		var canary *readyEval
		for i := range entries {
			if entries[i].w == m.canaryWrapper {
				canary = &entries[i]
				break
			}
		}
		if canary == nil {
			// Canary left the pool (shut down or replaced).
			m.canaryWrapper = nil
		} else {
			decision := m.evaluateCanary(now, canary)
			switch decision {
			case canaryPending:
				return false
			case canaryHealthy:
				log.Printf("rpc: canary connection %d confirmed healthy (rtt=%s, retrans=%.1f%%)",
					canary.w.ID, canary.st.lastEffectiveRTT.Round(time.Millisecond), canary.st.lastRetransRate*100)
				m.canaryWrapper = nil
				m.canaryBackoff = 0
			case canaryFailed:
				// If a brand-new connection also sees a higher baseline RTT
				// (e.g. Wi-Fi -> cellular transition or ISP route shift), blend
				// poolBaselineRTT upward so we adapt instead of alarming forever.
				if canary.st.lastEffectiveRTT > m.poolBaselineRTT && m.poolBaselineRTT > 0 {
					m.poolBaselineRTT += (canary.st.lastEffectiveRTT - m.poolBaselineRTT) / 4
				}
				reason := canary.st.lastBadReason
				if reason == "" {
					reason = fmt.Sprintf("rtt=%s, retrans=%.1f%%",
						canary.st.lastEffectiveRTT.Round(time.Millisecond), canary.st.lastRetransRate*100)
				}
				m.advanceCanaryCooldown(now, fmt.Sprintf("canary connection %d also degraded (%s)", canary.w.ID, reason))
				m.canaryWrapper = nil
				return false
			}
		}
	}

	// While in global canary cooldown (whole-path / server-IP degradation was
	// recently proven by a failed canary), pause ALL degradation rotations even
	// if one peer momentarily has a quiet tick.
	if now.Before(m.canaryCooldownUntil) {
		return false
	}

	// Step 2: partition active READY wrappers into degraded vs proven healthy peers.
	// A freshly dialed wrapper with zero real traffic — or a peer that has been
	// idle throughout the degradation window — must not count as a healthy peer,
	// otherwise whole-path degradation can bypass canary verification and rotate
	// active slots one after another while idle peers sit untouched.
	peerFreshWindow := max(m.policy.CheckInterval*time.Duration(m.policy.StrikeLimit+1), 2*m.policy.CheckInterval)
	var (
		degraded       []readyEval
		hasHealthyPeer bool
	)
	for _, e := range entries {
		if e.st.strikes >= m.policy.StrikeLimit {
			degraded = append(degraded, e)
		} else if e.st.strikes == 0 && !e.st.lastSampleBad && e.st.hasPrev &&
			e.snap.Age >= m.policy.MinEvalAge && hasProvenTraffic(e.snap) &&
			!e.st.lastHealthyActivityAt.IsZero() && now.Sub(e.st.lastHealthyActivityAt) <= peerFreshWindow {
			hasHealthyPeer = true
		}
	}
	if len(degraded) == 0 {
		return false
	}

	// Pick the worst degraded wrapper whose slot is not currently in cooldown.
	var target *readyEval
	for i := range degraded {
		e := &degraded[i]
		if last, ok := m.slotLastRotated[e.w.ID]; ok && now.Sub(last) < m.policy.SlotCooldown {
			continue
		}
		if target == nil || isMoreDegraded(e.st, target.st) {
			target = e
		}
	}
	if target == nil {
		return false
	}

	// Case A: healthy peer exists -> confirmed per-flow degradation.
	if hasHealthyPeer {
		m.canaryBackoff = 0
		if _, rotated, err := m.q.rotateConn(ctx, target.w, rotateReasonDegraded, true); err != nil {
			log.Printf("rpc: failed to rotate degraded connection %d (%s): %v", target.w.ID, target.st.lastBadReason, err)
			return false
		} else if rotated {
			m.slotLastRotated[target.w.ID] = now
			log.Printf("rpc: rotated degraded connection %d (%s, age=%s)",
				target.w.ID, target.st.lastBadReason, target.snap.Age.Round(time.Second))
			return true
		}
		return false
	}

	// Case B: no healthy peer exists (single connection or whole-pool
	// degradation) -> guard with canary verification and exponential backoff.
	if now.Before(m.canaryCooldownUntil) {
		return false
	}

	replacement, rotated, err := m.q.rotateConn(ctx, target.w, rotateReasonDegraded, true)
	if err != nil {
		m.advanceCanaryCooldown(now, fmt.Sprintf("canary dial failed for connection %d: %v", target.w.ID, err))
		return false
	}
	if !rotated {
		return false
	}
	m.slotLastRotated[target.w.ID] = now
	m.canaryWrapper = replacement
	m.canaryStartedAt = now
	m.canaryDegradedRefRTT = target.st.lastEffectiveRTT
	m.canaryDegradedRefRetrans = target.st.lastRetransRate
	m.canaryNeedHeaderSample = target.snap.HeaderRTTSamples > 0 && target.snap.HeaderRTT >= target.snap.Socket.RTT
	m.canaryNeedRetransSample = target.st.lastRetransRate >= m.policy.RetransRateThreshold
	log.Printf("rpc: rotated connection %d as canary (%s, age=%s)",
		target.w.ID, target.st.lastBadReason, target.snap.Age.Round(time.Second))
	return true
}

type canaryOutcome int

const (
	canaryPending canaryOutcome = iota
	canaryHealthy
	canaryFailed
)

func (m *healthMonitor) evaluateCanary(now time.Time, canary *readyEval) canaryOutcome {
	// Immediate failure if the canary itself accumulates degradation strikes.
	if canary.st.strikes >= m.policy.StrikeLimit {
		return canaryFailed
	}

	// If the canary already has a bad RTT/retrans sample matching the degraded
	// reference, fail immediately without waiting for more strikes.
	if canary.st.lastSampleBad {
		return canaryFailed
	}
	if m.canaryNeedHeaderSample && canary.snap.HeaderRTTSamples > 0 && m.canaryDegradedRefRTT > 0 {
		if canary.snap.HeaderRTT >= time.Duration(float64(m.canaryDegradedRefRTT)*0.75) {
			return canaryFailed
		}
	}

	// Require both the evaluation window AND actual post-handshake traffic
	// exercising the same signal that triggered the canary before declaring it
	// healthy. An idle canary with only a fast loopback SYN-ACK is still pending.
	evalWindow := min(m.policy.MinEvalAge, 2*m.policy.CheckInterval)
	if evalWindow <= 0 {
		evalWindow = m.policy.CheckInterval
	}
	if now.Sub(m.canaryStartedAt) < evalWindow {
		return canaryPending
	}
	if m.canaryNeedHeaderSample && canary.snap.HeaderRTTSamples == 0 {
		return canaryPending
	}
	if m.canaryNeedRetransSample && canary.snap.Socket.Supported && canary.snap.Socket.SegsOut < minDeltaSegs {
		return canaryPending
	}
	if !hasProvenTraffic(canary.snap) {
		return canaryPending
	}

	if m.canaryDegradedRefRTT > 0 && canary.st.lastEffectiveRTT > 0 {
		if canary.st.lastEffectiveRTT >= time.Duration(float64(m.canaryDegradedRefRTT)*0.75) {
			return canaryFailed
		}
	}
	if m.canaryDegradedRefRetrans >= m.policy.RetransRateThreshold &&
		canary.st.lastRetransRate >= m.canaryDegradedRefRetrans*0.5 {
		return canaryFailed
	}
	return canaryHealthy
}

func hasProvenTraffic(snap tcpSnapshot) bool {
	if snap.HeaderRTTSamples > 0 {
		return true
	}
	if snap.Socket.Supported && snap.Socket.SegsOut >= minDeltaSegs {
		return true
	}
	return snap.BytesTx+snap.BytesRx >= 32*1024
}

func (m *healthMonitor) advanceCanaryCooldown(now time.Time, reason string) {
	if m.canaryBackoff <= 0 {
		m.canaryBackoff = m.policy.CanaryCooldownBase
	} else {
		m.canaryBackoff = min(m.canaryBackoff*2, m.policy.CanaryCooldownMax)
	}
	m.canaryCooldownUntil = now.Add(m.canaryBackoff)
	log.Printf("rpc: %s; pausing degradation rotations for %s", reason, m.canaryBackoff)
}

func isMoreDegraded(a, b *wrapperHealthState) bool {
	if a.strikes != b.strikes {
		return a.strikes > b.strikes
	}
	if a.lastRetransRate != b.lastRetransRate {
		return a.lastRetransRate > b.lastRetransRate
	}
	return a.lastEffectiveRTT > b.lastEffectiveRTT
}

func effectiveSnapshotRTT(snap tcpSnapshot) time.Duration {
	best := snap.Socket.RTT
	if snap.HeaderRTT > best {
		best = snap.HeaderRTT
	}
	if best == 0 {
		best = snap.DialRTT
	}
	return best
}

func minPositiveDuration(a, b time.Duration) time.Duration {
	switch {
	case a <= 0:
		return b
	case b <= 0:
		return a
	case a < b:
		return a
	default:
		return b
	}
}

func jitteredDuration(base time.Duration, frac float64) time.Duration {
	if base <= 0 || frac <= 0 {
		return base
	}
	span := float64(base) * frac
	delta := (rand.Float64()*2 - 1) * span // #nosec G404 -- non-cryptographic rotation spreading
	res := time.Duration(float64(base) + delta)
	if res <= 0 {
		return base
	}
	return res
}

func jitteredBytes(base uint64, frac float64) uint64 {
	if base == 0 || frac <= 0 {
		return base
	}
	span := float64(base) * frac
	delta := (rand.Float64()*2 - 1) * span // #nosec G404 -- non-cryptographic rotation spreading
	res := float64(base) + delta
	if res <= 1 {
		return base
	}
	return uint64(res)
}
