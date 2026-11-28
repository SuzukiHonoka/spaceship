package client

import (
	"context"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const (
	defaultHealthCheckInterval = 5 * time.Second
	defaultHealthMinEvalAge    = 15 * time.Second
	defaultRetransRateLimit    = 0.05 // 5% delta packet retransmissions
	defaultRTTInflationFactor  = 3.0
	defaultRTTInflationDelta   = 150 * time.Millisecond
	defaultWriteStallLimit     = 4 * time.Second
	defaultDegradedStrikeLimit = 3
	defaultDrainTimeout        = 60 * time.Second
	defaultSlotCooldown        = 60 * time.Second
	defaultCanaryCooldownBase  = 30 * time.Second
	defaultCanaryCooldownMax   = 5 * time.Minute
	defaultRotationJitterFrac  = 0.20 // ±20% jitter on proactive age/volume thresholds
)

// PoolPolicy configures client connection health monitoring, reactive
// degradation detection, and optional proactive age/volume rotation.
// Zero-valued tuning fields select safe production defaults.
type PoolPolicy struct {
	// DisableDegradationDetection disables reactive TCP degradation detection
	// and automatic drain-and-replace.
	DisableDegradationDetection bool
	// MaxConnAge enables proactive drain-and-replace once a TCP connection
	// exceeds this age (jittered ±20%). Zero disables age-based rotation.
	MaxConnAge time.Duration
	// MaxConnBytes enables proactive drain-and-replace once a TCP connection
	// transfers this many on-wire bytes (Tx+Rx, jittered ±20%). Zero disables
	// volume-based rotation.
	MaxConnBytes uint64
	// DrainTimeout caps how long a degraded draining connection waits for
	// in-flight streams to finish before forced close. Zero selects the default
	// (60s). Negative values disable forced close (drain passively forever).
	DrainTimeout time.Duration

	// Tuning fields below default to production values when zero. Tests override
	// them for fast deterministic verification.
	CheckInterval        time.Duration
	MinEvalAge           time.Duration
	RetransRateThreshold float64
	RTTInflationFactor   float64
	RTTInflationMinDelta time.Duration
	WriteStallThreshold  time.Duration
	StrikeLimit          int
	SlotCooldown         time.Duration
	CanaryCooldownBase   time.Duration
	CanaryCooldownMax    time.Duration
}

// DefaultPoolPolicy returns the default pool health and rotation policy.
func DefaultPoolPolicy() PoolPolicy {
	return normalizePoolPolicy(PoolPolicy{})
}

func normalizePoolPolicy(p PoolPolicy) PoolPolicy {
	if p.CheckInterval <= 0 {
		p.CheckInterval = defaultHealthCheckInterval
	}
	if p.MinEvalAge <= 0 {
		p.MinEvalAge = defaultHealthMinEvalAge
	}
	if p.RetransRateThreshold <= 0 {
		p.RetransRateThreshold = defaultRetransRateLimit
	}
	if p.RTTInflationFactor <= 0 {
		p.RTTInflationFactor = defaultRTTInflationFactor
	}
	if p.RTTInflationMinDelta <= 0 {
		p.RTTInflationMinDelta = defaultRTTInflationDelta
	}
	if p.WriteStallThreshold <= 0 {
		p.WriteStallThreshold = defaultWriteStallLimit
	}
	if p.StrikeLimit <= 0 {
		p.StrikeLimit = defaultDegradedStrikeLimit
	}
	if p.DrainTimeout == 0 {
		p.DrainTimeout = defaultDrainTimeout
	}
	if p.SlotCooldown <= 0 {
		p.SlotCooldown = defaultSlotCooldown
	}
	if p.CanaryCooldownBase <= 0 {
		p.CanaryCooldownBase = defaultCanaryCooldownBase
	}
	if p.CanaryCooldownMax <= 0 {
		p.CanaryCooldownMax = defaultCanaryCooldownMax
	}
	if p.CanaryCooldownMax < p.CanaryCooldownBase {
		p.CanaryCooldownMax = p.CanaryCooldownBase
	}
	return p
}

func (p PoolPolicy) monitorEnabled() bool {
	return !p.DisableDegradationDetection || p.MaxConnAge > 0 || p.MaxConnBytes > 0
}

type Params struct {
	Addr string
	Opts []grpc.DialOption
	// Dialer, when non-nil, is wrapped per ConnWrapper so each wrapper tracks
	// its own underlying raw TCP socket for telemetry and byte accounting. When
	// nil, any dialer already configured in Opts is preserved untouched.
	Dialer func(ctx context.Context, addr string) (net.Conn, error)
	// CredentialsFactory, when non-nil, builds transport credentials per
	// ConnWrapper. Passing fresh=true disables TLS session ticket resumption so
	// replacement connections perform a clean full handshake unlinkable by DPI.
	CredentialsFactory func(fresh bool) credentials.TransportCredentials
	// IdleTimeout mirrors the channel idle timeout in Opts (zero: disabled),
	// so keeping pooled connections warm does not override it.
	IdleTimeout time.Duration
	// Policy governs reactive degradation detection and proactive rotation.
	Policy PoolPolicy
}

func NewParams(addr string, opts ...grpc.DialOption) *Params {
	return &Params{
		Addr: addr,
		Opts: opts,
	}
}
