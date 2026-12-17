package client

import (
	"fmt"
	"strings"
	"time"

	quictransport "github.com/SuzukiHonoka/spaceship/v2/internal/transport/quic"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/config/server"
)

// Outbound carriers accepted by transport.
const (
	TransportGRPC = "grpc"
	TransportQUIC = "quic"
)

// QUIC tunes an outbound carried over QUIC.
type QUIC struct {
	// EnableDatagrams carries UDP payloads as RFC 9221 datagrams when the
	// server agrees. Omitted means true.
	EnableDatagrams       *bool  `json:"enable_datagrams,omitempty"`
	KeepaliveSeconds      int    `json:"keepalive_seconds,omitempty"`
	MaxIdleTimeoutSeconds int    `json:"max_idle_timeout_seconds,omitempty"`
	ALPN                  string `json:"alpn,omitempty"`
}

// DatagramsEnabled reports the effective enable_datagrams value.
func (q *QUIC) DatagramsEnabled() bool {
	return q == nil || q.EnableDatagrams == nil || *q.EnableDatagrams
}

// NormalizeQUIC validates raw and returns a copy with defaults filled.
func NormalizeQUIC(prefix string, raw *QUIC) (*QUIC, error) {
	var cfg QUIC
	if raw != nil {
		cfg = *raw
	}
	if cfg.EnableDatagrams != nil {
		v := *cfg.EnableDatagrams
		cfg.EnableDatagrams = &v
	}
	maxIdle := int(quictransport.MaxMaxIdleTimeout / time.Second)
	switch {
	case cfg.MaxIdleTimeoutSeconds == 0:
		cfg.MaxIdleTimeoutSeconds = int(quictransport.DefaultMaxIdleTimeout / time.Second)
	case cfg.MaxIdleTimeoutSeconds < 1 || cfg.MaxIdleTimeoutSeconds > maxIdle:
		return nil, fmt.Errorf("%smax_idle_timeout_seconds must be between 1 and %d", prefix, maxIdle)
	}
	maxKeep := int(quictransport.MaxKeepAlive / time.Second)
	switch {
	case cfg.KeepaliveSeconds == 0:
		cfg.KeepaliveSeconds = min(int(quictransport.DefaultKeepAlive/time.Second), max(cfg.MaxIdleTimeoutSeconds/2, 1))
	case cfg.KeepaliveSeconds < 1 || cfg.KeepaliveSeconds > maxKeep:
		return nil, fmt.Errorf("%skeepalive_seconds must be between 1 and %d", prefix, maxKeep)
	}
	if cfg.KeepaliveSeconds >= cfg.MaxIdleTimeoutSeconds {
		return nil, fmt.Errorf("%skeepalive_seconds (%d) must be less than max_idle_timeout_seconds (%d)", prefix, cfg.KeepaliveSeconds, cfg.MaxIdleTimeoutSeconds)
	}
	alpn, err := server.NormalizeALPN(prefix+"alpn", cfg.ALPN)
	if err != nil {
		return nil, err
	}
	cfg.ALPN = alpn
	return &cfg, nil
}

// NormalizeTransport validates one outbound's carrier settings. fallback is
// the top-level quic section, used when the outbound has none of its own.
func NormalizeTransport(prefix, transport string, tls bool, fingerprint string, pool *Pool, own, fallback *QUIC) (string, *QUIC, error) {
	switch transport {
	case "", TransportGRPC:
		if own != nil {
			return "", nil, fmt.Errorf("%squic requires transport %q", prefix, TransportQUIC)
		}
		return TransportGRPC, nil, nil
	case TransportQUIC:
	default:
		return "", nil, fmt.Errorf("%stransport %q must be %q or %q", prefix, transport, TransportGRPC, TransportQUIC)
	}
	if !tls {
		return "", nil, fmt.Errorf("%stransport quic requires tls: true", prefix)
	}
	switch strings.ToLower(fingerprint) {
	case "", "none", "golang":
	default:
		return "", nil, fmt.Errorf("%stls_fingerprint %q does not apply to transport quic; QUIC always uses Go's TLS 1.3", prefix, fingerprint)
	}
	if pool != nil {
		return "", nil, fmt.Errorf("%spool does not apply to transport quic", prefix)
	}
	src := own
	if src == nil {
		src = fallback
	}
	q, err := NormalizeQUIC(prefix+"quic.", src)
	if err != nil {
		return "", nil, err
	}
	return TransportQUIC, q, nil
}
