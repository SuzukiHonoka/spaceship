package server

import (
	"fmt"
	"net"
	"strings"
	"time"

	quictransport "github.com/SuzukiHonoka/spaceship/v2/internal/transport/quic"
)

// QUIC enables the optional QUIC listener. It serves the same users, limits
// and handlers as the gRPC listener, which keeps running alongside it.
type QUIC struct {
	Enabled bool `json:"enabled"`
	// Listen is the UDP address. Empty means the same address as listen.
	Listen                string `json:"listen,omitempty"`
	MaxIdleTimeoutSeconds int    `json:"max_idle_timeout_seconds,omitempty"`
	MaxIncomingStreams    int    `json:"max_incoming_streams,omitempty"`
	MaxConnections        int    `json:"max_connections,omitempty"`
	// EnableDatagrams carries UDP payloads as RFC 9221 datagrams. Omitted
	// means true.
	EnableDatagrams *bool  `json:"enable_datagrams,omitempty"`
	ALPN            string `json:"alpn,omitempty"`
}

// DatagramsEnabled reports the effective enable_datagrams value.
func (q *QUIC) DatagramsEnabled() bool {
	return q != nil && (q.EnableDatagrams == nil || *q.EnableDatagrams)
}

// NormalizeQUIC validates raw against the server listen address and fills
// defaults. A disabled section is returned as given apart from validation of
// the values it sets, so a typo is not silently kept for later.
func NormalizeQUIC(raw *QUIC, listen string) (QUIC, error) {
	var cfg QUIC
	if raw != nil {
		cfg = *raw
	}
	if cfg.EnableDatagrams != nil {
		v := *cfg.EnableDatagrams
		cfg.EnableDatagrams = &v
	}
	var err error
	if cfg.MaxIdleTimeoutSeconds, err = normalizeQUICLimit("quic.max_idle_timeout_seconds", cfg.MaxIdleTimeoutSeconds,
		int(quictransport.DefaultMaxIdleTimeout/time.Second), int(quictransport.MaxMaxIdleTimeout/time.Second)); err != nil {
		return QUIC{}, err
	}
	if cfg.MaxIncomingStreams, err = normalizeQUICLimit("quic.max_incoming_streams", cfg.MaxIncomingStreams,
		quictransport.DefaultMaxIncomingStreams, quictransport.MaxMaxIncomingStreams); err != nil {
		return QUIC{}, err
	}
	if cfg.MaxConnections, err = normalizeQUICLimit("quic.max_connections", cfg.MaxConnections,
		quictransport.DefaultMaxConnections, quictransport.MaxMaxConnections); err != nil {
		return QUIC{}, err
	}
	if cfg.ALPN, err = NormalizeALPN("quic.alpn", cfg.ALPN); err != nil {
		return QUIC{}, err
	}
	if cfg.Listen == "" {
		cfg.Listen = listen
	}
	if cfg.Enabled {
		if cfg.Listen == "" {
			return QUIC{}, fmt.Errorf("quic.listen is required when listen is empty")
		}
		if _, port, err := net.SplitHostPort(cfg.Listen); err != nil || port == "" {
			return QUIC{}, fmt.Errorf("quic.listen %q must be a UDP host:port", cfg.Listen)
		}
	}
	return cfg, nil
}

func normalizeQUICLimit(name string, v, def, ceiling int) (int, error) {
	if v == 0 {
		return def, nil
	}
	if v < 1 || v > ceiling {
		return 0, fmt.Errorf("%s must be between 1 and %d", name, ceiling)
	}
	return v, nil
}

// NormalizeALPN validates a TLS application protocol name, defaulting to
// quictransport.DefaultALPN.
func NormalizeALPN(name, alpn string) (string, error) {
	if alpn == "" {
		return quictransport.DefaultALPN, nil
	}
	if len(alpn) > 255 || strings.TrimSpace(alpn) != alpn {
		return "", fmt.Errorf("%s must be 1 to 255 bytes without surrounding spaces", name)
	}
	for i := 0; i < len(alpn); i++ {
		if alpn[i] < 0x21 || alpn[i] > 0x7e {
			return "", fmt.Errorf("%s must be printable ASCII", name)
		}
	}
	return alpn, nil
}
