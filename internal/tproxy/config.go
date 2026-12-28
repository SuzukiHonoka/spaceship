package tproxy

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	clientcfg "github.com/SuzukiHonoka/spaceship/v2/pkg/config/client"
)

var (
	// ErrUnsupported is returned when transparent TPROXY is enabled on a
	// platform that cannot provide Linux's IP_TRANSPARENT / IP_RECVORIGDSTADDR
	// socket options.
	ErrUnsupported = errors.New("transparent tproxy is only supported on Linux")

	// ErrInvalidOriginalDestination means the kernel returned an address that
	// cannot be used as a TCP or UDP target.
	ErrInvalidOriginalDestination = errors.New("tproxy: invalid original destination")

	// ErrTPROXYLoop means traffic was sent directly to the TPROXY listener, or
	// a firewall rule redirected the listener back into itself.
	ErrTPROXYLoop = errors.New("tproxy: original destination is the tproxy listener")

	// ErrInvalidMaxConnections means the configured TCP session limit is
	// outside 0..MaxConnectionsLimit. Zero selects DefaultMaxConnections.
	ErrInvalidMaxConnections = errors.New("tproxy: max_connections is out of range")

	// ErrInvalidMaxUDPSessions means the configured UDP session limit is
	// outside 0..MaxUDPSessionsLimit. Zero selects DefaultMaxUDPSessions.
	ErrInvalidMaxUDPSessions = errors.New("tproxy: max_udp_sessions is out of range")

	// ErrInvalidNetwork means tproxy.network is not "", "both", "tcp", or "udp".
	ErrInvalidNetwork = errors.New("tproxy: unsupported network")

	// ErrInvalidUDPMapping means tproxy.udp_mapping is not "", "eim", "ad", or "apd".
	ErrInvalidUDPMapping = errors.New("tproxy: unsupported udp_mapping")

	// ErrInvalidUDPFiltering means tproxy.udp_filtering is not "", "eif", "ad", or "apd".
	ErrInvalidUDPFiltering = errors.New("tproxy: unsupported udp_filtering")

	// ErrInvalidUDPIdleTimeout means tproxy.udp_idle_timeout_seconds is negative
	// or overflows time.Duration.
	ErrInvalidUDPIdleTimeout = errors.New("tproxy: invalid udp_idle_timeout")
)

const (
	DefaultMaxConnections = 1024
	MaxConnectionsLimit   = 1 << 16

	DefaultMaxUDPSessions = 1024
	MaxUDPSessionsLimit   = 1 << 16

	DefaultUDPIdleTimeout = 60 * time.Second
)

// NetworkMode selects which transport protocols a TPROXY server listens on.
type NetworkMode string

const (
	NetworkBoth NetworkMode = "both"
	NetworkTCP  NetworkMode = "tcp"
	NetworkUDP  NetworkMode = "udp"
)

func (m NetworkMode) tcpEnabled() bool {
	return m == "" || m == NetworkBoth || m == NetworkTCP
}

func (m NetworkMode) udpEnabled() bool {
	return m == "" || m == NetworkBoth || m == NetworkUDP
}

// UDPMappingMode selects RFC 4787 UDP NAT mapping behavior.
type UDPMappingMode string

const (
	UDPMappingEIM UDPMappingMode = "eim"
	UDPMappingAD  UDPMappingMode = "ad"
	UDPMappingAPD UDPMappingMode = "apd"
)

// UDPFilteringMode selects RFC 4787 UDP NAT filtering behavior.
type UDPFilteringMode string

const (
	UDPFilteringEIF UDPFilteringMode = "eif"
	UDPFilteringAD  UDPFilteringMode = "ad"
	UDPFilteringAPD UDPFilteringMode = "apd"
)

func (m UDPFilteringMode) transportFiltering() transport.PacketFiltering {
	switch m {
	case UDPFilteringAD:
		return transport.PacketFilteringAD
	case UDPFilteringAPD:
		return transport.PacketFilteringAPD
	default:
		return transport.PacketFilteringEIF
	}
}

// Config controls the transparent TPROXY listener.
type Config struct {
	// Network selects "both" (default), "tcp", or "udp".
	Network NetworkMode
	// MaxConnections bounds accepted TCP sessions and their proxy goroutines.
	// Zero selects DefaultMaxConnections.
	MaxConnections int
	// MaxUDPSessions bounds concurrent UDP sessions. At the cap, a new flow
	// replaces the least recently active UDP session. Zero selects
	// DefaultMaxUDPSessions.
	MaxUDPSessions int
	// UDPIdleTimeout closes a UDP session after this long without traffic in
	// either direction. Zero selects DefaultUDPIdleTimeout.
	UDPIdleTimeout time.Duration
	// UDPMapping selects RFC 4787 NAT mapping ("eim", "ad", "apd"). Empty
	// defaults to "eim".
	UDPMapping UDPMappingMode
	// UDPFiltering selects RFC 4787 NAT filtering ("eif", "ad", "apd"). Empty
	// defaults to "eif".
	UDPFiltering UDPFilteringMode
}

// ValidateMaxConnections reports whether limit is within 0..MaxConnectionsLimit.
func ValidateMaxConnections(limit int) error {
	if limit < 0 || limit > MaxConnectionsLimit {
		return fmt.Errorf("%w: must be between 0 and %d: %d", ErrInvalidMaxConnections, MaxConnectionsLimit, limit)
	}
	return nil
}

// ValidateMaxUDPSessions reports whether limit is within 0..MaxUDPSessionsLimit.
func ValidateMaxUDPSessions(limit int) error {
	if limit < 0 || limit > MaxUDPSessionsLimit {
		return fmt.Errorf("%w: must be between 0 and %d: %d", ErrInvalidMaxUDPSessions, MaxUDPSessionsLimit, limit)
	}
	return nil
}

// NormalizeConfig validates cfg and fills zero-valued defaults.
func NormalizeConfig(cfg Config) (Config, error) {
	cfg.Network = NetworkMode(strings.ToLower(strings.TrimSpace(string(cfg.Network))))
	if cfg.Network == "" {
		cfg.Network = NetworkBoth
	}
	switch cfg.Network {
	case NetworkBoth, NetworkTCP, NetworkUDP:
	default:
		return Config{}, fmt.Errorf("%w %q (want \"both\", \"tcp\", or \"udp\")", ErrInvalidNetwork, cfg.Network)
	}

	if err := ValidateMaxConnections(cfg.MaxConnections); err != nil {
		return Config{}, err
	}
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = DefaultMaxConnections
	}

	if err := ValidateMaxUDPSessions(cfg.MaxUDPSessions); err != nil {
		return Config{}, err
	}
	if cfg.MaxUDPSessions == 0 {
		cfg.MaxUDPSessions = DefaultMaxUDPSessions
	}

	if cfg.UDPIdleTimeout < 0 {
		return Config{}, fmt.Errorf("%w: must be positive: %s", ErrInvalidUDPIdleTimeout, cfg.UDPIdleTimeout)
	}
	if cfg.UDPIdleTimeout == 0 {
		cfg.UDPIdleTimeout = DefaultUDPIdleTimeout
	}

	cfg.UDPMapping = UDPMappingMode(strings.ToLower(strings.TrimSpace(string(cfg.UDPMapping))))
	if cfg.UDPMapping == "" {
		cfg.UDPMapping = UDPMappingEIM
	}
	switch cfg.UDPMapping {
	case UDPMappingEIM, UDPMappingAD, UDPMappingAPD:
	default:
		return Config{}, fmt.Errorf("%w %q (want \"eim\", \"ad\", or \"apd\")", ErrInvalidUDPMapping, cfg.UDPMapping)
	}

	cfg.UDPFiltering = UDPFilteringMode(strings.ToLower(strings.TrimSpace(string(cfg.UDPFiltering))))
	if cfg.UDPFiltering == "" {
		cfg.UDPFiltering = UDPFilteringEIF
	}
	switch cfg.UDPFiltering {
	case UDPFilteringEIF, UDPFilteringAD, UDPFilteringAPD:
	default:
		return Config{}, fmt.Errorf("%w %q (want \"eif\", \"ad\", or \"apd\")", ErrInvalidUDPFiltering, cfg.UDPFiltering)
	}

	return cfg, nil
}

// FromClientConfig converts the public JSON config into a validated runtime
// Config. Nil raw selects all built-in defaults.
func FromClientConfig(raw *clientcfg.TPROXY) (Config, error) {
	if raw == nil {
		return NormalizeConfig(Config{})
	}
	if raw.UDPIdleTimeoutSeconds < 0 {
		return Config{}, fmt.Errorf("%w: udp_idle_timeout_seconds must be non-negative: %d",
			ErrInvalidUDPIdleTimeout, raw.UDPIdleTimeoutSeconds)
	}
	if int64(raw.UDPIdleTimeoutSeconds) > int64(^uint64(0)>>1)/int64(time.Second) {
		return Config{}, fmt.Errorf("%w: udp_idle_timeout_seconds exceeds maximum duration: %d",
			ErrInvalidUDPIdleTimeout, raw.UDPIdleTimeoutSeconds)
	}
	return NormalizeConfig(Config{
		Network:        NetworkMode(raw.Network),
		MaxConnections: raw.MaxConnections,
		MaxUDPSessions: raw.MaxUDPSessions,
		UDPIdleTimeout: time.Duration(raw.UDPIdleTimeoutSeconds) * time.Second,
		UDPMapping:     UDPMappingMode(raw.UDPMapping),
		UDPFiltering:   UDPFilteringMode(raw.UDPFiltering),
	})
}
