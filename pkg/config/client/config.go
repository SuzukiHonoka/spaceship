package client

import (
	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
)

type Client struct {
	ServerAddr      string    `json:"server_addr"`
	Host            string    `json:"host,omitempty"`
	UUID            string    `json:"uuid"` // user id
	ListenSocks     string    `json:"listen_socks,omitempty"`
	ListenSocksUnix string    `json:"listen_socks_unix,omitempty"`
	ListenHttp      string    `json:"listen_http,omitempty"`
	ListenRedirect  string    `json:"listen_redirect,omitempty"` // Linux TCP transparent REDIRECT listener
	Redirect        *Redirect `json:"redirect,omitempty"`
	ListenTPROXY    string    `json:"listen_tproxy,omitempty"` // Linux TCP+UDP transparent TPROXY listener
	TPROXY          *TPROXY   `json:"tproxy,omitempty"`
	TUN             *TUN      `json:"tun,omitempty"`
	ListenDns       string    `json:"listen_dns,omitempty"`
	BasicAuth       []string  `json:"basic_auth,omitempty"` // user:password
	// Mux controls the warm minimum of persistent gRPC connections. A non-zero
	// pool grows on demand up to the uint8 ceiling when wrappers reach the native
	// server stream limit. Zero keeps legacy unpooled behavior unless TUN is
	// enabled, in which case Apply selects a safe persistent minimum.
	Mux       uint8 `json:"mux"`
	EnableTLS bool  `json:"tls"`
	// TLSFingerprint selects the uTLS ClientHello fingerprint used when TLS is
	// enabled: "chrome" (default), "firefox", "safari", "edge", "ios",
	// "randomized", or "none"/"golang" for Go's standard crypto/tls.
	TLSFingerprint string `json:"tls_fingerprint,omitempty"`
	// Transport carries the legacy server_addr outbound over "grpc" (default)
	// or "quic". QUIC tunes that outbound and is the default tuning for named
	// outbounds using transport quic without a quic section of their own.
	Transport string        `json:"transport,omitempty"`
	QUIC      *QUIC         `json:"quic,omitempty"`
	Routes    router.Routes `json:"route,omitempty"`
	// IdleTimeout is gRPC connection idle timeout in seconds.
	// For decoded JSON, omission keeps the transport default and explicit 0
	// disables the timeout. The int type is retained for source compatibility.
	IdleTimeout  int  `json:"idle_timeout,omitempty"`
	BlockIPv6DNS bool `json:"block_ipv6_dns,omitempty"` // block IPv6 DNS queries (AAAA records)
	// UDP tunes the SOCKS5 UDP ASSOCIATE relay. Omit the whole section to keep
	// UDP enabled with built-in defaults.
	UDP   *UDP   `json:"udp,omitempty"`
	SOCKS *SOCKS `json:"socks,omitempty"`
	// Pool configures gRPC connection health detection and proactive rotation.
	// Omit the section to keep reactive degradation detection enabled with
	// built-in defaults and proactive age/volume rotation disabled.
	Pool *Pool `json:"pool,omitempty"`
	// DNSSplit routes DNS by domain rules. Nil or enabled false keeps every
	// query on the tunnel resolver.
	DNSSplit *DNSSplit `json:"dns_split,omitempty"`
	// Outbounds are named tunnel endpoints. The legacy server_addr and uuid
	// remain the outbound tagged "proxy".
	Outbounds map[string]*Outbound `json:"outbounds,omitempty"`
	// OutboundGroups select or fail over among outbound tags.
	OutboundGroups map[string]*OutboundGroup `json:"outbound_groups,omitempty"`
	// DefaultOutbound is the tag ModeGlobal uses. Empty keeps "proxy" when
	// that tag exists.
	DefaultOutbound string `json:"default_outbound,omitempty"`
	// RuleSets are named match lists referenced by route.rule_set.
	RuleSets map[string]*RuleSet `json:"rule_sets,omitempty"`
	// FlowTracker enables per-connection tracking for the management API.
	FlowTracker *FlowTracker `json:"flow_tracker,omitempty"`
}

// Pool configures client gRPC connection health monitoring and graceful
// drain-and-replace rotation against ISP throttling and stateful DPI.
// Zero-valued numeric fields select safe built-in defaults.
type Pool struct {
	// DisableDegradationDetection turns off reactive TCP degradation detection
	// and automatic drain-and-replace.
	DisableDegradationDetection bool `json:"disable_degradation_detection,omitempty"`
	// MaxConnAge enables proactive drain-and-replace once a TCP connection
	// exceeds this lifetime in seconds (jittered ±20%). Zero disables it.
	MaxConnAge int `json:"max_conn_age,omitempty"`
	// MaxConnBytesMiB enables proactive drain-and-replace once a TCP connection
	// transfers this many MiB (Tx+Rx, jittered ±20%). Zero disables it.
	MaxConnBytesMiB int `json:"max_conn_bytes_mib,omitempty"`
	// DrainTimeout bounds how many seconds a degraded draining connection waits
	// for active streams to finish before forced close. Zero drains passively
	// until in-flight streams finish naturally (dead peers are still reaped by
	// gRPC keepalive and TCP_USER_TIMEOUT).
	DrainTimeout int `json:"drain_timeout,omitempty"`
}

// SOCKS bounds accepted sessions and the greeting/authentication/request phase.
// HandshakeTimeout is in seconds. Zero fields select safe built-in defaults.
type SOCKS struct {
	MaxConnections   int `json:"max_connections,omitempty"`
	HandshakeTimeout int `json:"handshake_timeout,omitempty"`
}

// Redirect configures the Linux TCP transparent redirect listener. Zero-valued
// limits select safe built-in defaults.
type Redirect struct {
	// MaxConnections bounds accepted TCP sessions and proxy goroutines.
	MaxConnections int `json:"max_connections,omitempty"`
	// BypassMark is applied with SO_MARK to Spaceship's own outbound sockets so
	// an OUTPUT-chain REDIRECT rule can exempt them with `-m mark`. Unlike
	// `-m owner --uid-owner`, that exemption still works when Spaceship runs as
	// root. Without it, an unexempted OUTPUT rule makes the listener
	// recursively capture its own egress.
	//
	// Omitting the field enables the default mark, because that recursion is
	// the most damaging way to misconfigure this listener. Setting it to 0
	// disables marking explicitly, which a LAN-only PREROUTING deployment may
	// prefer since nothing there captures locally-originated traffic. When the
	// mark is only defaulted and the process lacks the capability to apply it,
	// startup warns and continues unmarked rather than failing; an explicit
	// value is treated as a requirement and fails instead.
	//
	// When TUN is also enabled its mark is inherited; setting a different value
	// here is rejected because a process has exactly one outbound mark.
	BypassMark *uint32 `json:"bypass_mark,omitempty"`
}

// TPROXY configures the Linux transparent TPROXY listener (IP_TRANSPARENT /
// IP_RECVORIGDSTADDR) for TCP and UDP traffic. Zero-valued limits select safe
// built-in defaults.
type TPROXY struct {
	// Network selects which transport protocols to serve: "" or "both"
	// (default, TCP + UDP), "tcp" (TCP only), or "udp" (UDP only).
	Network string `json:"network,omitempty"`
	// MaxConnections bounds accepted TCP sessions and their proxy goroutines.
	MaxConnections int `json:"max_connections,omitempty"`
	// MaxUDPSessions bounds concurrent UDP sessions. At the cap, a new flow
	// replaces the least recently active UDP session.
	MaxUDPSessions int `json:"max_udp_sessions,omitempty"`
	// UDPIdleTimeoutSeconds closes an idle UDP session after this many seconds
	// without traffic in either direction. Zero selects 60s.
	UDPIdleTimeoutSeconds int `json:"udp_idle_timeout_seconds,omitempty"`
	// UDPMapping selects RFC 4787 UDP NAT mapping behavior: "eim" (default,
	// Endpoint-Independent Mapping / Full Cone), "ad" (Address-Dependent), or
	// "apd" (Address-and-Port-Dependent / 4-tuple).
	UDPMapping string `json:"udp_mapping,omitempty"`
	// UDPFiltering selects RFC 4787 UDP NAT filtering behavior: "eif" (default,
	// Endpoint-Independent Filtering / Full Cone), "ad" (Address-Dependent), or
	// "apd" (Address-and-Port-Dependent).
	UDPFiltering string `json:"udp_filtering,omitempty"`
	// BypassMark is applied with SO_MARK to Spaceship's own outbound sockets
	// and transparent UDP reply sockets so OUTPUT-chain mangle rules can exempt
	// them with `-m mark`. Omitting the field enables the default mark (21328 /
	// 0x5350); setting it to 0 disables marking explicitly. When TUN or
	// redirect also configures an explicit mark, conflicting values are
	// rejected because a process has exactly one outbound mark.
	BypassMark *uint32 `json:"bypass_mark,omitempty"`
}

// UDP configures the SOCKS5 UDP ASSOCIATE relay. Every numeric field is
// optional; zero selects the built-in default.
//
// The limits exist because each association owns a client-facing socket and a
// worker pool, and each NAT entry owns an outbound socket plus a reverse-relay
// goroutine holding a ~64KB buffer for the flow's lifetime. MaxNATEntriesTotal
// is therefore the dominant memory term — roughly 64KB per entry — so raise it
// deliberately rather than by reflex.
type UDP struct {
	// Disable makes UDP ASSOCIATE report "command not supported", so clients
	// fall back to TCP. Use this to turn the feature off without downgrading.
	Disable bool `json:"disable,omitempty"`
	// MaxAssociations bounds concurrent associations process-wide;
	// MaxAssociationsPerClient bounds them for a single client IP.
	MaxAssociations          int `json:"max_associations,omitempty"`
	MaxAssociationsPerClient int `json:"max_associations_per_client,omitempty"`
	// MaxNATEntries bounds outbound sockets a single association may open.
	// MaxNATEntriesTotal and MaxNATEntriesPerClient bound them process-wide and
	// for a single client IP.
	MaxNATEntries          int `json:"max_nat_entries,omitempty"`
	MaxNATEntriesTotal     int `json:"max_nat_entries_total,omitempty"`
	MaxNATEntriesPerClient int `json:"max_nat_entries_per_client,omitempty"`
}
