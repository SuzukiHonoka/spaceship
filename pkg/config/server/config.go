package server

type Server struct {
	Listen        string         `json:"listen"`
	SSL           *SSL           `json:"ssl,omitempty"`
	Path          string         `json:"path,omitempty"` // grpc service name
	Users         Users          `json:"users"`
	Buffer        uint16         `json:"buffer,omitempty"`  // transport buffer size in KB, up to 65535
	IPv6          bool           `json:"ipv6,omitempty"`    // enable ipv6 in tcp network, disable by default
	Forward       string         `json:"forward,omitempty"` // extra forward-proxy
	DNSExchange   *DNSExchange   `json:"dns_exchange,omitempty"`
	ProxySessions *ProxySessions `json:"proxy_sessions,omitempty"`
	// Fallback is an optional decoy for active probes. It requires ssl.
	// Leave it unset to keep the native grpc.Serve path.
	Fallback *Fallback `json:"fallback,omitempty"`
	// QUIC adds an optional QUIC listener next to the gRPC one.
	QUIC *QUIC `json:"quic,omitempty"`
}
