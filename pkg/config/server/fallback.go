package server

import (
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"time"
)

const (
	defaultFallbackDialTimeoutSeconds = 5
	maxFallbackDialTimeoutSeconds     = 30
	defaultFallbackMaxConcurrent      = 512
	maxFallbackMaxConcurrent          = 4096
	defaultFallbackHandshake          = 10 * time.Second
)

// Fallback is the decoy in front of a native TLS server. Addr is a local
// HTTP origin. TLS means that origin itself speaks TLS.
type Fallback struct {
	Addr               string `json:"addr"`
	TLS                bool   `json:"tls,omitempty"`
	ServerName         string `json:"server_name,omitempty"`
	DialTimeoutSeconds int    `json:"dial_timeout_seconds,omitempty"`
	MaxConcurrent      int    `json:"max_concurrent,omitempty"`
	MinTLSVersion      string `json:"min_tls_version,omitempty"`
}

// NormalizeFallback checks the decoy address and fills bounds. The caller
// still has to require ssl; this function does not see the certificate.
func NormalizeFallback(in *Fallback) (*Fallback, error) {
	if in == nil {
		return nil, nil
	}
	out := *in
	host, port, err := net.SplitHostPort(out.Addr)
	if err != nil || host == "" {
		return nil, fmt.Errorf("fallback.addr must be host:port, got %q", in.Addr)
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return nil, fmt.Errorf("fallback.addr has an invalid port in %q", in.Addr)
	}
	out.Addr = net.JoinHostPort(host, strconv.FormatUint(portNumber, 10))
	if out.DialTimeoutSeconds == 0 {
		out.DialTimeoutSeconds = defaultFallbackDialTimeoutSeconds
	} else if out.DialTimeoutSeconds < 0 || out.DialTimeoutSeconds > maxFallbackDialTimeoutSeconds {
		return nil, fmt.Errorf("fallback.dial_timeout_seconds must be between 1 and %d", maxFallbackDialTimeoutSeconds)
	}
	if out.MaxConcurrent == 0 {
		out.MaxConcurrent = defaultFallbackMaxConcurrent
	} else if out.MaxConcurrent < 0 || out.MaxConcurrent > maxFallbackMaxConcurrent {
		return nil, fmt.Errorf("fallback.max_concurrent must be between 1 and %d", maxFallbackMaxConcurrent)
	}
	switch out.MinTLSVersion {
	case "", "1.2":
		out.MinTLSVersion = "1.2"
	case "1.3":
	default:
		return nil, fmt.Errorf("fallback.min_tls_version must be 1.2 or 1.3, got %q", in.MinTLSVersion)
	}
	return &out, nil
}

// MinVersion maps the configured string to a tls.Version constant.
func (f *Fallback) MinVersion() uint16 {
	if f != nil && f.MinTLSVersion == "1.3" {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}

// DialTimeout is the decoy dial and response-header budget.
func (f *Fallback) DialTimeout() time.Duration {
	seconds := defaultFallbackDialTimeoutSeconds
	if f != nil && f.DialTimeoutSeconds > 0 {
		seconds = f.DialTimeoutSeconds
	}
	return time.Duration(seconds) * time.Second
}

// HandshakeTimeout bounds the client TLS handshake before a connection is
// classified as HTTP/1.1 or HTTP/2.
func (f *Fallback) HandshakeTimeout() time.Duration {
	return defaultFallbackHandshake
}
