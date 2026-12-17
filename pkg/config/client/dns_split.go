package client

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	defaultDNSSplitTimeoutSeconds = 3
	maxDNSSplitTimeoutSeconds     = 30
	defaultDNSSplitInFlight       = 256
	maxDNSSplitInFlight           = 1024
	maxDNSSplitCache              = 65536
)

// DNSSplit is the client split-DNS policy. Enabled defaults to false so an
// existing config keeps resolving every name through the tunnel.
type DNSSplit struct {
	Enabled        bool   `json:"enabled,omitempty"`
	DirectServer   string `json:"direct_server,omitempty"`
	BlockRcode     string `json:"block_rcode,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
	MaxInFlight    int    `json:"max_in_flight,omitempty"`
	CacheSize      int    `json:"cache_size,omitempty"`
}

// NormalizeDNSSplit checks bounds and fills defaults. A hostname direct server
// is rejected: resolving it would recurse through the same DNS path.
func NormalizeDNSSplit(in *DNSSplit) (*DNSSplit, error) {
	if in == nil {
		return nil, nil
	}
	out := *in
	if out.Enabled || out.DirectServer != "" {
		addr, err := parseDirectDNSServer(out.DirectServer)
		if err != nil {
			return nil, err
		}
		out.DirectServer = addr
	}
	switch strings.ToLower(strings.TrimSpace(out.BlockRcode)) {
	case "", "nxdomain":
		out.BlockRcode = "nxdomain"
	case "refused":
		out.BlockRcode = "refused"
	default:
		return nil, fmt.Errorf("dns_split.block_rcode must be nxdomain or refused, got %q", in.BlockRcode)
	}
	if out.TimeoutSeconds == 0 {
		if out.Enabled {
			out.TimeoutSeconds = defaultDNSSplitTimeoutSeconds
		}
	} else if out.TimeoutSeconds < 0 || out.TimeoutSeconds > maxDNSSplitTimeoutSeconds {
		return nil, fmt.Errorf("dns_split.timeout_seconds must be between 1 and %d", maxDNSSplitTimeoutSeconds)
	}
	if out.MaxInFlight == 0 {
		if out.Enabled {
			out.MaxInFlight = defaultDNSSplitInFlight
		}
	} else if out.MaxInFlight < 0 || out.MaxInFlight > maxDNSSplitInFlight {
		return nil, fmt.Errorf("dns_split.max_in_flight must be between 1 and %d", maxDNSSplitInFlight)
	}
	if out.CacheSize < 0 || out.CacheSize > maxDNSSplitCache {
		return nil, fmt.Errorf("dns_split.cache_size must be between 0 and %d", maxDNSSplitCache)
	}
	if out.Enabled && out.DirectServer == "" {
		return nil, fmt.Errorf("dns_split.direct_server is required when dns_split is enabled")
	}
	return &out, nil
}

func parseDirectDNSServer(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("dns_split.direct_server is required when dns_split is enabled")
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		ip, ipErr := netip.ParseAddr(raw)
		if ipErr != nil {
			return "", fmt.Errorf("dns_split.direct_server must be an IP or ip:port, got %q", raw)
		}
		return net.JoinHostPort(ip.String(), "53"), nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", fmt.Errorf("dns_split.direct_server must be an IP literal, got %q", raw)
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return "", fmt.Errorf("dns_split.direct_server has an invalid port in %q", raw)
	}
	return net.JoinHostPort(ip.String(), strconv.FormatUint(portNumber, 10)), nil
}
