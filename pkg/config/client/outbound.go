package client

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	defaultGroupProbeSeconds  = 60
	maxGroupProbeSeconds      = 3600
	defaultGroupFailThreshold = 3
	maxGroupFailThreshold     = 10
	defaultURLTestTolerance   = 30 * time.Millisecond
)

// Outbound is one named tunnel endpoint. The legacy server_addr and uuid
// pair is the outbound tagged "proxy" and is not repeated here.
type Outbound struct {
	ServerAddr     string `json:"server_addr"`
	Host           string `json:"host,omitempty"`
	UUID           string `json:"uuid"`
	EnableTLS      bool   `json:"tls"`
	TLSFingerprint string `json:"tls_fingerprint,omitempty"`
	Mux            uint8  `json:"mux"`
	Pool           *Pool  `json:"pool,omitempty"`
	// Transport is "grpc" (default) or "quic".
	Transport string `json:"transport,omitempty"`
	QUIC      *QUIC  `json:"quic,omitempty"`
}

// OutboundGroup selects among outbound tags. Members may name outbounds or
// other groups. Cycles are rejected.
type OutboundGroup struct {
	Type                 string   `json:"type"`
	Members              []string `json:"members"`
	ProbeIntervalSeconds int      `json:"probe_interval_seconds,omitempty"`
	FailThreshold        int      `json:"fail_threshold,omitempty"`
	ToleranceMS          int      `json:"tolerance_ms,omitempty"`
}

// NormalizedOutbounds is the validated client outbound section.
type NormalizedOutbounds struct {
	Outbounds       map[string]*Outbound
	Groups          map[string]*OutboundGroup
	DefaultOutbound string
}

// NormalizeOutbounds checks tags, reserved names, membership, and cycles.
// An empty section returns nil. serverAddr reports whether the legacy proxy
// tag is already taken by server_addr.
func NormalizeOutbounds(out map[string]*Outbound, groups map[string]*OutboundGroup, defaultOutbound, serverAddr string, routeDestinations []string) (*NormalizedOutbounds, error) {
	if len(out) == 0 && len(groups) == 0 && defaultOutbound == "" {
		if err := checkRouteDestinations(routeDestinations, nil); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if len(out) == 0 && (len(groups) > 0 || defaultOutbound != "") {
		return nil, fmt.Errorf("outbounds are required when outbound groups or default_outbound are set")
	}
	names := make(map[string]struct{}, len(out)+len(groups)+1)
	if serverAddr != "" {
		names["proxy"] = struct{}{}
	}
	keys := make([]string, 0, len(out))
	for tag := range out {
		keys = append(keys, tag)
	}
	sort.Strings(keys)
	normalized := make(map[string]*Outbound, len(out))
	for _, tag := range keys {
		if err := checkTag(tag); err != nil {
			return nil, err
		}
		if _, exists := names[tag]; exists {
			return nil, fmt.Errorf("outbound tag %q is already used", tag)
		}
		spec := out[tag]
		if spec == nil {
			return nil, fmt.Errorf("outbound %q is empty", tag)
		}
		if strings.TrimSpace(spec.ServerAddr) == "" || strings.TrimSpace(spec.UUID) == "" {
			return nil, fmt.Errorf("outbound %q requires server_addr and uuid", tag)
		}
		cp := *spec
		if spec.Pool != nil {
			pool := *spec.Pool
			cp.Pool = &pool
		}
		names[tag] = struct{}{}
		normalized[tag] = &cp
	}
	gkeys := make([]string, 0, len(groups))
	for tag := range groups {
		gkeys = append(gkeys, tag)
	}
	sort.Strings(gkeys)
	normalizedGroups := make(map[string]*OutboundGroup, len(groups))
	for _, tag := range gkeys {
		if err := checkTag(tag); err != nil {
			return nil, err
		}
		if _, exists := names[tag]; exists {
			return nil, fmt.Errorf("outbound group %q collides with another tag", tag)
		}
		spec := groups[tag]
		if spec == nil {
			return nil, fmt.Errorf("outbound group %q is empty", tag)
		}
		if len(spec.Members) == 0 {
			return nil, fmt.Errorf("outbound group %q has no members", tag)
		}
		switch spec.Type {
		case "selector", "failover", "urltest":
		default:
			return nil, fmt.Errorf("outbound group %q type %q must be selector, failover, or urltest", tag, spec.Type)
		}
		cp := *spec
		cp.Members = append([]string(nil), spec.Members...)
		if cp.ProbeIntervalSeconds == 0 {
			cp.ProbeIntervalSeconds = defaultGroupProbeSeconds
		} else if cp.ProbeIntervalSeconds < 1 || cp.ProbeIntervalSeconds > maxGroupProbeSeconds {
			return nil, fmt.Errorf("outbound group %q probe_interval_seconds must be between 1 and %d", tag, maxGroupProbeSeconds)
		}
		if cp.FailThreshold == 0 {
			cp.FailThreshold = defaultGroupFailThreshold
		} else if cp.FailThreshold < 1 || cp.FailThreshold > maxGroupFailThreshold {
			return nil, fmt.Errorf("outbound group %q fail_threshold must be between 1 and %d", tag, maxGroupFailThreshold)
		}
		if cp.ToleranceMS == 0 {
			cp.ToleranceMS = int(defaultURLTestTolerance / time.Millisecond)
		} else if cp.ToleranceMS < 0 || cp.ToleranceMS > 10_000 {
			return nil, fmt.Errorf("outbound group %q tolerance_ms is out of range", tag)
		}
		names[tag] = struct{}{}
		normalizedGroups[tag] = &cp
	}
	for _, tag := range gkeys {
		for _, member := range normalizedGroups[tag].Members {
			if _, ok := normalized[member]; ok {
				continue
			}
			if _, ok := normalizedGroups[member]; ok {
				continue
			}
			if serverAddr != "" && member == "proxy" {
				continue
			}
			return nil, fmt.Errorf("outbound group %q member %q is not declared", tag, member)
		}
	}
	if err := groupCycles(normalizedGroups); err != nil {
		return nil, err
	}
	def := strings.TrimSpace(defaultOutbound)
	if def == "" {
		if _, ok := names["proxy"]; ok {
			def = "proxy"
		} else if len(normalized) > 0 {
			return nil, fmt.Errorf("default_outbound is required when no legacy server_addr is set")
		}
	} else if _, ok := names[def]; !ok {
		return nil, fmt.Errorf("default_outbound %q is not declared", def)
	}
	if err := checkRouteDestinations(routeDestinations, names); err != nil {
		return nil, err
	}
	return &NormalizedOutbounds{
		Outbounds:       normalized,
		Groups:          normalizedGroups,
		DefaultOutbound: def,
	}, nil
}

func checkRouteDestinations(destinations []string, names map[string]struct{}) error {
	for i, destination := range destinations {
		if destination == "" {
			return fmt.Errorf("route %d destination is empty", i)
		}
		switch destination {
		case "direct", "block", "blackhole", "forward":
			continue
		case "proxy":
			// No outbound section keeps the legacy proxy pool. Once outbounds
			// exist, proxy is valid only as server_addr or a declared tag.
			if names == nil {
				continue
			}
			if _, ok := names[destination]; ok {
				continue
			}
			return fmt.Errorf("route %d destination %q is not a known outbound or group", i, destination)
		}
		if _, ok := names[destination]; !ok {
			return fmt.Errorf("route %d destination %q is not a known outbound or group", i, destination)
		}
	}
	return nil
}

func checkTag(tag string) error {
	if tag == "" || strings.ContainsAny(tag, " \t\r\n") {
		return fmt.Errorf("outbound tag %q is empty or contains whitespace", tag)
	}
	switch tag {
	case "direct", "block", "blackhole", "forward":
		return fmt.Errorf("outbound tag %q is reserved", tag)
	}
	return nil
}

func groupCycles(groups map[string]*OutboundGroup) error {
	visiting := make(map[string]bool)
	visited := make(map[string]bool)
	var walk func(string) error
	walk = func(tag string) error {
		if visited[tag] {
			return nil
		}
		if visiting[tag] {
			return fmt.Errorf("outbound group cycle at %q", tag)
		}
		g := groups[tag]
		if g == nil {
			return nil
		}
		visiting[tag] = true
		for _, member := range g.Members {
			if _, ok := groups[member]; !ok {
				continue
			}
			if err := walk(member); err != nil {
				return err
			}
		}
		delete(visiting, tag)
		visited[tag] = true
		return nil
	}
	keys := make([]string, 0, len(groups))
	for tag := range groups {
		keys = append(keys, tag)
	}
	sort.Strings(keys)
	for _, tag := range keys {
		if err := walk(tag); err != nil {
			return err
		}
	}
	return nil
}
