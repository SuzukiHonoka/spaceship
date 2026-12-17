package client

import "fmt"

// Flow tracker bounds, mirrored from internal/transport so the config package
// stays free of runtime imports.
const (
	DefaultFlowTrackerMaxActive = 4096
	MaxFlowTrackerMaxActive     = 65536
	DefaultFlowTrackerRecent    = 512
	MaxFlowTrackerRecent        = 4096
)

// FlowTracker enables the bounded per-connection registry behind the
// management API's connection list, kill, and activity stream. It is off by
// default: without it no per-flow state is kept.
type FlowTracker struct {
	Enabled bool `json:"enabled,omitempty"`
	// MaxActive caps tracked active flows. Flows beyond it are proxied as
	// usual but not tracked. Default 4096, at most 65536.
	MaxActive int `json:"max_active,omitempty"`
	// Recent is the size of the ring of closed flows. Default 512, at most 4096.
	Recent int `json:"recent,omitempty"`
}

// NormalizeFlowTracker checks bounds and fills defaults. A nil section is a
// disabled tracker.
func NormalizeFlowTracker(in *FlowTracker) (FlowTracker, error) {
	if in == nil {
		return FlowTracker{}, nil
	}
	out := *in
	switch {
	case out.MaxActive == 0:
		out.MaxActive = DefaultFlowTrackerMaxActive
	case out.MaxActive < 0 || out.MaxActive > MaxFlowTrackerMaxActive:
		return FlowTracker{}, fmt.Errorf("flow_tracker.max_active must be between 1 and %d", MaxFlowTrackerMaxActive)
	}
	switch {
	case out.Recent == 0:
		out.Recent = DefaultFlowTrackerRecent
	case out.Recent < 0 || out.Recent > MaxFlowTrackerRecent:
		return FlowTracker{}, fmt.Errorf("flow_tracker.recent must be between 1 and %d", MaxFlowTrackerRecent)
	}
	return out, nil
}
