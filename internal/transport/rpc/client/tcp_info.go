package client

import "time"

// tcpSocketInfo captures kernel-level TCP transport telemetry sampled from the
// underlying socket via getsockopt (TCP_INFO on Linux, TCP_CONNECTION_INFO on
// macOS). Supported is false on platforms or non-TCP sockets where kernel
// telemetry is unavailable.
type tcpSocketInfo struct {
	Supported    bool
	RTT          time.Duration
	RTTVar       time.Duration
	TotalRetrans uint64
	SegsOut      uint64
	SegsIn       uint64
	Unacked      uint64
	SndCwnd      uint64
	DeliveryRate uint64 // bytes/sec when reported by kernel
}
