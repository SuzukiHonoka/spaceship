//go:build !linux && !darwin

package client

import (
	"net"
	"time"
)

func readTCPSocketInfo(net.Conn) tcpSocketInfo {
	return tcpSocketInfo{}
}

func applyTCPUserTimeout(net.Conn, time.Duration) {}
