//go:build linux

package client

import (
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func readTCPSocketInfo(conn net.Conn) tcpSocketInfo {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return tcpSocketInfo{}
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return tcpSocketInfo{}
	}

	var (
		info    *unix.TCPInfo
		sockErr error
	)
	if err := raw.Control(func(fd uintptr) {
		maxInt := uintptr(^uint(0) >> 1)
		if fd > maxInt {
			return
		}
		info, sockErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) // #nosec G115 -- bounded above
	}); err != nil || sockErr != nil || info == nil {
		return tcpSocketInfo{}
	}

	segsOut := uint64(info.Segs_out)
	if segsOut == 0 {
		segsOut = uint64(info.Data_segs_out)
	}
	return tcpSocketInfo{
		Supported:    true,
		RTT:          time.Duration(info.Rtt) * time.Microsecond,
		RTTVar:       time.Duration(info.Rttvar) * time.Microsecond,
		TotalRetrans: uint64(info.Total_retrans),
		SegsOut:      segsOut,
		SegsIn:       uint64(info.Segs_in),
		Unacked:      uint64(info.Unacked),
		SndCwnd:      uint64(info.Snd_cwnd),
		DeliveryRate: info.Delivery_rate,
	}
}

// applyTCPUserTimeout sets TCP_USER_TIMEOUT directly on the raw TCP socket
// before trackedConn wraps it. grpc-go's internal SetTCPUserTimeout only acts
// when the dialed net.Conn is a bare *net.TCPConn, so wrapping it without this
// call would silently disable TCP_USER_TIMEOUT on Linux clients.
func applyTCPUserTimeout(conn net.Conn, timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return
	}
	ms := timeout.Milliseconds()
	maxInt := int64(^uint(0) >> 1)
	if ms <= 0 || ms > maxInt {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		maxFD := uintptr(^uint(0) >> 1)
		if fd > maxFD {
			return
		}
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(ms)) // #nosec G115 -- bounded above
	})
}
