//go:build darwin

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
		info    *unix.TCPConnectionInfo
		sockErr error
	)
	if err := raw.Control(func(fd uintptr) {
		maxInt := uintptr(^uint(0) >> 1)
		if fd > maxInt {
			return
		}
		info, sockErr = unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO) // #nosec G115 -- bounded above
	}); err != nil || sockErr != nil || info == nil {
		return tcpSocketInfo{}
	}

	return tcpSocketInfo{
		Supported:    true,
		RTT:          time.Duration(info.Srtt) * time.Millisecond,
		RTTVar:       time.Duration(info.Rttvar) * time.Millisecond,
		TotalRetrans: info.Txretransmitpackets,
		SegsOut:      info.Txpackets,
		SegsIn:       info.Rxpackets,
		Unacked:      uint64(info.Snd_sbbytes),
		SndCwnd:      uint64(info.Snd_cwnd),
	}
}

func applyTCPUserTimeout(net.Conn, time.Duration) {}
