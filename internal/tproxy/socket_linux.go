//go:build linux

package tproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"golang.org/x/sys/unix"
)

// Supported reports whether this binary can serve Linux netfilter TPROXY
// traffic.
func Supported() bool {
	return true
}

func setTransparentOpt(fd int, isV6 bool) error {
	if isV6 {
		if err := unix.SetsockoptInt(fd, unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1); err != nil {
			// Kernels predating Linux 4.18 only expose IP_TRANSPARENT under SOL_IP.
			if !errors.Is(err, unix.ENOPROTOOPT) && !errors.Is(err, unix.EOPNOTSUPP) {
				return fmt.Errorf("set IPV6_TRANSPARENT: %w", err)
			}
			if fallbackErr := unix.SetsockoptInt(fd, unix.SOL_IP, unix.IP_TRANSPARENT, 1); fallbackErr != nil {
				return fmt.Errorf("set IP_TRANSPARENT: %w", fallbackErr)
			}
		}
		return nil
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_IP, unix.IP_TRANSPARENT, 1); err != nil {
		return fmt.Errorf("set IP_TRANSPARENT: %w", err)
	}
	return nil
}

func setRecvOrigDstOpt(fd int, isV6 bool) error {
	if isV6 {
		if err := unix.SetsockoptInt(fd, unix.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, 1); err != nil {
			return fmt.Errorf("set IPV6_RECVORIGDSTADDR: %w", err)
		}
		// Dual-stack AF_INET6 sockets deliver IPv4 original destinations via
		// IP_ORIGDSTADDR; ignore failures when the socket is IPv6-only.
		_ = unix.SetsockoptInt(fd, unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1)
		return nil
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1); err != nil {
		return fmt.Errorf("set IP_RECVORIGDSTADDR: %w", err)
	}
	return nil
}

func tproxyTCPControl(network, _ string, raw syscall.RawConn) error {
	isV6 := strings.HasSuffix(network, "6")
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		socketFD, err := checkedSocketDescriptor(fd)
		if err != nil {
			socketErr = err
			return
		}
		if err := unix.SetsockoptInt(socketFD, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
			socketErr = fmt.Errorf("set SO_REUSEADDR: %w", err)
			return
		}
		if err := setTransparentOpt(socketFD, isV6); err != nil {
			socketErr = err
		}
	}); err != nil {
		return fmt.Errorf("access tproxy TCP socket: %w", err)
	}
	return socketErr
}

func tproxyUDPControl(network, _ string, raw syscall.RawConn) error {
	isV6 := strings.HasSuffix(network, "6")
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		socketFD, err := checkedSocketDescriptor(fd)
		if err != nil {
			socketErr = err
			return
		}
		if err := unix.SetsockoptInt(socketFD, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
			socketErr = fmt.Errorf("set SO_REUSEADDR: %w", err)
			return
		}
		if err := unix.SetsockoptInt(socketFD, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
			socketErr = fmt.Errorf("set SO_REUSEPORT: %w", err)
			return
		}
		if err := setTransparentOpt(socketFD, isV6); err != nil {
			socketErr = err
			return
		}
		if err := setRecvOrigDstOpt(socketFD, isV6); err != nil {
			socketErr = err
		}
	}); err != nil {
		return fmt.Errorf("access tproxy UDP socket: %w", err)
	}
	return socketErr
}

func listenTCP(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: tproxyTCPControl}
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("tproxy listen tcp on %s: %w", addr, err)
	}
	return ln, nil
}

func listenUDP(ctx context.Context, addr string) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: tproxyUDPControl}
	pc, err := lc.ListenPacket(ctx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("tproxy listen udp on %s: %w", addr, err)
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("tproxy listen udp on %s: unexpected packet conn %T", addr, pc)
	}
	return udpConn, nil
}

// parseOrigDstFromOOB extracts the original UDP destination from the
// IP_ORIGDSTADDR or IPV6_ORIGDSTADDR ancillary control message.
func parseOrigDstFromOOB(oob []byte) (netip.AddrPort, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("parse UDP control message: %w", err)
	}
	for _, msg := range msgs {
		switch {
		case msg.Header.Level == unix.SOL_IP && msg.Header.Type == unix.IP_ORIGDSTADDR:
			return decodeOrigDstIPv4(msg.Data, binary.NativeEndian, unix.AF_INET)
		case msg.Header.Level == unix.SOL_IPV6 && msg.Header.Type == unix.IPV6_ORIGDSTADDR:
			return decodeOrigDstIPv6(msg.Data, binary.NativeEndian, unix.AF_INET6)
		}
	}
	return netip.AddrPort{}, errors.New("missing IP_ORIGDSTADDR / IPV6_ORIGDSTADDR control message")
}

// dialTransparentUDP opens a connected UDP socket bound to the non-local
// remote peer address (localPeer) and connected to the client (remoteClient).
// Replies written to this socket arrive at the client appearing to originate
// from localPeer. SO_MARK (when configured) exempts the reply from OUTPUT
// mangle rules; SO_BINDTODEVICE is deliberately omitted because replies travel
// back to the client rather than out the WAN interface.
func dialTransparentUDP(localPeer, remoteClient netip.AddrPort) (net.Conn, error) {
	localAddr := localPeer.Addr().Unmap()
	remoteAddr := remoteClient.Addr().Unmap()
	if !localAddr.IsValid() || !remoteAddr.IsValid() {
		return nil, fmt.Errorf("tproxy reply: invalid address pair %v -> %v", localPeer, remoteClient)
	}
	if localAddr.Is4() != remoteAddr.Is4() {
		return nil, fmt.Errorf("tproxy reply: address family mismatch %v -> %v", localPeer, remoteClient)
	}

	network := "udp4"
	isV6 := false
	if localAddr.Is6() {
		network = "udp6"
		isV6 = true
	}

	localBind := netip.AddrPortFrom(localAddr, localPeer.Port())
	remoteDst := netip.AddrPortFrom(remoteAddr, remoteClient.Port())

	dialer := net.Dialer{
		LocalAddr: net.UDPAddrFromAddrPort(localBind),
		Control: func(_, _ string, raw syscall.RawConn) error {
			var socketErr error
			if err := raw.Control(func(fd uintptr) {
				socketFD, err := checkedSocketDescriptor(fd)
				if err != nil {
					socketErr = err
					return
				}
				if err := unix.SetsockoptInt(socketFD, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
					socketErr = fmt.Errorf("set SO_REUSEADDR: %w", err)
					return
				}
				if err := unix.SetsockoptInt(socketFD, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
					socketErr = fmt.Errorf("set SO_REUSEPORT: %w", err)
					return
				}
				if err := setTransparentOpt(socketFD, isV6); err != nil {
					socketErr = err
					return
				}
				if mark := transport.BypassMark(); mark != 0 {
					if err := unix.SetsockoptInt(socketFD, unix.SOL_SOCKET, unix.SO_MARK, int(mark)); err != nil {
						socketErr = fmt.Errorf("set reply SO_MARK %#x: %w", mark, err)
					}
				}
			}); err != nil {
				return fmt.Errorf("access tproxy reply socket: %w", err)
			}
			return socketErr
		},
	}

	conn, err := dialer.Dial(network, remoteDst.String())
	if err != nil {
		return nil, fmt.Errorf("dial transparent UDP reply %s -> %s: %w", localBind, remoteDst, err)
	}
	return conn, nil
}

// readReplyDatagram parks on the netpoller without holding a 64 KiB buffer
// while idle, borrowing one from udpBuffers only when a datagram is ready.
func readReplyDatagram(conn net.Conn) ([]byte, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		bufp := udpBuffers.Get().(*[]byte)
		defer udpBuffers.Put(bufp)
		n, err := conn.Read(*bufp)
		if err != nil {
			return nil, err
		}
		return append([]byte(nil), (*bufp)[:n]...), nil
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return nil, err
	}
	var (
		payload []byte
		recvErr error
	)
	err = raw.Read(func(fd uintptr) bool {
		socketFD, fdErr := checkedSocketDescriptor(fd)
		if fdErr != nil {
			recvErr = fdErr
			return true
		}
		bufp := udpBuffers.Get().(*[]byte)
		defer udpBuffers.Put(bufp)
		for {
			n, rerr := syscall.Read(socketFD, *bufp)
			switch {
			case errors.Is(rerr, syscall.EINTR):
				continue
			case errors.Is(rerr, syscall.EAGAIN), errors.Is(rerr, syscall.EWOULDBLOCK):
				return false
			case rerr != nil:
				recvErr = rerr
				return true
			}
			payload = append([]byte(nil), (*bufp)[:n]...)
			return true
		}
	})
	if err != nil {
		return nil, err
	}
	if recvErr != nil {
		return nil, recvErr
	}
	return payload, nil
}
