//go:build !linux

package tproxy

import (
	"context"
	"net"
	"net/netip"
)

// Supported reports whether this binary can serve Linux netfilter TPROXY
// traffic.
func Supported() bool {
	return false
}

// VerifyLowPortBind is a Linux-only privilege check; non-Linux platforms do
// not support TPROXY.
func VerifyLowPortBind() error {
	return nil
}

func listenTCP(context.Context, string) (net.Listener, error) {
	return nil, ErrUnsupported
}

func listenUDP(context.Context, string) (*net.UDPConn, error) {
	return nil, ErrUnsupported
}

func parseOrigDstFromOOB([]byte) (netip.AddrPort, error) {
	return netip.AddrPort{}, ErrUnsupported
}

func dialTransparentUDP(netip.AddrPort, netip.AddrPort) (net.Conn, error) {
	return nil, ErrUnsupported
}

func readReplyDatagram(conn net.Conn) ([]byte, error) {
	bufp := udpBuffers.Get().(*[]byte)
	defer udpBuffers.Put(bufp)
	n, err := conn.Read(*bufp)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), (*bufp)[:n]...), nil
}
