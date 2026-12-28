package tproxy

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

const (
	sockaddrInet4Size = 16
	sockaddrInet6Size = 28
)

// decodeOrigDstIPv4 decodes a Linux sockaddr_in (16 bytes) returned by an
// IP_ORIGDSTADDR ancillary control message.
func decodeOrigDstIPv4(raw []byte, native binary.ByteOrder, expectedFamily uint16) (netip.AddrPort, error) {
	if len(raw) < sockaddrInet4Size {
		return netip.AddrPort{}, fmt.Errorf("short sockaddr_in: got %d bytes, want at least %d", len(raw), sockaddrInet4Size)
	}
	family := native.Uint16(raw[0:2])
	if family != expectedFamily {
		return netip.AddrPort{}, fmt.Errorf("unexpected address family %d", family)
	}
	port := binary.BigEndian.Uint16(raw[2:4])
	addr := netip.AddrFrom4([4]byte{raw[4], raw[5], raw[6], raw[7]})
	return netip.AddrPortFrom(addr, port), nil
}

// decodeOrigDstIPv6 decodes a Linux sockaddr_in6 (28 bytes) returned by an
// IPV6_ORIGDSTADDR ancillary control message. IPv4-mapped IPv6 addresses are
// unmapped to IPv4 so routing and reply-socket family selection stay uniform.
func decodeOrigDstIPv6(raw []byte, native binary.ByteOrder, expectedFamily uint16) (netip.AddrPort, error) {
	if len(raw) < sockaddrInet6Size {
		return netip.AddrPort{}, fmt.Errorf("short sockaddr_in6: got %d bytes, want at least %d", len(raw), sockaddrInet6Size)
	}
	family := native.Uint16(raw[0:2])
	if family != expectedFamily {
		return netip.AddrPort{}, fmt.Errorf("unexpected address family %d", family)
	}
	port := binary.BigEndian.Uint16(raw[2:4])
	var addr16 [net.IPv6len]byte
	copy(addr16[:], raw[8:24])
	addr := netip.AddrFrom16(addr16).Unmap()
	scopeID := native.Uint32(raw[24:28])
	if scopeID != 0 && addr.Is6() {
		addr = addr.WithZone(strconv.FormatUint(uint64(scopeID), 10))
	}
	return netip.AddrPortFrom(addr, port), nil
}

func checkedSocketDescriptor(fd uintptr) (int, error) {
	maxInt := uintptr(^uint(0) >> 1)
	if fd > maxInt {
		return 0, fmt.Errorf("socket descriptor %d exceeds int range", fd)
	}
	// #nosec G115 -- the explicit bound above proves the conversion fits.
	return int(fd), nil
}
