package tproxy

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

func TestDecodeOrigDstIPv4(t *testing.T) {
	for _, tt := range []struct {
		name   string
		native binary.ByteOrder
	}{
		{name: "little endian", native: binary.LittleEndian},
		{name: "big endian", native: binary.BigEndian},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := make([]byte, sockaddrInet4Size)
			tt.native.PutUint16(raw[0:2], 2)
			binary.BigEndian.PutUint16(raw[2:4], 8443)
			copy(raw[4:8], net.IPv4(198, 51, 100, 25).To4())

			got, err := decodeOrigDstIPv4(raw, tt.native, 2)
			if err != nil {
				t.Fatal(err)
			}
			want := netip.MustParseAddrPort("198.51.100.25:8443")
			if got != want {
				t.Fatalf("decoded destination = %s, want %s", got, want)
			}
		})
	}
}

func TestDecodeOrigDstIPv4RejectsMalformed(t *testing.T) {
	if _, err := decodeOrigDstIPv4(make([]byte, sockaddrInet4Size-1), binary.LittleEndian, 2); err == nil {
		t.Fatal("short sockaddr_in was accepted")
	}
	raw := make([]byte, sockaddrInet4Size)
	binary.LittleEndian.PutUint16(raw[0:2], 10)
	if _, err := decodeOrigDstIPv4(raw, binary.LittleEndian, 2); err == nil ||
		!strings.Contains(err.Error(), "address family") {
		t.Fatalf("wrong-family error = %v", err)
	}
}

func TestDecodeOrigDstIPv6(t *testing.T) {
	ip := net.ParseIP("fe80::1234").To16()
	for _, tt := range []struct {
		name   string
		native binary.ByteOrder
	}{
		{name: "little endian", native: binary.LittleEndian},
		{name: "big endian", native: binary.BigEndian},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := make([]byte, sockaddrInet6Size)
			tt.native.PutUint16(raw[0:2], 10)
			binary.BigEndian.PutUint16(raw[2:4], 443)
			copy(raw[8:24], ip)
			tt.native.PutUint32(raw[24:28], 7)

			got, err := decodeOrigDstIPv6(raw, tt.native, 10)
			if err != nil {
				t.Fatal(err)
			}
			want := netip.MustParseAddrPort("[fe80::1234%7]:443")
			if got != want {
				t.Fatalf("decoded destination = %s, want %s", got, want)
			}
		})
	}
}

func TestDecodeOrigDstIPv6UnmapsIPv4Mapped(t *testing.T) {
	raw := make([]byte, sockaddrInet6Size)
	binary.LittleEndian.PutUint16(raw[0:2], 10)
	binary.BigEndian.PutUint16(raw[2:4], 53)
	copy(raw[8:24], net.ParseIP("::ffff:198.51.100.7").To16())
	binary.LittleEndian.PutUint32(raw[24:28], 3)

	got, err := decodeOrigDstIPv6(raw, binary.LittleEndian, 10)
	if err != nil {
		t.Fatal(err)
	}
	want := netip.MustParseAddrPort("198.51.100.7:53")
	if got != want {
		t.Fatalf("decoded IPv4-mapped destination = %s, want %s", got, want)
	}
}

func TestDecodeOrigDstIPv6RejectsMalformed(t *testing.T) {
	if _, err := decodeOrigDstIPv6(make([]byte, sockaddrInet6Size-1), binary.LittleEndian, 10); err == nil {
		t.Fatal("short sockaddr_in6 was accepted")
	}
	raw := make([]byte, sockaddrInet6Size)
	binary.LittleEndian.PutUint16(raw[0:2], 2)
	if _, err := decodeOrigDstIPv6(raw, binary.LittleEndian, 10); err == nil ||
		!strings.Contains(err.Error(), "address family") {
		t.Fatalf("wrong-family error = %v", err)
	}
}

func TestCheckedSocketDescriptor(t *testing.T) {
	got, err := checkedSocketDescriptor(42)
	if err != nil {
		t.Fatal(err)
	}
	if got != 42 {
		t.Fatalf("checkedSocketDescriptor(42) = %d, want 42", got)
	}
	if strconv.IntSize != 32 && strconv.IntSize != 64 {
		t.Fatalf("unexpected int size %d", strconv.IntSize)
	}
	maxInt := uintptr(^uint(0) >> 1)
	if _, err := checkedSocketDescriptor(maxInt + 1); err == nil {
		t.Fatal("checkedSocketDescriptor accepted a value larger than max int")
	}
}
