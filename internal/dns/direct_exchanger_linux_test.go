//go:build linux

package dns

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"golang.org/x/sys/unix"
)

// TestDirectDialCarriesBypassMark checks that a direct DNS socket is created
// by the protected dialer. A marked socket is what keeps the lookup out of a
// TUN or auto_redirect capture rule. The test skips when the process cannot
// set SO_MARK.
func TestDirectDialCarriesBypassMark(t *testing.T) {
	prev := transport.BypassMark()
	t.Cleanup(func() { transport.SetBypassMark(prev) })
	const mark uint32 = 0x5351
	transport.SetBypassMark(mark)

	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := dialProtected(ctx, "udp", ln.LocalAddr().String(), time.Second)
	if err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	raw, err := conn.(syscall.Conn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		got, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
	}); err != nil {
		t.Fatal(err)
	}
	if sockErr != nil {
		t.Fatal(sockErr)
	}
	if uint32(got) != mark {
		t.Fatalf("SO_MARK = %#x, want %#x", got, mark)
	}
}
