package server

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
	config "github.com/SuzukiHonoka/spaceship/v2/pkg/config/server"
	"golang.org/x/net/http2"
)

// TestFallbackAdvertisesNativeReceiveWindows reads the listener's HTTP/2
// preamble. net/http's 1 MiB defaults would throttle uploads on long paths.
func TestFallbackAdvertisesNativeReceiveWindows(t *testing.T) {
	decoy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(decoy.Close)
	certPath, keyPath := writeSelfSigned(t)
	ctx, cancel := context.WithCancel(context.Background())
	srv, err := NewServer(ctx,
		config.Users{&config.User{UUID: "00000000-0000-0000-0000-000000000001"}},
		&config.SSL{PublicKey: certPath, PrivateKey: keyPath}, nil,
		WithFallback(&config.Fallback{Addr: decoy.Listener.Addr().String()}))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.serve(ln) }()
	t.Cleanup(func() { cancel(); <-done })

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}) // #nosec G402 -- test certificate
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	framer := http2.NewFramer(conn, conn)
	if err := framer.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	const specWindow = 65535
	stream, session := 0, specWindow
	for stream == 0 || session == specWindow {
		frame, err := framer.ReadFrame()
		if err != nil {
			t.Fatalf("stream window %d, connection window %d: %v", stream, session, err)
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if v, ok := f.Value(http2.SettingInitialWindowSize); ok {
				stream = int(v)
			}
		case *http2.WindowUpdateFrame:
			if f.StreamID == 0 {
				session += int(f.Increment)
			}
		}
	}
	if stream != rpc.InitialStreamWindow || session < rpc.InitialConnWindow {
		t.Fatalf("windows = %d per stream, %d per connection; want %d and at least %d",
			stream, session, rpc.InitialStreamWindow, rpc.InitialConnWindow)
	}
}
