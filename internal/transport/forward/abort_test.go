package forward

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/testutil"
	"github.com/SuzukiHonoka/spaceship/v2/internal/utils"
)

// clientPair returns the proxy's side of a client connection and the client's
// own end, which observes how the proxy ended the stream.
func clientPair(t *testing.T) (proxySide net.Conn, client net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, _ := listener.Accept()
		accepted <- conn
	}()
	client, err = net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	proxySide = <-accepted
	if proxySide == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() {
		_ = proxySide.Close()
		_ = client.Close()
	})
	return utils.OnceNetConn(proxySide), client
}

// startTarget answers each connection with payload and then either resets it
// or closes it in an orderly way.
func startTarget(t *testing.T, payload string, reset bool) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = conn.Write([]byte(payload))
				if reset {
					// Let the payload reach the proxy before the reset.
					time.Sleep(100 * time.Millisecond)
					_ = conn.(*net.TCPConn).SetLinger(0)
				}
				_ = conn.Close()
			}()
		}
	}()
	return listener.Addr().String()
}

// proxyOnce relays one session to target and returns what the client read,
// how its stream ended, and what Proxy itself returned.
func proxyOnce(t *testing.T, target string) (got string, clientErr, proxyErr error) {
	t.Helper()
	proxySide, client := clientPair(t)
	done := make(chan error, 1)
	go func() {
		f := New().(*Forward)
		if err := f.Attach(&net.Dialer{}); err != nil {
			done <- err
			return
		}
		done <- f.Proxy(context.Background(), target, make(chan string, 1), proxySide, proxySide)
	}()
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	read, clientErr := io.ReadAll(client)
	select {
	case proxyErr = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Proxy did not return")
	}
	return string(read), clientErr, proxyErr
}

func TestForwardProxyRelaysTargetResetAsReset(t *testing.T) {
	_, err, proxyErr := proxyOnce(t, startTarget(t, "partial response", true))
	if !testutil.IsConnReset(err) {
		t.Fatalf("client saw %v, want a connection reset for a truncated response", err)
	}
	if proxyErr == nil {
		t.Fatal("Proxy reported success for a response the target cut short")
	}
}

func TestForwardProxyKeepsOrderlyCloseOrderly(t *testing.T) {
	got, err, proxyErr := proxyOnce(t, startTarget(t, "complete response", false))
	if err != nil {
		t.Fatalf("client saw %v, want a clean EOF", err)
	}
	if got != "complete response" {
		t.Fatalf("client read %q", got)
	}
	if proxyErr != nil {
		t.Fatalf("Proxy returned %v for a complete session", proxyErr)
	}
}
