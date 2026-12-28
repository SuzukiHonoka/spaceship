package tproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	var buf lockedBuffer
	origOut := log.Writer()
	origFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(origOut)
		log.SetFlags(origFlags)
	})
	return &buf
}

func TestCheckLowPortBindLogsWarningOnFailure(t *testing.T) {
	logs := captureLogs(t)
	s := newTestServer(t, context.Background(), nil)
	s.verifyLowPort = func() error {
		return errors.New("cannot bind transparent UDP port 443: permission denied")
	}

	s.checkLowPortBind()

	out := logs.String()
	if !strings.Contains(out, "CAP_NET_BIND_SERVICE") || !strings.Contains(out, "443") {
		t.Fatalf("expected low-port warning mentioning CAP_NET_BIND_SERVICE and 443, got %q", out)
	}
}

func TestCheckLowPortBindSilentOnSuccess(t *testing.T) {
	logs := captureLogs(t)
	s := newTestServer(t, context.Background(), nil)
	s.verifyLowPort = func() error { return nil }

	s.checkLowPortBind()

	if out := logs.String(); out != "" {
		t.Fatalf("unexpected log output on success: %q", out)
	}
}

func TestTCPLimitReachedCounterAndRateLimitedWarning(t *testing.T) {
	logs := captureLogs(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var clockMu sync.Mutex
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	s := newTestServer(t, ctx, &Config{
		Network:        NetworkTCP,
		MaxConnections: 1,
	})
	s.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	s.warnInterval = 30 * time.Second

	firstEntered := make(chan struct{}, 2)
	releaseFirst := make(chan struct{})
	s.resolveDestination = func(net.Conn) (*net.TCPAddr, error) {
		return &net.TCPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 8443}, nil
	}
	s.resolveRoute = func(string) (transport.Transport, error) {
		return &blockingTransport{entered: firstEntered, release: releaseFirst}, nil
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- s.serve(ln, nil)
	}()

	// Dial first connection to fill the single slot.
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c1.Close() }()

	select {
	case <-firstEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("first connection never entered handler")
	}

	// acceptLoop loops back immediately and hits TryAcquire failure while c1 holds the slot.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := s.Stats(); st.TCPLimitReached >= 1 && st.ActiveTCP == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := s.Stats()
	if st.TCPLimitReached != 1 || st.ActiveTCP != 1 || st.MaxConnections != 1 {
		t.Fatalf("stats while saturated = %+v, want TCPLimitReached=1 ActiveTCP=1 MaxConnections=1", st)
	}
	if global := Statistics(); global == nil || global.TCPLimitReached != 1 {
		t.Fatalf("Statistics() = %+v, want TCPLimitReached=1", global)
	}
	if !s.Alive() {
		t.Fatal("Alive() = false while running")
	}

	// Rate-limit check: a second saturation within 30s increments the counter
	// without emitting a second warning; advancing clock > 30s emits again.
	s.noteTCPLimitReached()
	if got := s.Stats().TCPLimitReached; got != 2 {
		t.Fatalf("TCPLimitReached = %d, want 2", got)
	}
	if count := strings.Count(logs.String(), "WARNING tcp max_connections"); count != 1 {
		t.Fatalf("warning count within interval = %d, want 1\nlogs:\n%s", count, logs.String())
	}

	clockMu.Lock()
	now = now.Add(31 * time.Second)
	clockMu.Unlock()
	s.noteTCPLimitReached()
	if count := strings.Count(logs.String(), "WARNING tcp max_connections"); count != 2 {
		t.Fatalf("warning count after interval = %d, want 2\nlogs:\n%s", count, logs.String())
	}

	close(releaseFirst)
	cancel()
	select {
	case <-serveErr:
	case <-time.After(3 * time.Second):
		t.Fatal("serve did not exit after cancel")
	}
	if got := s.Stats().ActiveTCP; got != 0 {
		t.Fatalf("ActiveTCP after Close = %d, want 0", got)
	}
	if global := Statistics(); global != nil {
		t.Fatalf("Statistics() after Close = %+v, want nil", global)
	}
	if s.Alive() {
		t.Fatal("Alive() = true after Close")
	}
}

func TestUDPEvictionCounterAndRateLimitedWarning(t *testing.T) {
	logs := captureLogs(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var clockMu sync.Mutex
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	s := newTestServer(t, ctx, &Config{
		UDPMapping:     UDPMappingAPD,
		MaxUDPSessions: 1,
		UDPIdleTimeout: 5 * time.Second,
	})
	s.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	s.warnInterval = 30 * time.Second
	s.resolveRoute = func(string) (transport.Transport, error) {
		return &mockNATTransport{name: "apd", legacy: newMockPacketConn(&net.UDPAddr{})}, nil
	}

	dst := netip.MustParseAddrPort("198.51.100.80:443")
	// Fill capacity (no eviction yet).
	s.handleUDPDatagram(netip.MustParseAddrPort("192.0.2.1:1001"), dst, []byte("a"))
	if st := s.Stats(); st.ActiveUDP != 1 || st.UDPSessionsEvicted != 0 {
		t.Fatalf("after first session: %+v, want ActiveUDP=1 UDPSessionsEvicted=0", st)
	}

	// Evict twice inside the rate-limit window.
	s.handleUDPDatagram(netip.MustParseAddrPort("192.0.2.1:1002"), dst, []byte("b"))
	s.handleUDPDatagram(netip.MustParseAddrPort("192.0.2.1:1003"), dst, []byte("c"))
	if st := s.Stats(); st.ActiveUDP != 1 || st.UDPSessionsEvicted != 2 {
		t.Fatalf("after 2 evictions: %+v, want ActiveUDP=1 UDPSessionsEvicted=2", st)
	}
	if count := strings.Count(logs.String(), "WARNING udp max_udp_sessions"); count != 1 {
		t.Fatalf("warning count within interval = %d, want 1\nlogs:\n%s", count, logs.String())
	}

	// Advance past the rate-limit window and evict again -> second warning.
	clockMu.Lock()
	now = now.Add(31 * time.Second)
	clockMu.Unlock()
	s.handleUDPDatagram(netip.MustParseAddrPort("192.0.2.1:1004"), dst, []byte("d"))
	if st := s.Stats(); st.UDPSessionsEvicted != 3 {
		t.Fatalf("UDPSessionsEvicted = %d, want 3", st.UDPSessionsEvicted)
	}
	if count := strings.Count(logs.String(), "WARNING udp max_udp_sessions"); count != 2 {
		t.Fatalf("warning count after interval = %d, want 2\nlogs:\n%s", count, logs.String())
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if got := s.Stats().ActiveUDP; got != 0 {
		t.Fatalf("ActiveUDP after Close = %d, want 0", got)
	}
}

type blockingTransport struct {
	entered chan struct{}
	release chan struct{}
}

func (t *blockingTransport) String() string { return "blocking" }
func (t *blockingTransport) Proxy(ctx context.Context, _ string, localAddr chan<- string, _ io.Writer, _ io.Reader) error {
	defer close(localAddr)
	localAddr <- "127.0.0.1:1"
	select {
	case t.entered <- struct{}{}:
	default:
	}
	select {
	case <-t.release:
	case <-ctx.Done():
	}
	return nil
}
func (t *blockingTransport) Dial(string, string) (net.Conn, error) { return nil, errors.New("unused") }
func (t *blockingTransport) Close() error                          { return nil }
