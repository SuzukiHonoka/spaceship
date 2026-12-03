package utils

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

type countCloser struct {
	n   atomic.Int32
	err error
}

func (c *countCloser) Close() error {
	c.n.Add(1)
	return c.err
}

func (c *countCloser) Read(p []byte) (int, error)  { return 0, io.EOF }
func (c *countCloser) Write(p []byte) (int, error) { return len(p), nil }

func TestOnceNetConnIdempotentClose(t *testing.T) {
	// net.Conn requires the full interface — use a real pipe.
	c1, c2 := net.Pipe()
	defer func() { _ = c2.Close() }()

	oc := OnceNetConn(c1)
	if err := oc.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := oc.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	// Third close on underlying would error without once; wrapper stays nil err.
	if err := oc.Close(); err != nil {
		t.Fatalf("third Close: %v", err)
	}

	// Double-wrap is a no-op identity.
	if OnceNetConn(oc) != oc {
		t.Fatal("OnceNetConn should not re-wrap")
	}
}

func TestOnceReadWriteCloserIdempotentClose(t *testing.T) {
	raw := &countCloser{}
	oc := OnceReadWriteCloser(raw)
	if err := oc.Close(); err != nil {
		t.Fatal(err)
	}
	if err := oc.Close(); err != nil {
		t.Fatal(err)
	}
	if got := raw.n.Load(); got != 1 {
		t.Fatalf("Close count = %d, want 1", got)
	}
}

func TestOnceReadWriteCloserPropagatesFirstError(t *testing.T) {
	want := errors.New("boom")
	raw := &countCloser{err: want}
	oc := OnceReadWriteCloser(raw)
	if err := oc.Close(); !errors.Is(err, want) {
		t.Fatalf("first Close = %v, want %v", err, want)
	}
	// Subsequent closes return the first error, not a second call.
	if err := oc.Close(); !errors.Is(err, want) {
		t.Fatalf("second Close = %v, want %v", err, want)
	}
	if got := raw.n.Load(); got != 1 {
		t.Fatalf("Close count = %d, want 1", got)
	}
}

func TestOnceNetConnConcurrentClose(t *testing.T) {
	c1, c2 := net.Pipe()
	defer func() { _ = c2.Close() }()
	oc := OnceNetConn(c1)

	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			_ = oc.Close()
		})
	}
	wg.Wait()
}

type abortableTestConn struct {
	net.Conn
	aborted int
	closed  int
}

func (c *abortableTestConn) Abort() error { c.aborted++; return nil }
func (c *abortableTestConn) Close() error { c.closed++; return nil }

type lingerTestConn struct {
	net.Conn
	linger []int
	closed int
}

func (c *lingerTestConn) SetLinger(sec int) error { c.linger = append(c.linger, sec); return nil }
func (c *lingerTestConn) Close() error            { c.closed++; return nil }

func TestOnceNetConnNilUnwrapAndAbort(t *testing.T) {
	if OnceNetConn(nil) != nil {
		t.Fatal("OnceNetConn(nil) should return nil")
	}
	if OnceReadWriteCloser(nil) != nil {
		t.Fatal("OnceReadWriteCloser(nil) should return nil")
	}
	rwc := OnceReadWriteCloser(&countCloser{})
	if OnceReadWriteCloser(rwc) != rwc {
		t.Fatal("OnceReadWriteCloser should not re-wrap")
	}

	c1, c2 := net.Pipe()
	defer func() { _ = c2.Close() }()
	oc := OnceNetConn(c1)
	if oc.(*onceConn).Unwrap() != c1 {
		t.Fatal("Unwrap() did not return underlying conn")
	}
	_ = oc.Close()

	// Abortable inner conn
	p1, p2 := net.Pipe()
	defer func() { _ = p2.Close() }()
	ac := &abortableTestConn{Conn: p1}
	oac := OnceNetConn(ac).(*onceConn)
	if err := oac.Abort(); err != nil {
		t.Fatal(err)
	}
	_ = oac.Close()
	if ac.aborted != 1 || ac.closed != 0 {
		t.Fatalf("abort/close = (%d, %d), want (1, 0)", ac.aborted, ac.closed)
	}

	// SetLinger(0) fallback
	l1, l2 := net.Pipe()
	defer func() { _ = l2.Close() }()
	lc := &lingerTestConn{Conn: l1}
	olc := OnceNetConn(lc).(*onceConn)
	if err := olc.Abort(); err != nil {
		t.Fatal(err)
	}
	if len(lc.linger) != 1 || lc.linger[0] != 0 || lc.closed != 1 {
		t.Fatalf("linger/close = (%v, %d), want ([0], 1)", lc.linger, lc.closed)
	}
}
