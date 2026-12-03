package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCloseWriteOrClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, _ := ln.Accept()
		if c != nil {
			_, _ = io.Copy(io.Discard, c)
			_ = c.Close()
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	CloseWriteOrClose(c)
	_ = c.Close()

	pr, pw := io.Pipe()
	CloseWriteOrClose(pw)
	CloseWriteOrClose(pr)
	CloseWriteOrClose(42) // non-closer no-op
}

func TestCloseAll(t *testing.T) {
	pr, pw := io.Pipe()
	CloseAll(pr, pw, "skip", nil)
}

type countCloser struct {
	n int
}

func (c *countCloser) Close() error {
	c.n++
	return nil
}

func TestCloseAllDedupesSameCloser(t *testing.T) {
	c := &countCloser{}
	// CONNECT path: src and dst are the same client conn.
	CloseAll(c, c, c)
	if c.n != 1 {
		t.Fatalf("Close count = %d, want 1", c.n)
	}
}

type abortableReader struct {
	io.Reader
	aborted int
	closed  int
}

func (r *abortableReader) Abort() error { r.aborted++; return nil }
func (r *abortableReader) Close() error { r.closed++; return nil }

func TestPrependVariantsAndPooledReturn(t *testing.T) {
	if Prepend(nil, []byte("abc")) != nil {
		t.Fatal("Prepend(nil) should return nil")
	}

	pool := &sync.Pool{New: func() any { b := make([]byte, 0, 16); return &b }}
	buf := pool.Get().(*[]byte)
	*buf = append(*buf, "unused"...)
	if got := PrependPooled(strings.NewReader("body"), nil, pool, buf); got == nil {
		t.Fatal("PrependPooled with empty prefix returned nil")
	}

	// Non-net.Conn reader uses pendingReader and returns pooled buffer when drained.
	base := &abortableReader{Reader: strings.NewReader("-tail")}
	pbuf := pool.Get().(*[]byte)
	*pbuf = append(*pbuf, "head"...)
	pr := PrependPooled(base, *pbuf, pool, pbuf)
	out, err := io.ReadAll(pr)
	if err != nil || string(out) != "head-tail" {
		t.Fatalf("pendingReader ReadAll = (%q, %v), want (head-tail, nil)", string(out), err)
	}
	Abort(pr)
	if base.aborted != 1 {
		t.Fatalf("pendingReader Abort calls = %d, want 1", base.aborted)
	}
	_ = pr.(io.Closer).Close()
	if base.closed != 1 {
		t.Fatalf("pendingReader Close calls = %d, want 1", base.closed)
	}
	// pendingReader wrapping non-closer returns nil on Close
	if err := Prepend(strings.NewReader("x"), []byte("y")).(io.Closer).Close(); err != nil {
		t.Fatalf("pendingReader non-closer Close = %v", err)
	}

	// PrefixedConn merging two prefixes and drained PrefixedConn reuse.
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()
	go func() { _, _ = c2.Write([]byte("-end")); _ = c2.Close() }()

	pc1 := Prepend(c1, []byte("mid"))
	mbuf := pool.Get().(*[]byte)
	*mbuf = append(*mbuf, "start-"...)
	merged := PrependPooled(pc1, *mbuf, pool, mbuf)
	if err := merged.(*PrefixedConn).SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("PrefixedConn.SetReadDeadline: %v", err)
	}
	got, err := io.ReadAll(merged)
	if err != nil || string(got) != "start-mid-end" {
		t.Fatalf("merged PrefixedConn = (%q, %v), want (start-mid-end, nil)", string(got), err)
	}

	// Re-prepending an already-drained PrefixedConn
	c3, c4 := net.Pipe()
	defer func() { _ = c3.Close(); _ = c4.Close() }()
	pcDrained := WithPrefix(c3, []byte("a")).(*PrefixedConn)
	_, _ = pcDrained.Read(make([]byte, 1))
	reWrapped := Prepend(pcDrained, []byte("b"))
	if _, ok := reWrapped.(*PrefixedConn); !ok {
		t.Fatalf("expected *PrefixedConn, got %T", reWrapped)
	}
}

func TestCopyWithContextPreCanceledCallsUnblock(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	unblocked := false
	err := CopyWithContext(ctx, func() { unblocked = true }, io.Discard, strings.NewReader("abc"), DirectionOut)
	if !errors.Is(err, context.Canceled) || !unblocked {
		t.Fatalf("CopyWithContext pre-canceled = (%v, unblocked=%v), want (context.Canceled, true)", err, unblocked)
	}
}

func TestKernelConnUnixStreamVsDatagram(t *testing.T) {
	dir, err := os.MkdirTemp("", "sp-u")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	streamPath := filepath.Join(dir, "stream.sock")
	if len(streamPath) <= 100 {
		ln, err := net.Listen("unix", streamPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := ln.Accept()
			if err == nil {
				_ = c.Close()
			}
		}()
		uc, err := net.Dial("unix", streamPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = uc.Close() }()
		if got, ok := kernelConn(uc); !ok || got != uc {
			t.Fatalf("kernelConn(unix stream) = (%v, %v), want true", got, ok)
		}
		<-done
	}

	dgramPath := filepath.Join(dir, "dgram.sock")
	if runtime.GOOS != "windows" && len(dgramPath) <= 100 {
		pc, err := net.ListenPacket("unixgram", dgramPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = pc.Close() }()
		if _, ok := kernelConn(pc); ok {
			t.Fatal("kernelConn(unixgram) should return false")
		}
	}
}
