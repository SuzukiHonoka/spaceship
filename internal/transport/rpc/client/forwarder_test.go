package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	proxy "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"google.golang.org/grpc"
)

// blockingRecvStream stays parked in RecvMsg until its context is canceled,
// which is what a real gRPC stream does while waiting for the next message.
// Only RecvMsg is meaningful; the embedded interface satisfies the rest and is
// never called on this path.
type blockingRecvStream struct {
	proxy.Proxy_ProxyClient
	ctx      context.Context
	entered  chan struct{}
	finished atomic.Bool
}

func (s *blockingRecvStream) RecvMsg(any) error {
	select {
	case s.entered <- struct{}{}:
	default:
	}
	<-s.ctx.Done()
	s.finished.Store(true)
	return s.ctx.Err()
}

// TestForwarder_CopyTargetToSRCWaitsForReceiveGoroutine is a regression guard
// for a write-after-return hazard.
//
// The receive loop runs in its own goroutine and writes decoded payloads to the
// caller's io.Writer. If CopyTargetToSRC returns on ctx.Done() without waiting,
// that goroutine keeps running and keeps writing to a writer the caller now
// considers finished — free to close, reuse, or read. It is only safe today
// because every production caller happens to pass a net.Conn.
//
// This was caught by the end-to-end test, where the writer is a buffer.
func TestForwarder_CopyTargetToSRCWaitsForReceiveGoroutine(t *testing.T) {
	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stream := &blockingRecvStream{ctx: sessionCtx, entered: make(chan struct{}, 1)}
	f := NewForwarder(sessionCtx, cancel, stream, io.Discard, nil)

	// A derived context, matching how Start runs the copies under an errgroup:
	// the group's context can be canceled while the stream context is still live.
	copyCtx, copyCancel := context.WithCancel(sessionCtx)
	defer copyCancel()

	done := make(chan error, 1)
	go func() { done <- f.CopyTargetToSRC(copyCtx) }()

	select {
	case <-stream.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("receive goroutine never reached RecvMsg")
	}

	copyCancel()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("CopyTargetToSRC did not return after its context was canceled")
	}

	if !stream.finished.Load() {
		t.Error("CopyTargetToSRC returned while its receive goroutine was still " +
			"blocked in RecvMsg; that goroutine can still write to the caller's writer")
	}
}

// TestForwarder_CopyTargetToSRCReturnsReceiveError verifies the normal path is
// unaffected by the wait: an error from the receive loop is still propagated
// directly rather than being swallowed.
func TestForwarder_CopyTargetToSRCReturnsReceiveError(t *testing.T) {
	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// A stream whose context is already canceled returns immediately.
	closedCtx, closeNow := context.WithCancel(context.Background())
	closeNow()
	stream := &blockingRecvStream{ctx: closedCtx, entered: make(chan struct{}, 1)}
	f := NewForwarder(sessionCtx, cancel, stream, io.Discard, nil)

	done := make(chan error, 1)
	go func() { done <- f.CopyTargetToSRC(sessionCtx) }()

	select {
	case err := <-done:
		if err == nil {
			t.Error("CopyTargetToSRC() error = nil, want the receive error")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("CopyTargetToSRC did not return on a receive error")
	}
}

// earlyReplyStream delivers the acceptance and an origin's immediate response
// before the front end has consumed the handshake address.
type earlyReplyStream struct {
	proxy.Proxy_ProxyClient
	ctx     context.Context
	calls   int
	payload chan struct{}
}

func (s *earlyReplyStream) Send(*proxy.ProxySRC) error { return nil }

func (s *earlyReplyStream) RecvMsg(v any) error {
	m := v.(*proxy.ProxyDST)
	s.calls++
	switch s.calls {
	case 1:
		m.Status = proxy.ProxyStatus_Accepted
		m.HeaderOrPayload = &proxy.ProxyDST_Header{
			Header: &proxy.ProxyDST_ProxyHeader{Addr: "127.0.0.1:12345"},
		}
		return nil
	case 2:
		m.Status = proxy.ProxyStatus_Session
		m.HeaderOrPayload = &proxy.ProxyDST_Payload{Payload: []byte("early response")}
		close(s.payload)
		return nil
	default:
		<-s.ctx.Done()
		return s.ctx.Err()
	}
}

type earlyReplyClient struct {
	proxy.ProxyClient
	stream *earlyReplyStream
}

func (c *earlyReplyClient) Proxy(ctx context.Context, _ ...grpc.CallOption) (proxy.Proxy_ProxyClient, error) {
	c.stream.ctx = ctx
	return c.stream, nil
}

type replyWriteRecorder struct{ calls atomic.Int32 }

func (w *replyWriteRecorder) Write(p []byte) (int, error) {
	w.calls.Add(1)
	return len(p), nil
}

func TestClientProxyCancellationBeforeReplyUnblocksGate(t *testing.T) {
	for _, end := range []string{"owner cancellation", "upload EOF"} {
		t.Run(end, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			stream := &earlyReplyStream{payload: make(chan struct{})}
			client := &Client{ProxyClient: &earlyReplyClient{stream: stream}}
			dst := new(replyWriteRecorder)
			gate := transport.NewReplyGate(dst)
			reader, writer := io.Pipe()
			done := make(chan error, 1)
			t.Cleanup(func() {
				cancel()
				gate.Release()
				_ = reader.Close()
				_ = writer.Close()
			})

			// An unconsumed address forces the cancellation branch of the ack
			// sender, modeling a front end that has not yet been scheduled.
			localAddr := make(chan string)
			go func() {
				done <- client.Proxy(ctx, "example.com:443", localAddr, gate, reader)
			}()
			select {
			case <-stream.payload:
			case <-time.After(2 * time.Second):
				t.Fatal("receiver did not reach the early response")
			}

			if end == "owner cancellation" {
				cancel()
			} else {
				// EOF cancels the forwarder's errgroup while the owner context
				// stays live. Waiting on the owner context alone is insufficient.
				_ = writer.Close()
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("Proxy() error = %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Proxy stayed blocked on the reply gate after the session ended")
			}
			if _, ok := <-localAddr; ok {
				t.Fatal("handshake address channel remained open")
			}
			if got := dst.calls.Load(); got != 0 {
				t.Fatalf("forwarded %d writes before the proxy reply", got)
			}
		})
	}
}

type scriptedProxyStream struct {
	proxy.Proxy_ProxyClient
	ctx      context.Context
	recvMsgs []*proxy.ProxyDST
	waitEOF  chan struct{}
	sentCh   chan *proxy.ProxySRC
	recvErr  error
	sendErr  error
	idx      int
}

func (s *scriptedProxyStream) Send(m *proxy.ProxySRC) error {
	if s.sendErr != nil {
		return s.sendErr
	}
	if s.sentCh != nil {
		select {
		case s.sentCh <- m:
		case <-s.ctx.Done():
			return s.ctx.Err()
		}
	}
	return nil
}

func (s *scriptedProxyStream) RecvMsg(v any) error {
	if s.idx < len(s.recvMsgs) {
		msg := s.recvMsgs[s.idx]
		if msg.Status == proxy.ProxyStatus_EOF && s.waitEOF != nil {
			select {
			case <-s.waitEOF:
			case <-s.ctx.Done():
				return s.ctx.Err()
			}
		}
		s.idx++
		dst := v.(*proxy.ProxyDST)
		dst.Status = msg.Status
		dst.HeaderOrPayload = msg.HeaderOrPayload
		return nil
	}
	if s.recvErr != nil {
		return s.recvErr
	}
	<-s.ctx.Done()
	return s.ctx.Err()
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, nil }

type abortTrackingWriter struct {
	bytes.Buffer
	aborted bool
}

func (w *abortTrackingWriter) Abort() error {
	w.aborted = true
	return nil
}

func TestForwarder_StartStatusesStatsAndAbort(t *testing.T) {
	// Normal session: Accepted -> Session -> EOF updates Tx/Rx stats.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	waitEOF := make(chan struct{})
	sentCh := make(chan *proxy.ProxySRC, 4)
	stream := &scriptedProxyStream{
		ctx:     ctx,
		waitEOF: waitEOF,
		sentCh:  sentCh,
		recvMsgs: []*proxy.ProxyDST{
			{Status: proxy.ProxyStatus_Accepted, HeaderOrPayload: &proxy.ProxyDST_Header{Header: &proxy.ProxyDST_ProxyHeader{Addr: "127.0.0.1:9000"}}},
			{Status: proxy.ProxyStatus_Session, HeaderOrPayload: &proxy.ProxyDST_Payload{Payload: []byte("reply-bytes")}},
			{Status: proxy.ProxyStatus_EOF},
		},
	}
	var out bytes.Buffer
	// The upload stays open after its payload: its EOF ends the session, and
	// could do so before the acknowledged address reaches localAddr.
	upload := io.MultiReader(strings.NewReader("req-bytes"), resetAfterGateReader{gate: ctx.Done(), err: io.EOF})
	f := NewForwarder(ctx, cancel, stream, &out, upload)
	localAddr := make(chan string, 1)
	startDone := make(chan error, 1)
	go func() { startDone <- f.Start("example.com:80", localAddr) }()
	if got := <-localAddr; got != "127.0.0.1:9000" {
		t.Fatalf("localAddr = %q", got)
	}
	<-sentCh // handshake
	<-sentCh // req-bytes payload
	close(waitEOF)
	if err := <-startDone; err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if out.String() != "reply-bytes" {
		t.Fatalf("out = %q, want reply-bytes", out.String())
	}
	if f.Statistic.Tx.Load() != uint64(len("req-bytes")) || f.Statistic.Rx.Load() != uint64(len("reply-bytes")) {
		t.Fatalf("stats = (tx=%d, rx=%d)", f.Statistic.Tx.Load(), f.Statistic.Rx.Load())
	}

	// Server Error status -> errServerRejected
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	errStream := &scriptedProxyStream{
		ctx:      ctx2,
		recvMsgs: []*proxy.ProxyDST{{Status: proxy.ProxyStatus_Error}},
	}
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	fErr := NewForwarder(ctx2, cancel2, errStream, io.Discard, pr)
	if err := fErr.Start("example.com:80", make(chan string, 1)); !errors.Is(err, errServerRejected) && !errors.Is(err, transport.ErrServerError) {
		t.Fatalf("Start() with ProxyStatus_Error = %v, want errServerRejected or ErrServerError", err)
	}

	// Accepted then abrupt stream error triggers Abort + errTunnelLost
	ctx3, cancel3 := context.WithCancel(context.Background())
	defer cancel3()
	abortStream := &scriptedProxyStream{
		ctx: ctx3,
		recvMsgs: []*proxy.ProxyDST{
			{Status: proxy.ProxyStatus_Accepted, HeaderOrPayload: &proxy.ProxyDST_Header{Header: &proxy.ProxyDST_ProxyHeader{Addr: "127.0.0.1:1"}}},
		},
		recvErr: errors.New("reset"),
	}
	aw := &abortTrackingWriter{}
	pr2, pw2 := io.Pipe()
	defer func() { _ = pw2.Close() }()
	fa := NewForwarder(ctx3, cancel3, abortStream, aw, pr2)
	if err := fa.Start("example.com:80", make(chan string, 1)); !errors.Is(err, errTunnelLost) || !aw.aborted {
		t.Fatalf("Start() abrupt reset = (err=%v, aborted=%v), want errTunnelLost + aborted", err, aw.aborted)
	}

	// copyTargetToSRC edge cases & pre-canceled CopyTargetToSRC
	fc := NewForwarder(context.Background(), nil, &scriptedProxyStream{}, shortWriter{}, nil)
	if err := fc.copyTargetToSRC(context.Background(), &proxy.ProxyDST{Status: proxy.ProxyStatus_Session}); !errors.Is(err, transport.ErrInvalidMessage) {
		t.Fatalf("expected ErrInvalidMessage, got %v", err)
	}
	if err := fc.copyTargetToSRC(context.Background(), &proxy.ProxyDST{Status: proxy.ProxyStatus_Session, HeaderOrPayload: &proxy.ProxyDST_Payload{Payload: nil}}); !errors.Is(err, transport.ErrInvalidPayload) {
		t.Fatalf("expected ErrInvalidPayload, got %v", err)
	}
	if err := fc.copyTargetToSRC(context.Background(), &proxy.ProxyDST{Status: proxy.ProxyStatus_Session, HeaderOrPayload: &proxy.ProxyDST_Payload{Payload: []byte("x")}}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected ErrShortWrite, got %v", err)
	}
	if err := fc.copyTargetToSRC(context.Background(), &proxy.ProxyDST{Status: proxy.ProxyStatus_Accepted}); !errors.Is(err, transport.ErrInvalidMessage) {
		t.Fatalf("expected ErrInvalidMessage on bad Accepted, got %v", err)
	}
	if err := fc.copyTargetToSRC(context.Background(), &proxy.ProxyDST{Status: proxy.ProxyStatus(99)}); err == nil {
		t.Fatal("expected error for unknown ProxyStatus")
	}

	canceled, cancelFn := context.WithCancel(context.Background())
	cancelFn()
	if err := fc.CopyTargetToSRC(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("CopyTargetToSRC(canceled) = %v, want context.Canceled", err)
	}
}

type errReader struct {
	err error
}

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

type resetAfterGateReader struct {
	gate <-chan struct{}
	err  error
}

func (r resetAfterGateReader) Read([]byte) (int, error) {
	<-r.gate
	return 0, r.err
}

type failingAbortWriter struct {
	err     error
	aborted bool
}

func (w *failingAbortWriter) Write([]byte) (int, error) { return 0, w.err }

func (w *failingAbortWriter) Abort() error {
	w.aborted = true
	return nil
}

func TestForwarder_ClientPeerResetIsBenign(t *testing.T) {
	t.Run("upload ECONNRESET after accepted ends cleanly", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stream := &scriptedProxyStream{
			ctx: ctx,
			recvMsgs: []*proxy.ProxyDST{
				{Status: proxy.ProxyStatus_Accepted, HeaderOrPayload: &proxy.ProxyDST_Header{Header: &proxy.ProxyDST_ProxyHeader{Addr: "127.0.0.1:9000"}}},
			},
		}
		gate := make(chan struct{})
		f := NewForwarder(ctx, cancel, stream, io.Discard, resetAfterGateReader{gate: gate, err: syscall.ECONNRESET})
		localAddr := make(chan string, 1)
		done := make(chan error, 1)
		go func() { done <- f.Start("example.com:443", localAddr) }()
		<-localAddr
		close(gate)
		if err := <-done; err != nil {
			t.Fatalf("Start() = %v, want nil on post-accept client ECONNRESET", err)
		}
	})

	t.Run("upload ECONNRESET before accepted ends cleanly", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stream := &scriptedProxyStream{ctx: ctx}
		f := NewForwarder(ctx, cancel, stream, io.Discard, errReader{err: syscall.ECONNRESET})
		if err := f.Start("example.com:443", make(chan string, 1)); err != nil {
			t.Fatalf("Start() = %v, want nil on pre-accept client ECONNRESET", err)
		}
	})

	t.Run("client write EPIPE ends cleanly without Abort", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stream := &scriptedProxyStream{
			ctx: ctx,
			recvMsgs: []*proxy.ProxyDST{
				{Status: proxy.ProxyStatus_Accepted, HeaderOrPayload: &proxy.ProxyDST_Header{Header: &proxy.ProxyDST_ProxyHeader{Addr: "127.0.0.1:9000"}}},
				{Status: proxy.ProxyStatus_Session, HeaderOrPayload: &proxy.ProxyDST_Payload{Payload: []byte("hello")}},
			},
		}
		pr, pw := io.Pipe()
		defer func() { _ = pw.Close() }()
		w := &failingAbortWriter{err: syscall.EPIPE}
		f := NewForwarder(ctx, cancel, stream, w, pr)
		if err := f.Start("example.com:443", make(chan string, 1)); err != nil {
			t.Fatalf("Start() = %v, want nil on client write EPIPE", err)
		}
		if w.aborted {
			t.Fatal("client write EPIPE should not trigger Abort")
		}
	})
}
