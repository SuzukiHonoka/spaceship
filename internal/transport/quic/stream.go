package quic

import (
	"context"
	"io"
	"sync"
	"sync/atomic"

	qgo "github.com/quic-go/quic-go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// mergeHoldBeforeSend, when set by a test, runs before the merge goroutine
// offers an item, so the test can order that offer against done.
var mergeHoldBeforeSend atomic.Pointer[func(*stream)]

// recvItem is one frame read by a merging reader goroutine.
type recvItem struct {
	body []byte
	err  error // terminal: io.EOF, a status error, or a transport error
}

// stream is the framing shared by the client and server stream adapters.
type stream struct {
	str *qgo.Stream
	fr  frameReader
	fw  frameWriter

	// dg is set for UDP sessions that negotiated datagrams; dgOn gates its
	// use until the peer confirmed the session id.
	dg   *datagramSession
	dgOn atomic.Bool

	mergeOnce sync.Once
	items     chan recvItem
	done      chan struct{}
	doneOnce  sync.Once
}

func newStream(str *qgo.Stream) stream {
	return stream{str: str, fr: newFrameReader(str), fw: newFrameWriter(str), done: make(chan struct{})}
}

func (s *stream) markDone() {
	s.doneOnce.Do(func() {
		close(s.done)
		if s.dg != nil {
			s.dg.close()
		}
	})
}

// sendMsg writes m, as a datagram when allowed and it fits.
func (s *stream) sendMsg(m any) error {
	if s.dgOn.Load() {
		if f, ok := eligible(m); ok {
			sent, err := s.dg.send(f)
			if err != nil || sent {
				return err
			}
		}
	}
	return toStatus(s.fw.writeMessage(m))
}

// startMerge starts the goroutine that feeds stream frames into items so
// RecvMsg can wait on stream frames and datagrams together. terminal decodes
// a non-message frame into the stream's final result and readErr maps a read
// failure (including a bare FIN) to one.
func (s *stream) startMerge(terminal func(typ byte) error, readErr func(error) error) {
	s.mergeOnce.Do(func() {
		s.items = make(chan recvItem, 1)
		go func() {
			for {
				var it recvItem
				typ, err := s.fr.next()
				switch {
				case err != nil:
					it.err = readErr(err)
				case typ == frameMessage:
					it.body, it.err = s.fr.readRaw()
				default:
					it.err = terminal(typ)
				}
				if hold := mergeHoldBeforeSend.Load(); hold != nil {
					(*hold)(s)
				}
				select {
				case s.items <- it:
				case <-s.done:
					return
				}
				if it.err != nil {
					return
				}
			}
		}()
	})
}

// recvMerged returns the next frame from the stream or the datagram queue.
// It also returns once the adapter is finished, because the merge goroutine
// may drop its last item when it sees done first.
func (s *stream) recvMerged(m any) error {
	var body []byte
	select {
	case it := <-s.items:
		if it.err != nil {
			return it.err
		}
		body = it.body
	case body = <-s.dg.in:
	case <-s.done:
		return s.closedErr()
	}
	return s.decodeMerged(body, m)
}

// closedErr reports why a finished stream ended. A local release is the
// caller's own context ending or the stream being closed, as on gRPC.
func (s *stream) closedErr() error {
	if err := s.str.Context().Err(); err != nil {
		if cause := context.Cause(s.str.Context()); cause != nil {
			return cause
		}
		return err
	}
	return context.Canceled
}

func (s *stream) decodeMerged(body []byte, m any) error {
	if err := s.fr.codec.Unmarshal(mem.BufferSlice{mem.SliceBuffer(body)}, m); err != nil {
		return status.Errorf(codes.Internal, "quic: decode message: %v", err)
	}
	return nil
}

// serverStream adapts a QUIC stream to grpc.BidiStreamingServer so the gRPC
// transport's handlers serve it unchanged.
type serverStream[Req, Res any] struct {
	stream
	ctx context.Context

	hdrMu    sync.Mutex
	hdrSent  bool
	hdrFlags byte
}

func (s *serverStream[Req, Res]) SetHeader(metadata.MD) error  { return nil }
func (s *serverStream[Req, Res]) SendHeader(metadata.MD) error { return s.sendHeader() }
func (s *serverStream[Req, Res]) SetTrailer(metadata.MD)       {}
func (s *serverStream[Req, Res]) Context() context.Context     { return s.ctx }

// sendHeader writes the header frame once, as gRPC sends response headers
// once, implicitly before the first message or status at the latest.
func (s *serverStream[Req, Res]) sendHeader() error {
	s.hdrMu.Lock()
	defer s.hdrMu.Unlock()
	if s.hdrSent {
		return nil
	}
	s.hdrSent = true
	if err := s.fw.writeHeader(s.hdrFlags); err != nil {
		return toStatus(err)
	}
	if s.dg != nil {
		s.dgOn.Store(true)
	}
	return nil
}

func (s *serverStream[Req, Res]) SendMsg(m any) error {
	if err := s.sendHeader(); err != nil {
		return err
	}
	return s.sendMsg(m)
}

func (s *serverStream[Req, Res]) Send(m *Res) error { return s.SendMsg(m) }

func (s *serverStream[Req, Res]) RecvMsg(m any) error {
	if s.dg != nil {
		// The client only sends message frames; anything else ends the stream.
		s.startMerge(func(byte) error { return errProtocol }, func(err error) error { return err })
		return toStatus(s.recvMerged(m))
	}
	typ, err := s.fr.next()
	if err != nil {
		return toStatus(err)
	}
	if typ != frameMessage {
		return errProtocol
	}
	return toStatus(s.fr.readMessage(m))
}

func (s *serverStream[Req, Res]) Recv() (*Req, error) {
	m := new(Req)
	if err := s.RecvMsg(m); err != nil {
		return nil, err
	}
	return m, nil
}

// finish writes the handler's result as the status frame and ends the stream.
func (s *serverStream[Req, Res]) finish(handlerErr error, withHeader bool) {
	defer s.markDone()
	st, _ := status.FromError(handlerErr)
	if handlerErr != nil && st.Code() == codes.OK {
		st = status.New(codes.Unknown, handlerErr.Error())
	}
	if withHeader && st.Code() == codes.OK {
		_ = s.sendHeader()
	}
	if err := s.fw.writeStatus(st); err != nil {
		s.str.CancelWrite(streamCode(codes.Unavailable))
	} else {
		_ = s.str.Close()
	}
	// The response is complete; tell the client to stop sending.
	s.str.CancelRead(streamCode(codes.OK))
}

// admittedMD is what Header returns once the server acknowledged the stream.
var admittedMD = metadata.Pairs("x-spaceship-carrier", "quic")

// clientStream adapts a QUIC stream to grpc.BidiStreamingClient so the gRPC
// transport's client code drives it unchanged.
type clientStream[Req, Res any] struct {
	stream
	ctx context.Context

	hdrOnce  sync.Once
	hdrErr   error
	termMu   sync.Mutex
	termErr  error
	stop     func() bool
	release  func()
	finished sync.Once
}

func (s *clientStream[Req, Res]) Context() context.Context { return s.ctx }
func (s *clientStream[Req, Res]) Trailer() metadata.MD     { return nil }

// CloseSend half-closes the stream, as gRPC CloseSend does.
func (s *clientStream[Req, Res]) CloseSend() error {
	_ = s.str.Close()
	return nil
}

// Header waits for the server's header frame. A refusal arrives as a status
// frame instead and is returned as its error, as gRPC returns a trailers-only
// response.
func (s *clientStream[Req, Res]) Header() (metadata.MD, error) {
	s.hdrOnce.Do(s.readHeader)
	if s.hdrErr != nil {
		return nil, s.hdrErr
	}
	return admittedMD, nil
}

func (s *clientStream[Req, Res]) readHeader() {
	typ, err := s.fr.next()
	switch {
	case err != nil:
		s.hdrErr = s.terminate(toStatus(unexpectedEOF(err)))
	case typ == frameHeader:
		flags, err := s.fr.readHeader()
		if err != nil {
			s.hdrErr = s.terminate(toStatus(err))
			return
		}
		if s.dg != nil {
			if flags&headerFlagDatagrams != 0 {
				s.dgOn.Store(true)
			} else {
				// The server declined; stay on the stream. s.dg stays set
				// (closing it again is harmless) so markDone need not race.
				s.dg.close()
			}
		}
	case typ == frameStatus:
		err := s.statusResult()
		if err == io.EOF {
			// A stream must be acknowledged before it can succeed.
			err = errProtocol
		}
		s.hdrErr = s.terminate(err)
	default:
		s.hdrErr = s.terminate(errProtocol)
	}
}

func (s *clientStream[Req, Res]) statusResult() error {
	st, err := s.fr.readStatus()
	if err != nil {
		return toStatus(err)
	}
	if st.Code() == codes.OK {
		return io.EOF
	}
	return st.Err()
}

// terminate records the stream's final result, releases it, and returns the
// first result recorded.
func (s *clientStream[Req, Res]) terminate(err error) error {
	s.termMu.Lock()
	if s.termErr == nil {
		s.termErr = err
	}
	err = s.termErr
	s.termMu.Unlock()
	s.finish(streamCode(codes.OK))
	return err
}

// finish releases the stream exactly once: it resets the send side (a no-op
// for the server once it has finished) and returns the connection slot.
func (s *clientStream[Req, Res]) finish(code qgo.StreamErrorCode) {
	s.finished.Do(func() {
		if s.stop != nil {
			s.stop()
		}
		s.str.CancelWrite(code)
		s.str.CancelRead(code)
		s.markDone()
		if s.release != nil {
			s.release()
		}
	})
}

func (s *clientStream[Req, Res]) SendMsg(m any) error {
	return s.sendMsg(m)
}

func (s *clientStream[Req, Res]) Send(m *Req) error { return s.SendMsg(m) }

func (s *clientStream[Req, Res]) RecvMsg(m any) error {
	if _, err := s.Header(); err != nil {
		return err
	}
	s.termMu.Lock()
	term := s.termErr
	s.termMu.Unlock()
	if term != nil {
		return term
	}
	if s.dgOn.Load() {
		s.startMerge(func(typ byte) error {
			if typ == frameStatus {
				return s.statusResult()
			}
			return errProtocol
		}, unexpectedEOF)
		if err := s.recvMerged(m); err != nil {
			return s.terminate(toStatus(err))
		}
		return nil
	}
	typ, err := s.fr.next()
	if err != nil {
		return s.terminate(toStatus(unexpectedEOF(err)))
	}
	switch typ {
	case frameMessage:
		if err := s.fr.readMessage(m); err != nil {
			return s.terminate(toStatus(err))
		}
		return nil
	case frameStatus:
		return s.terminate(s.statusResult())
	default:
		return s.terminate(errProtocol)
	}
}

func (s *clientStream[Req, Res]) Recv() (*Res, error) {
	m := new(Res)
	if err := s.RecvMsg(m); err != nil {
		return nil, err
	}
	return m, nil
}
