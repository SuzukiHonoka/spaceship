// Package quic carries Spaceship's Proxy service over QUIC (RFC 9000) as an
// optional alternative to gRPC over HTTP/2. It reuses the Protobuf messages and
// the server handlers of the gRPC transport, so admission limits, statistics
// and authentication stay one server-wide boundary. It is the only package
// that imports quic-go.
//
// Wire format, per bidirectional stream:
//
//	stream header  [1-byte version][1-byte op][16-byte binary user UUID]
//	               op=2 (UDP) appends [varint datagram session id] (0 = none)
//	frames         [1-byte type] followed by
//	               type 0 message  [varint length][protobuf message]
//	               type 1 header   [1-byte flags]          (server -> client)
//	               type 2 status   [varint code][varint length][message]
//
// The client only sends message frames and half-closes with FIN. The server
// sends one header frame first on TCP and UDP streams (mirroring gRPC response
// headers, which carry the admission acknowledgement), any number of message
// frames, then exactly one status frame (mirroring gRPC trailers) and FIN.
// UDP session payloads may instead travel as RFC 9221 datagrams of the form
// [varint session id][PacketFrame], falling back to the stream when a frame
// does not fit in a datagram or the peer did not negotiate them.
package quic

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"

	qgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/status"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
)

const (
	wireVersion byte = 1

	opProxy   byte = 1
	opPacket  byte = 2
	opDNS     byte = 3
	opControl byte = 4 // reserved for a future control channel
	opPing    byte = 5

	streamHeaderLen = 2 + 16

	frameMessage byte = 0
	frameHeader  byte = 1
	frameStatus  byte = 2

	// headerFlagDatagrams tells the client the server accepted the session's
	// datagram id, so payloads may travel as RFC 9221 datagrams.
	headerFlagDatagrams byte = 1 << 0

	maxStatusMessage = 1024
)

// DefaultALPN is the TLS application protocol both sides offer unless
// configured otherwise. "h3" blends in with ordinary HTTP/3 traffic.
const DefaultALPN = "h3"

// Connection-level application error codes.
const (
	appErrNone            qgo.ApplicationErrorCode = 0x0
	appErrUnauthenticated qgo.ApplicationErrorCode = 0x5301
	appErrVersion         qgo.ApplicationErrorCode = 0x5302
	appErrBusy            qgo.ApplicationErrorCode = 0x5303
	appErrShutdown        qgo.ApplicationErrorCode = 0x5304
)

// streamErrBase is added to a gRPC status code to form a stream reset code,
// so a reset carries the same meaning a gRPC RST_STREAM would.
const streamErrBase qgo.StreamErrorCode = 0x5300

func streamCode(c codes.Code) qgo.StreamErrorCode { return streamErrBase + qgo.StreamErrorCode(c) }

// errProtocol reports a peer that broke the framing rules.
var errProtocol = status.Error(codes.Internal, "quic: protocol violation")

func appendStreamHeader(b []byte, op byte, user [16]byte) []byte {
	b = append(b, wireVersion, op)
	return append(b, user[:]...)
}

// frameReader decodes frames from one stream. It is not safe for concurrent
// use; every stream has a single reader.
type frameReader struct {
	r     *bufio.Reader
	codec encoding.CodecV2
}

func newFrameReader(r io.Reader) frameReader {
	return frameReader{r: bufio.NewReader(r), codec: rpc.Codec()}
}

func (fr *frameReader) next() (byte, error) {
	return fr.r.ReadByte()
}

func (fr *frameReader) bodyLen() (int, error) {
	n, err := quicvarint.Read(fr.r)
	if err != nil {
		return 0, unexpectedEOF(err)
	}
	if n > rpc.MaxMessageSize {
		return 0, status.Errorf(codes.ResourceExhausted, "quic: message of %d bytes exceeds %d", n, rpc.MaxMessageSize)
	}
	return int(n), nil
}

// readMessage decodes the body of a message frame into m through the Proxy
// codec, using a pooled buffer the codec may retain views of.
func (fr *frameReader) readMessage(m any) error {
	n, err := fr.bodyLen()
	if err != nil {
		return err
	}
	pool := rpc.BufferPool()
	bp := pool.Get(n)
	if _, err := io.ReadFull(fr.r, *bp); err != nil {
		pool.Put(bp)
		return unexpectedEOF(err)
	}
	buf := mem.NewBuffer(bp, pool)
	err = fr.codec.Unmarshal(mem.BufferSlice{buf}, m)
	buf.Free()
	if err != nil {
		return status.Errorf(codes.Internal, "quic: decode message: %v", err)
	}
	return nil
}

// readRaw returns the body of a message frame as a fresh slice.
func (fr *frameReader) readRaw() ([]byte, error) {
	n, err := fr.bodyLen()
	if err != nil {
		return nil, err
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(fr.r, b); err != nil {
		return nil, unexpectedEOF(err)
	}
	return b, nil
}

func (fr *frameReader) readHeader() (byte, error) {
	f, err := fr.r.ReadByte()
	return f, unexpectedEOF(err)
}

func (fr *frameReader) readStatus() (*status.Status, error) {
	code, err := quicvarint.Read(fr.r)
	if err != nil {
		return nil, unexpectedEOF(err)
	}
	n, err := quicvarint.Read(fr.r)
	if err != nil {
		return nil, unexpectedEOF(err)
	}
	if code > uint64(codes.Unauthenticated) || n > maxStatusMessage {
		return nil, errProtocol
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(fr.r, msg); err != nil {
		return nil, unexpectedEOF(err)
	}
	return status.New(codes.Code(code), string(msg)), nil
}

func unexpectedEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// frameWriter encodes frames onto one stream. Writes are serialized so a
// handler and its forwarder goroutines may send concurrently.
type frameWriter struct {
	w     io.Writer
	codec encoding.CodecV2
	mu    chan struct{}
}

func newFrameWriter(w io.Writer) frameWriter {
	return frameWriter{w: w, codec: rpc.Codec(), mu: make(chan struct{}, 1)}
}

func (fw *frameWriter) lock()   { fw.mu <- struct{}{} }
func (fw *frameWriter) unlock() { <-fw.mu }

func (fw *frameWriter) writeMessage(m any) error {
	data, err := fw.codec.Marshal(m)
	if err != nil {
		return status.Errorf(codes.Internal, "quic: encode message: %v", err)
	}
	defer data.Free()
	n := data.Len()
	if n < 0 || n > rpc.MaxMessageSize {
		return status.Errorf(codes.ResourceExhausted, "quic: message of %d bytes exceeds %d", n, rpc.MaxMessageSize)
	}
	var hdr [9]byte
	h := quicvarint.Append(append(hdr[:0], frameMessage), uint64(n)) // #nosec G115 -- n is checked in [0, MaxMessageSize]
	fw.lock()
	defer fw.unlock()
	if len(data) == 1 && n <= 2048 {
		// One write for the common small frame.
		var small [9 + 2048]byte
		b := append(append(small[:0], h...), data[0].ReadOnlyData()...)
		_, err = fw.w.Write(b)
		return err
	}
	if _, err := fw.w.Write(h); err != nil {
		return err
	}
	for _, buf := range data {
		if _, err := fw.w.Write(buf.ReadOnlyData()); err != nil {
			return err
		}
	}
	return nil
}

func (fw *frameWriter) writeHeader(flags byte) error {
	fw.lock()
	defer fw.unlock()
	_, err := fw.w.Write([]byte{frameHeader, flags})
	return err
}

func (fw *frameWriter) writeStatus(st *status.Status) error {
	msg := st.Message()
	if len(msg) > maxStatusMessage {
		msg = msg[:maxStatusMessage]
	}
	b := make([]byte, 0, 1+8+8+len(msg))
	b = append(b, frameStatus)
	b = quicvarint.Append(b, uint64(st.Code()))
	b = quicvarint.Append(b, uint64(len(msg)))
	b = append(b, msg...)
	fw.lock()
	defer fw.unlock()
	_, err := fw.w.Write(b)
	return err
}

// toStatus maps a QUIC stream or connection error to the gRPC status the rest
// of Spaceship already understands. A stream reset with the OK code is the
// peer saying it finished; it reads as io.EOF like a closed gRPC stream.
func toStatus(err error) error {
	if err == nil || errors.Is(err, io.EOF) {
		return err
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	var se *qgo.StreamError
	if errors.As(err, &se) {
		if se.ErrorCode >= streamErrBase && se.ErrorCode <= streamCode(codes.Unauthenticated) {
			c := codes.Code(se.ErrorCode - streamErrBase) // #nosec G115 -- bounded to [0, codes.Unauthenticated]
			if c == codes.OK {
				return io.EOF
			}
			return status.Error(c, "quic: stream reset")
		}
		return status.Errorf(codes.Unavailable, "quic: stream reset (code %#x)", uint64(se.ErrorCode))
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return status.FromContextError(err).Err()
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return status.Error(codes.DeadlineExceeded, "quic: stream deadline exceeded")
	}
	var ae *qgo.ApplicationError
	if errors.As(err, &ae) {
		switch ae.ErrorCode {
		case appErrUnauthenticated:
			return status.Error(codes.Unauthenticated, "quic: connection refused: unauthenticated")
		case appErrBusy:
			return status.Error(codes.ResourceExhausted, "quic: connection refused: server busy")
		}
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return status.Error(codes.Unavailable, "quic: stream ended without a status")
	}
	return status.Errorf(codes.Unavailable, "quic: %v", err)
}
