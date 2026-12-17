package quic

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	qgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	gproto "google.golang.org/protobuf/proto"

	proxy "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
)

// datagramQueueLen bounds the datagrams buffered for one UDP session before
// the demultiplexer drops new ones, as a congested UDP socket would.
const datagramQueueLen = 64

// datagramMux demultiplexes one connection's RFC 9221 datagrams onto the UDP
// sessions that registered their ids.
type datagramMux struct {
	conn      *qgo.Conn
	mu        sync.Mutex
	sessions  map[uint32]chan []byte
	dropped   atomic.Uint64
	delivered atomic.Uint64
}

func newDatagramMux(conn *qgo.Conn) *datagramMux {
	return &datagramMux{conn: conn, sessions: make(map[uint32]chan []byte)}
}

// supportsDatagrams reports whether both peers negotiated RFC 9221.
func supportsDatagrams(conn *qgo.Conn) bool {
	s := conn.ConnectionState().SupportsDatagrams
	return s.Local && s.Remote
}

func (d *datagramMux) register(id uint32) (*datagramSession, bool) {
	if id == 0 {
		return nil, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, dup := d.sessions[id]; dup {
		return nil, false
	}
	ch := make(chan []byte, datagramQueueLen)
	d.sessions[id] = ch
	return &datagramSession{mux: d, id: id, in: ch}, true
}

func (d *datagramMux) unregister(id uint32) {
	d.mu.Lock()
	delete(d.sessions, id)
	d.mu.Unlock()
}

// run delivers datagrams until the connection closes.
func (d *datagramMux) run(ctx context.Context) {
	for {
		b, err := d.conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		id, n, err := quicvarint.Parse(b)
		if err != nil || id == 0 || id > 1<<32-1 {
			d.dropped.Add(1)
			continue
		}
		d.mu.Lock()
		ch := d.sessions[uint32(id)]
		if ch != nil {
			select {
			case ch <- b[n:]:
			default:
				ch = nil
			}
		}
		d.mu.Unlock()
		if ch == nil {
			d.dropped.Add(1)
		} else {
			d.delivered.Add(1)
		}
	}
}

// datagramSession is one UDP session's view of the connection's datagrams.
type datagramSession struct {
	mux *datagramMux
	id  uint32
	in  chan []byte
}

// eligible reports whether f is a UDP payload frame that may travel as a
// datagram. Control frames (init, accepted, error) always use the stream so
// they are reliable and ordered.
func eligible(m any) (*proxy.PacketFrame, bool) {
	f, ok := m.(*proxy.PacketFrame)
	if !ok || f == nil || f.Init != nil || f.Status != proxy.PacketStatus_PacketSession {
		return nil, false
	}
	return f, true
}

// send transmits f as a datagram. It reports false when the frame is too large
// for a datagram and should use the stream instead.
func (s *datagramSession) send(f *proxy.PacketFrame) (bool, error) {
	size := gproto.Size(f)
	b := make([]byte, 0, quicvarint.Len(uint64(s.id))+size)
	b = quicvarint.Append(b, uint64(s.id))
	b, err := gproto.MarshalOptions{UseCachedSize: true}.MarshalAppend(b, f)
	if err != nil {
		return false, err
	}
	err = s.mux.conn.SendDatagram(b)
	if err == nil {
		return true, nil
	}
	var tooLarge *qgo.DatagramTooLargeError
	if errors.As(err, &tooLarge) {
		return false, nil
	}
	return false, toStatus(err)
}

func (s *datagramSession) close() { s.mux.unregister(s.id) }
