package transport

import (
	"context"
	"io"
	"net"
	"reflect"
	"slices"
	"sync"
	"time"
)

type closeWriter interface {
	CloseWrite() error
}

// ConnUnwrapper is implemented by connection wrappers that leave the byte
// stream untouched, such as one that only makes Close idempotent, so a copy
// may bypass the wrapper and drive the connection it wraps directly, in the
// kernel where the platform allows. A wrapper that transforms data, TLS for
// one, must not implement it.
type ConnUnwrapper interface {
	Unwrap() net.Conn
}

// PrefixedConn reads bytes a front end already pulled from a connection while
// parsing its handshake, then the connection itself. A SOCKS or HTTP client
// may send tunnel bytes right after its request without waiting for the
// reply, and a buffered handshake reader will have consumed them; this hands
// them to the transport without keeping that reader in the data path.
type PrefixedConn struct {
	prefix    []byte
	conn      net.Conn
	pool      *sync.Pool
	pooledBuf *[]byte
}

func (p *PrefixedConn) releasePrefix() {
	p.prefix = nil
	if p.pool != nil && p.pooledBuf != nil {
		*p.pooledBuf = (*p.pooledBuf)[:0]
		p.pool.Put(p.pooledBuf)
		p.pool = nil
		p.pooledBuf = nil
	}
}

// WithPrefix returns a reader that yields prefix and then conn. When prefix
// is empty it returns conn itself, so the common case stays a plain
// connection that copies can recognize.
func WithPrefix(conn net.Conn, prefix []byte) io.Reader {
	if len(prefix) == 0 {
		return conn
	}
	return &PrefixedConn{prefix: slices.Clone(prefix), conn: conn}
}

// Prepend returns a reader that yields prefix and then the rest of r.
// A PrefixedConn is flattened into one prefix so the underlying connection
// stays visible to a kernel splice after those bytes are written. A net.Conn
// becomes a PrefixedConn. Any other reader is wrapped without changing how
// it is closed.
func Prepend(r io.Reader, prefix []byte) io.Reader {
	if r == nil || len(prefix) == 0 {
		return r
	}
	return PrependOwned(r, slices.Clone(prefix))
}

// PrependOwned behaves like Prepend but takes ownership of prefix without
// cloning it. The caller must not modify prefix after calling PrependOwned.
func PrependOwned(r io.Reader, prefix []byte) io.Reader {
	return PrependPooled(r, prefix, nil, nil)
}

// PrependPooled behaves like PrependOwned and returns pooledBuf to pool once
// prefix has been completely drained by reads.
func PrependPooled(r io.Reader, prefix []byte, pool *sync.Pool, pooledBuf *[]byte) io.Reader {
	if r == nil || len(prefix) == 0 {
		if pool != nil && pooledBuf != nil {
			*pooledBuf = (*pooledBuf)[:0]
			pool.Put(pooledBuf)
		}
		return r
	}
	if p, ok := r.(*PrefixedConn); ok {
		if len(p.prefix) > 0 {
			merged := make([]byte, 0, len(prefix)+len(p.prefix))
			merged = append(merged, prefix...)
			merged = append(merged, p.prefix...)
			p.releasePrefix()
			if pool != nil && pooledBuf != nil {
				*pooledBuf = (*pooledBuf)[:0]
				pool.Put(pooledBuf)
			}
			return &PrefixedConn{prefix: merged, conn: p.conn}
		}
		p.releasePrefix()
		return &PrefixedConn{prefix: prefix, conn: p.conn, pool: pool, pooledBuf: pooledBuf}
	}
	if c, ok := r.(net.Conn); ok {
		return &PrefixedConn{prefix: prefix, conn: c, pool: pool, pooledBuf: pooledBuf}
	}
	return &pendingReader{pending: prefix, r: r, pool: pool, pooledBuf: pooledBuf}
}

// pendingReader replays bytes pulled off a reader that is not a net.Conn.
type pendingReader struct {
	pending   []byte
	r         io.Reader
	pool      *sync.Pool
	pooledBuf *[]byte
}

func (p *pendingReader) Read(b []byte) (int, error) {
	if len(p.pending) > 0 {
		n := copy(b, p.pending)
		p.pending = p.pending[n:]
		if len(p.pending) == 0 {
			p.pending = nil
			if p.pool != nil && p.pooledBuf != nil {
				*p.pooledBuf = (*p.pooledBuf)[:0]
				p.pool.Put(p.pooledBuf)
				p.pool = nil
				p.pooledBuf = nil
			}
		}
		return n, nil
	}
	return p.r.Read(b)
}

func (p *pendingReader) Close() error {
	if c, ok := p.r.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func (p *pendingReader) Abort() error {
	Abort(p.r)
	return nil
}

func (p *PrefixedConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		if len(p.prefix) == 0 {
			p.releasePrefix()
		}
		return n, nil
	}
	return p.conn.Read(b)
}

// SetReadDeadline sets the deadline on the underlying connection. Bytes still
// sitting in the prefix are returned without waiting, and the deadline applies
// to the following read from the connection.
func (p *PrefixedConn) SetReadDeadline(t time.Time) error {
	if d, ok := p.conn.(interface{ SetReadDeadline(time.Time) error }); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}

// Close closes the connection. Any prefix not yet read is dropped with it.
func (p *PrefixedConn) Close() error {
	return p.conn.Close()
}

// Abort resets the connection. Without it, aborting a session whose source is
// a PrefixedConn would fall back to Close and end the connection in an
// orderly way, hiding a truncated response from the client.
func (p *PrefixedConn) Abort() error {
	Abort(p.conn)
	return nil
}

// flushPrefix writes the unread prefix to w and returns how much it wrote.
func (p *PrefixedConn) flushPrefix(w io.Writer) (int64, error) {
	if len(p.prefix) == 0 {
		return 0, nil
	}
	n, err := w.Write(p.prefix)
	p.prefix = p.prefix[n:]
	if len(p.prefix) == 0 {
		p.releasePrefix()
	}
	return int64(n), err
}

// readerOnly, writerOnly, and statsWriter hide io.WriterTo and io.ReaderFrom
// so io.CopyBuffer runs its plain read/write loop with the buffer it was given.
type readerOnly struct{ r io.Reader }

func (r readerOnly) Read(p []byte) (int, error) { return r.r.Read(p) }

type writerOnly struct{ w io.Writer }

func (w writerOnly) Write(p []byte) (int, error) { return w.w.Write(p) }

type statsWriter struct {
	w         io.Writer
	direction Direction
}

func (w statsWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	if n > 0 {
		GlobalStats.Add(w.direction, int64(n))
	}
	return n, err
}

// flowStatsWriter is statsWriter that also counts into a tracked flow. A
// separate type keeps the untracked writer as small as before.
type flowStatsWriter struct {
	w         io.Writer
	direction Direction
	flow      *Flow
}

func (w flowStatsWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	if n > 0 {
		GlobalStats.Add(w.direction, int64(n))
		w.flow.add(w.direction, int64(n))
	}
	return n, err
}

// kernelConn follows pass-through wrappers down to a stream socket the kernel
// can move data between: a TCP connection, or a stream Unix-domain one.
func kernelConn(v any) (net.Conn, bool) {
	// Bounded so a wrapper that unwraps to itself cannot spin.
	for range 8 {
		switch c := v.(type) {
		case *net.TCPConn:
			return c, true
		case *net.UnixConn:
			if addr, ok := c.LocalAddr().(*net.UnixAddr); ok && addr.Net == "unix" {
				return c, true
			}
			return nil, false
		case ConnUnwrapper:
			inner := c.Unwrap()
			if inner == nil {
				return nil, false
			}
			v = inner
		default:
			return nil, false
		}
	}
	return nil, false
}

// copyStream moves src to dst until EOF or an error.
//
// io.CopyBuffer defers to src.WriteTo or dst.ReadFrom when either exists, and
// the net package implements both on TCP connections. Unless both ends are
// bare kernel sockets, those implementations fall back to io.Copy with a
// 32KiB buffer they allocate themselves, so a copy from or to a wrapped
// connection would silently bypass the transport buffer. This copy decides
// the path itself: a front end's buffered handshake leftovers go first; then,
// where the platform supports it and both ends are kernel stream sockets, the
// kernel moves the bytes with no user-space buffer at all; otherwise a plain
// loop over the transport buffer.
//
// A ReplyGate is waited out and then removed before that choice. Splice and
// the buffered loop both have to see the connection underneath; looking
// through the gate earlier would deliver tunnel bytes before the proxy reply.
func copyStream(ctx context.Context, dst io.Writer, src io.Reader, direction Direction) error {
	if gate, ok := dst.(*ReplyGate); ok {
		if err := gate.wait(ctx); err != nil {
			return err
		}
		dst = gate.w
	}
	// One lookup per copy, not per write. Nil when no flow is tracked. The
	// liveFlows check is inlined here: FlowFromContext itself is not inlined,
	// and an untracked copy should not pay a call.
	var flow *Flow
	if ctx != nil && liveFlows.Load() != 0 {
		flow = FlowFromContext(ctx)
	}
	if p, ok := src.(*PrefixedConn); ok {
		n, err := p.flushPrefix(dst)
		GlobalStats.Add(direction, n)
		flow.add(direction, n)
		if err != nil {
			return err
		}
		src = p.conn
	}
	if flow != nil {
		// Counted chunk by chunk so a live flow shows progress.
		if _, err, ok := spliceStreamsTracked(dst, src, direction, flow); ok {
			return err
		}
	} else if n, err, ok := spliceStreams(dst, src); ok {
		GlobalStats.Add(direction, n)
		return err
	}
	buf := Buffer()
	defer PutBuffer(buf)
	if flow != nil {
		_, err := io.CopyBuffer(flowStatsWriter{w: dst, direction: direction, flow: flow}, readerOnly{src}, *buf)
		return err
	}
	_, err := io.CopyBuffer(statsWriter{w: dst, direction: direction}, readerOnly{src}, *buf)
	return err
}

// CopyWithContext copies from src to dst until EOF or an error, through the
// kernel when both ends allow it and otherwise with the shared transport
// buffer. If ctx is canceled before the copy completes, unblock is called
// to interrupt in-flight I/O before CopyWithContext returns.
func CopyWithContext(ctx context.Context, unblock func(), dst io.Writer, src io.Reader, direction Direction) error {
	if err := ctx.Err(); err != nil {
		if unblock != nil {
			unblock()
		}
		return err
	}
	if unblock != nil && ctx.Done() != nil {
		stop := context.AfterFunc(ctx, unblock)
		defer stop()
	}
	err := copyStream(ctx, dst, src, direction)
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// CloseWriteOrClose closes the write side of v when supported. If the
// connection type does not support half-close, it falls back to Close so the
// opposite copy direction does not block forever.
func CloseWriteOrClose(v any) {
	if cw, ok := v.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	if closer, ok := v.(io.Closer); ok {
		_ = closer.Close()
	}
}

// CloseAll closes every value that implements io.Closer.
//
// Identical closer values (same interface dynamic type and pointer) are only
// closed once. HTTP CONNECT passes the same conn as both src and dst into
// Proxy, and without dedupe that would close the client socket twice.
func CloseAll(values ...any) {
	seen := make([]io.Closer, 0, len(values))
	for _, value := range values {
		closer, ok := value.(io.Closer)
		if !ok || closer == nil {
			continue
		}
		if reflect.TypeOf(closer).Comparable() {
			if slices.Contains(seen, closer) {
				continue
			}
			seen = append(seen, closer)
		}
		_ = closer.Close()
	}
}
