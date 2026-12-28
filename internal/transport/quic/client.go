package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	qgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
	proxy "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
)

// Client defaults and ceilings.
const (
	DefaultKeepAlive = 15 * time.Second
	MaxKeepAlive     = 5 * time.Minute
	// redialBackoff stops a dead server from being redialed by every caller:
	// within it, a failed dial's error is returned to new callers directly.
	redialBackoff = 500 * time.Millisecond
	// defaultDialTimeout caps one connection attempt, handshake included.
	defaultDialTimeout = 10 * time.Second
)

// ClientConfig configures a Pool.
type ClientConfig struct {
	// Addr is the server's host:port (UDP).
	Addr string
	// TLS carries the roots and server name. The pool forces TLS 1.3 and
	// sets NextProtos to ALPN.
	TLS  *tls.Config
	ALPN string
	// UserID returns the current user UUID; it may change across reloads.
	UserID          func() string
	EnableDatagrams bool
	KeepAlive       time.Duration
	MaxIdleTimeout  time.Duration
}

// clientConn is one QUIC connection and the streams it carries.
type clientConn struct {
	conn     *qgo.Conn
	tr       *qgo.Transport
	pc       net.PacketConn
	born     time.Time
	mux      *datagramMux
	active   atomic.Int64
	draining atomic.Bool
	nextID   atomic.Uint32
	closed   sync.Once
}

func (c *clientConn) alive() bool { return c.conn.Context().Err() == nil }

func (c *clientConn) close(code qgo.ApplicationErrorCode, msg string) {
	c.closed.Do(func() {
		_ = c.conn.CloseWithError(code, msg)
		_ = c.tr.Close()
		_ = c.pc.Close()
	})
}

// sessionID returns a non-zero datagram session id unique on this connection
// for its lifetime (until the 32-bit space wraps).
func (c *clientConn) sessionID() uint32 {
	for {
		if id := c.nextID.Add(1); id != 0 {
			return id
		}
	}
}

// Pool keeps one QUIC connection to a server, dialing it lazily, redialing it
// when it dies, and replacing it when the network changes. It implements
// proxy.ProxyClient, so the gRPC transport's client code runs over it.
type Pool struct {
	cfg   ClientConfig
	tls   *tls.Config
	qconf *qgo.Config
	// ctx ends when the pool closes, aborting a dial in flight.
	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	cur      *clientConn
	gen      uint64 // bumped by ResetNetwork
	dialing  chan struct{}
	lastErr  error
	lastFail time.Time
	draining map[*clientConn]struct{}
	closed   bool

	userMu  sync.Mutex
	userStr string
	userBin [16]byte
}

var _ proxy.ProxyClient = (*Pool)(nil)

// NewPool validates cfg; it does not dial.
func NewPool(cfg ClientConfig) (*Pool, error) {
	if cfg.Addr == "" {
		return nil, errors.New("quic: client needs a server address")
	}
	if _, _, err := net.SplitHostPort(cfg.Addr); err != nil {
		return nil, fmt.Errorf("quic: server address %q: %w", cfg.Addr, err)
	}
	if cfg.UserID == nil {
		return nil, errors.New("quic: client needs a user id")
	}
	if cfg.ALPN == "" {
		cfg.ALPN = DefaultALPN
	}
	if cfg.KeepAlive <= 0 {
		cfg.KeepAlive = DefaultKeepAlive
	}
	cfg.KeepAlive = min(cfg.KeepAlive, MaxKeepAlive)
	if cfg.MaxIdleTimeout <= 0 {
		cfg.MaxIdleTimeout = DefaultMaxIdleTimeout
	}
	cfg.MaxIdleTimeout = min(cfg.MaxIdleTimeout, MaxMaxIdleTimeout)
	var tlsConf *tls.Config
	if cfg.TLS != nil {
		tlsConf = cfg.TLS.Clone()
	} else {
		tlsConf = &tls.Config{}
	}
	if tlsConf.ServerName == "" {
		host, _, _ := net.SplitHostPort(cfg.Addr)
		tlsConf.ServerName = host
	}
	tlsConf.MinVersion = tls.VersionTLS13
	tlsConf.NextProtos = []string{cfg.ALPN}
	if len(tlsConf.CurvePreferences) == 0 {
		tlsConf.CurvePreferences = append([]tls.CurveID(nil), rpc.DefaultCurvePreferences...)
	}
	if tlsConf.ClientSessionCache == nil {
		tlsConf.ClientSessionCache = tls.NewLRUClientSessionCache(8)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Pool{
		ctx:    ctx,
		cancel: cancel,
		cfg:    cfg,
		tls:    tlsConf,
		qconf: &qgo.Config{
			HandshakeIdleTimeout:  defaultDialTimeout,
			MaxIdleTimeout:        cfg.MaxIdleTimeout,
			KeepAlivePeriod:       cfg.KeepAlive,
			MaxIncomingStreams:    -1, // the server never opens streams
			MaxIncomingUniStreams: -1,
			EnableDatagrams:       cfg.EnableDatagrams,
		},
		draining: make(map[*clientConn]struct{}),
	}, nil
}

func (p *Pool) user() ([16]byte, error) {
	s := p.cfg.UserID()
	p.userMu.Lock()
	defer p.userMu.Unlock()
	if s != p.userStr || s == "" {
		u, err := uuid.Parse(s)
		if err != nil {
			return [16]byte{}, status.Errorf(codes.Unauthenticated, "quic: user id %q is not a UUID", s)
		}
		p.userStr, p.userBin = s, u
	}
	return p.userBin, nil
}

// Ready dials the connection if needed and reports whether it is usable.
func (p *Pool) Ready(ctx context.Context) error {
	_, err := p.get(ctx)
	return err
}

// get returns a live connection, dialing at most once concurrently.
func (p *Pool) get(ctx context.Context) (*clientConn, error) {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, status.Error(codes.Unavailable, "quic: client closed")
		}
		if c := p.cur; c != nil && c.alive() {
			p.mu.Unlock()
			return c, nil
		}
		if p.dialing == nil {
			if p.lastErr != nil && time.Since(p.lastFail) < redialBackoff {
				err := p.lastErr
				p.mu.Unlock()
				return nil, err
			}
			p.dialing = make(chan struct{})
			go p.dial(p.dialing, p.gen)
		}
		wait := p.dialing
		p.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, status.FromContextError(ctx.Err()).Err()
		}
		p.mu.Lock()
		c, err := p.cur, p.lastErr
		p.mu.Unlock()
		if c == nil && err != nil {
			return nil, err
		}
	}
}

func (p *Pool) dial(done chan struct{}, gen uint64) {
	// Bound the handshake like the gRPC carrier bounds its TCP dial; the
	// transport dial timeout is meant for proxied targets and may be minutes.
	ctx, cancel := context.WithTimeout(p.ctx, min(rpc.GeneralTimeout, defaultDialTimeout))
	c, err := p.connect(ctx)
	cancel()

	p.mu.Lock()
	defer p.mu.Unlock()
	defer close(done)
	p.dialing = nil
	if err != nil {
		p.lastErr = toStatus(err)
		p.lastFail = time.Now()
		return
	}
	if p.closed || gen != p.gen {
		// Closed, or the network changed while dialing from the old socket.
		c.close(appErrNone, "")
		return
	}
	p.lastErr = nil
	p.cur = c
	go p.watch(c)
}

// connect resolves the server and dials it from a protected UDP socket, so
// the carrier itself bypasses TUN capture like every other outbound socket.
func (p *Pool) connect(ctx context.Context) (*clientConn, error) {
	host, portStr, _ := net.SplitHostPort(p.cfg.Addr)
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("quic: invalid port in %q", p.cfg.Addr)
	}
	network := "ip"
	if transport.PreferIPv4() {
		network = "ip4"
	}
	ips, err := transport.OutboundResolver().LookupIP(ctx, network, host)
	if err != nil {
		return nil, fmt.Errorf("quic: resolve %s: %w", host, err)
	}
	var lastErr error
	for _, ip := range ips {
		c, err := p.connectIP(ctx, &net.UDPAddr{IP: ip, Port: port})
		if err == nil {
			return c, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("quic: %s has no usable address", host)
	}
	return nil, lastErr
}

func (p *Pool) connectIP(ctx context.Context, addr *net.UDPAddr) (*clientConn, error) {
	network, laddr := "udp6", "[::]:0"
	if addr.IP.To4() != nil {
		network, laddr = "udp4", "0.0.0.0:0"
	}
	pc, err := transport.NewOutboundListenConfig().ListenPacket(ctx, network, laddr)
	if err != nil {
		return nil, err
	}
	tr := &qgo.Transport{Conn: pc}
	conn, err := tr.Dial(ctx, addr, p.tls, p.qconf)
	if err != nil {
		_ = tr.Close()
		_ = pc.Close()
		return nil, err
	}
	c := &clientConn{conn: conn, tr: tr, pc: pc, born: time.Now()}
	if p.cfg.EnableDatagrams && supportsDatagrams(conn) {
		c.mux = newDatagramMux(conn)
		go c.mux.run(conn.Context())
	}
	return c, nil
}

// watch forgets c once it dies and releases its socket.
func (p *Pool) watch(c *clientConn) {
	<-c.conn.Context().Done()
	p.mu.Lock()
	if p.cur == c {
		p.cur = nil
	}
	delete(p.draining, c)
	p.mu.Unlock()
	c.close(appErrNone, "")
}

// ResetNetwork retires the current connection after the network changed: new
// streams use a fresh connection from a fresh socket, while streams already
// open finish on the old one, which closes once they are gone or it idles out.
func (p *Pool) ResetNetwork() {
	p.mu.Lock()
	p.gen++
	c := p.cur
	p.cur = nil
	if c != nil {
		p.draining[c] = struct{}{}
		c.draining.Store(true)
	}
	p.lastErr = nil
	p.mu.Unlock()
	if c != nil && c.active.Load() == 0 {
		c.close(appErrNone, "network changed")
	}
}

// Close closes every connection; open streams fail.
func (p *Pool) Close() error {
	p.cancel()
	p.mu.Lock()
	p.closed = true
	conns := make([]*clientConn, 0, len(p.draining)+1)
	if p.cur != nil {
		conns = append(conns, p.cur)
		p.cur = nil
	}
	for c := range p.draining {
		conns = append(conns, c)
	}
	clear(p.draining)
	p.mu.Unlock()
	for _, c := range conns {
		c.close(appErrNone, "client closed")
	}
	return nil
}

// Stats describes a pool for telemetry.
type Stats struct {
	Connected     bool
	Target        string
	Age           time.Duration
	ActiveStreams int64
	Draining      int
	RTT           time.Duration
	BytesSent     uint64
	BytesReceived uint64
	Datagrams     bool
	LastError     string
}

// Stats returns a snapshot without dialing.
func (p *Pool) Stats() Stats {
	p.mu.Lock()
	c := p.cur
	st := Stats{Target: p.cfg.Addr, Draining: len(p.draining)}
	if p.lastErr != nil {
		st.LastError = p.lastErr.Error()
	}
	p.mu.Unlock()
	if c != nil && c.alive() {
		cs := c.conn.ConnectionStats()
		st.Connected = true
		st.Age = time.Since(c.born)
		st.ActiveStreams = c.active.Load()
		st.RTT = cs.SmoothedRTT
		st.BytesSent = cs.BytesSent
		st.BytesReceived = cs.BytesReceived
		st.Datagrams = c.mux != nil
	}
	return st
}

// openStream opens a stream for op and writes its header. extra is appended
// to the header (the UDP datagram session id).
func (p *Pool) openStream(ctx context.Context, op byte, extra uint64) (*clientConn, *qgo.Stream, error) {
	user, err := p.user()
	if err != nil {
		return nil, nil, err
	}
	for attempt := 0; ; attempt++ {
		c, err := p.get(ctx)
		if err != nil {
			return nil, nil, err
		}
		c.active.Add(1)
		str, err := c.conn.OpenStreamSync(ctx)
		if err != nil {
			p.release(c)
			if ctx.Err() == nil && !c.alive() && attempt == 0 {
				continue // the connection died under us; redial once
			}
			return nil, nil, toStatus(err)
		}
		hdr := make([]byte, 0, streamHeaderLen+8)
		hdr = appendStreamHeader(hdr, op, user)
		if op == opPacket {
			hdr = quicvarint.Append(hdr, extra)
		}
		if _, err := str.Write(hdr); err != nil {
			str.CancelRead(streamCode(codes.Canceled))
			str.CancelWrite(streamCode(codes.Canceled))
			p.release(c)
			return nil, nil, toStatus(err)
		}
		return c, str, nil
	}
}

// release returns a stream slot and closes a drained connection.
func (p *Pool) release(c *clientConn) {
	if c.active.Add(-1) == 0 && c.draining.Load() {
		c.close(appErrNone, "network changed")
	}
}

func newClientStream[Req, Res any](ctx context.Context, p *Pool, c *clientConn, str *qgo.Stream, dg *datagramSession) *clientStream[Req, Res] {
	cs := &clientStream[Req, Res]{stream: newStream(str), ctx: ctx}
	cs.dg = dg
	cs.release = func() { p.release(c) }
	cs.stop = context.AfterFunc(ctx, func() { cs.finish(streamCode(codes.Canceled)) })
	return cs
}

// Proxy opens a TCP session stream.
func (p *Pool) Proxy(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[proxy.ProxySRC, proxy.ProxyDST], error) {
	c, str, err := p.openStream(ctx, opProxy, 0)
	if err != nil {
		return nil, err
	}
	return newClientStream[proxy.ProxySRC, proxy.ProxyDST](ctx, p, c, str, nil), nil
}

// ProxyPacket opens a UDP session stream, offering datagrams when the
// connection negotiated them.
func (p *Pool) ProxyPacket(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[proxy.PacketFrame, proxy.PacketFrame], error) {
	for attempt := 0; ; attempt++ {
		c, err := p.get(ctx)
		if err != nil {
			return nil, err
		}
		var dg *datagramSession
		var id uint32
		if c.mux != nil {
			id = c.sessionID()
			dg, _ = c.mux.register(id)
			if dg == nil {
				id = 0
			}
		}
		c2, str, err := p.openStream(ctx, opPacket, uint64(id))
		if err == nil && c2 != c {
			// The connection changed between get and open; the id belongs to
			// the old one. Retry once on the new connection.
			str.CancelRead(streamCode(codes.Canceled))
			str.CancelWrite(streamCode(codes.Canceled))
			p.release(c2)
			err = status.Error(codes.Unavailable, "quic: connection changed")
			if dg != nil {
				dg.close()
				dg = nil
			}
			if attempt == 0 {
				continue
			}
		}
		if err != nil {
			if dg != nil {
				dg.close()
			}
			return nil, err
		}
		return newClientStream[proxy.PacketFrame, proxy.PacketFrame](ctx, p, c2, str, dg), nil
	}
}

// DnsExchange carries one DNS wire query.
func (p *Pool) DnsExchange(ctx context.Context, in *proxy.DnsExchangeRequest, _ ...grpc.CallOption) (*proxy.DnsExchangeResponse, error) {
	c, str, err := p.openStream(ctx, opDNS, 0)
	if err != nil {
		return nil, err
	}
	cs := newClientStream[proxy.DnsExchangeRequest, proxy.DnsExchangeResponse](ctx, p, c, str, nil)
	// The DNS operation has no header frame.
	cs.hdrOnce.Do(func() {})
	defer cs.finish(streamCode(codes.Canceled))
	if err := cs.SendMsg(in); err != nil {
		return nil, err
	}
	_ = cs.CloseSend()
	resp, err := cs.Recv()
	if errors.Is(err, io.EOF) {
		return nil, status.Error(codes.Internal, "quic: DNS exchange returned no response")
	}
	if err != nil {
		return nil, err
	}
	// Read the status frame so a failure reported after the message is not
	// mistaken for success.
	var extra proxy.DnsExchangeResponse
	switch err := cs.RecvMsg(&extra); {
	case err == nil:
		return nil, errProtocol
	case !errors.Is(err, io.EOF):
		return nil, err
	}
	return resp, nil
}

// DnsResolve is not carried over QUIC; DnsExchange replaces it.
func (p *Pool) DnsResolve(context.Context, *proxy.DnsRequest, ...grpc.CallOption) (*proxy.DnsResponse, error) {
	return nil, status.Error(codes.Unimplemented, "quic: DnsResolve is not supported; use DnsExchange")
}

// Ping performs an authenticated round trip over a QUIC stream to verify that
// the server accepts our user UUID and responds end-to-end.
func (p *Pool) Ping(ctx context.Context, _ *proxy.PingRequest, _ ...grpc.CallOption) (*proxy.PingResponse, error) {
	c, str, err := p.openStream(ctx, opPing, 0)
	if err != nil {
		return nil, err
	}
	cs := newClientStream[proxy.PingRequest, proxy.PingResponse](ctx, p, c, str, nil)
	// Ping carries no header frame; the server replies with only a status frame.
	cs.hdrOnce.Do(func() {})
	defer cs.finish(streamCode(codes.Canceled))
	_ = cs.CloseSend()
	var resp proxy.PingResponse
	switch err := cs.RecvMsg(&resp); {
	case errors.Is(err, io.EOF):
		return &resp, nil
	case err == nil:
		return nil, errProtocol
	default:
		return nil, err
	}
}
