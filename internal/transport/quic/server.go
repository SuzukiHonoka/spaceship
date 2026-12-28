package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	qgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
	proxy "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
)

// Server defaults and ceilings. The ceilings bound what a configuration may
// ask for, so one listener cannot be configured into exhausting the process.
const (
	DefaultMaxIdleTimeout     = 60 * time.Second
	MaxMaxIdleTimeout         = 10 * time.Minute
	DefaultMaxIncomingStreams = 1024
	MaxMaxIncomingStreams     = 65536
	DefaultMaxConnections     = 4096
	MaxMaxConnections         = 65536
	// DefaultAuthTimeout bounds how long a peer may hold a connection or a
	// new stream before presenting a valid stream header.
	DefaultAuthTimeout = 10 * time.Second
	// maxPreAuthStreams bounds the streams an unauthenticated connection may
	// have waiting for their header, so a peer that only finished the TLS
	// handshake cannot park a goroutine per allowed stream. Later streams are
	// accepted as those finish.
	maxPreAuthStreams = 8
)

// Handler serves the Proxy RPCs. The gRPC transport's server implements it,
// so both carriers share one set of handlers, admission limits and counters.
type Handler interface {
	Proxy(proxy.Proxy_ProxyServer) error
	ProxyPacket(proxy.Proxy_ProxyPacketServer) error
	DnsExchange(context.Context, *proxy.DnsExchangeRequest) (*proxy.DnsExchangeResponse, error)
}

// ServerConfig configures a QUIC listener.
type ServerConfig struct {
	Handler Handler
	// Users maps the binary UUID presented in stream headers to the configured
	// user id handlers see through rpc.UserIDFromContext.
	Users map[[16]byte]string
	// TLS carries the server certificate. The listener forces TLS 1.3 and
	// sets NextProtos to ALPN.
	TLS                *tls.Config
	ALPN               string
	MaxIdleTimeout     time.Duration
	MaxIncomingStreams int64
	MaxConnections     int
	EnableDatagrams    bool
	AuthTimeout        time.Duration
}

// UserTable builds ServerConfig.Users from configured user ids. Ids that are
// not UUIDs cannot be presented on the QUIC wire and are returned as skipped.
func UserTable(ids []string) (table map[[16]byte]string, skipped []string) {
	table = make(map[[16]byte]string, len(ids))
	for _, id := range ids {
		u, err := uuid.Parse(id)
		if err != nil {
			skipped = append(skipped, id)
			continue
		}
		if _, dup := table[u]; !dup {
			table[u] = id
		}
	}
	return table, skipped
}

// Server accepts QUIC connections and serves their streams with a Handler.
type Server struct {
	cfg   ServerConfig
	tls   *tls.Config
	qconf *qgo.Config
	conns atomic.Int64
	wg    sync.WaitGroup
}

// NewServer validates cfg and fills defaults.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Handler == nil {
		return nil, errors.New("quic: server needs a handler")
	}
	if cfg.TLS == nil || (len(cfg.TLS.Certificates) == 0 && cfg.TLS.GetCertificate == nil) {
		return nil, errors.New("quic: server needs a TLS certificate")
	}
	if cfg.ALPN == "" {
		cfg.ALPN = DefaultALPN
	}
	if cfg.MaxIdleTimeout <= 0 {
		cfg.MaxIdleTimeout = DefaultMaxIdleTimeout
	}
	cfg.MaxIdleTimeout = min(cfg.MaxIdleTimeout, MaxMaxIdleTimeout)
	if cfg.MaxIncomingStreams <= 0 {
		cfg.MaxIncomingStreams = DefaultMaxIncomingStreams
	}
	cfg.MaxIncomingStreams = min(cfg.MaxIncomingStreams, MaxMaxIncomingStreams)
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = DefaultMaxConnections
	}
	cfg.MaxConnections = min(cfg.MaxConnections, MaxMaxConnections)
	if cfg.AuthTimeout <= 0 {
		cfg.AuthTimeout = DefaultAuthTimeout
	}
	tlsConf := cfg.TLS.Clone()
	tlsConf.MinVersion = tls.VersionTLS13
	tlsConf.NextProtos = []string{cfg.ALPN}
	if len(tlsConf.CurvePreferences) == 0 {
		tlsConf.CurvePreferences = append([]tls.CurveID(nil), rpc.DefaultCurvePreferences...)
	}
	return &Server{
		cfg: cfg,
		tls: tlsConf,
		qconf: &qgo.Config{
			HandshakeIdleTimeout:  min(cfg.AuthTimeout, 10*time.Second),
			MaxIdleTimeout:        cfg.MaxIdleTimeout,
			MaxIncomingStreams:    cfg.MaxIncomingStreams,
			MaxIncomingUniStreams: -1,
			EnableDatagrams:       cfg.EnableDatagrams,
			// 0-RTT data is replayable; every stream carries a proxy request.
			Allow0RTT: false,
		},
	}, nil
}

// ListenAndServe listens on the UDP address and serves until ctx ends.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("quic: listen %s: %w", addr, err)
	}
	return s.Serve(ctx, pc)
}

// Connections reports the number of open connections.
func (s *Server) Connections() int64 { return s.conns.Load() }

// Serve serves QUIC on pc until ctx ends, then closes every connection and
// waits for their handlers to return. It takes ownership of pc.
func (s *Server) Serve(ctx context.Context, pc net.PacketConn) error {
	tr := &qgo.Transport{Conn: pc}
	defer func() { _ = pc.Close() }()
	defer func() { _ = tr.Close() }()
	ln, err := tr.Listen(s.tls, s.qconf)
	if err != nil {
		return fmt.Errorf("quic: listen: %w", err)
	}
	defer func() { _ = ln.Close() }()
	log.Printf("quic: listening on %s", pc.LocalAddr())

	var acceptErr error
	for {
		conn, err := ln.Accept(ctx)
		if err != nil {
			if ctx.Err() == nil {
				acceptErr = err
			}
			break
		}
		if s.conns.Load() >= int64(s.cfg.MaxConnections) {
			_ = conn.CloseWithError(appErrBusy, "server busy")
			continue
		}
		s.conns.Add(1)
		s.wg.Add(1)
		go s.serveConn(ctx, conn)
	}
	_ = ln.Close()
	s.wg.Wait()
	return acceptErr
}

func (s *Server) serveConn(ctx context.Context, conn *qgo.Conn) {
	defer s.wg.Done()
	defer s.conns.Add(-1)

	stop := context.AfterFunc(ctx, func() { _ = conn.CloseWithError(appErrShutdown, "server shutting down") })
	defer stop()

	var authed atomic.Bool
	authTimer := time.AfterFunc(s.cfg.AuthTimeout, func() {
		if !authed.Load() {
			_ = conn.CloseWithError(appErrUnauthenticated, "")
		}
	})
	defer authTimer.Stop()

	connCtx := conn.Context()
	var mux *datagramMux
	if s.cfg.EnableDatagrams && supportsDatagrams(conn) {
		mux = newDatagramMux(conn)
		go mux.run(connCtx)
	}
	var streams sync.WaitGroup
	defer streams.Wait()
	preAuth := make(chan struct{}, maxPreAuthStreams)
	for {
		str, err := conn.AcceptStream(connCtx)
		if err != nil {
			return
		}
		gated := !authed.Load()
		if gated {
			// Wait for a slot instead of refusing the stream: a valid client
			// opens many sessions at once on a new connection, before its
			// first header has been checked. A peer that never sends one
			// stays at maxPreAuthStreams goroutines until AuthTimeout.
			select {
			case preAuth <- struct{}{}:
			case <-connCtx.Done():
				return
			}
		}
		streams.Add(1)
		go func() {
			defer streams.Done()
			s.serveStream(conn, str, mux, &authed, func() {
				if gated {
					gated = false
					<-preAuth
				}
			})
		}()
	}
}

func (s *Server) serveStream(conn *qgo.Conn, str *qgo.Stream, mux *datagramMux, authed *atomic.Bool, headerDone func()) {
	defer headerDone()
	_ = str.SetReadDeadline(time.Now().Add(s.cfg.AuthTimeout))
	var hdr [streamHeaderLen]byte
	if _, err := io.ReadFull(str, hdr[:]); err != nil {
		str.CancelRead(streamCode(codes.InvalidArgument))
		str.CancelWrite(streamCode(codes.InvalidArgument))
		return
	}
	if hdr[0] != wireVersion {
		_ = conn.CloseWithError(appErrVersion, "unsupported wire version")
		return
	}
	user, ok := s.cfg.Users[[16]byte(hdr[2:])]
	if !ok {
		// Close before reading anything else so an unauthenticated peer never
		// reaches a handler or allocates a proxy session.
		_ = conn.CloseWithError(appErrUnauthenticated, "")
		return
	}
	authed.Store(true)
	op := hdr[1]
	var dgID uint64
	if op == opPacket {
		id, err := quicvarint.Read(quicvarint.NewReader(str))
		if err != nil {
			str.CancelRead(streamCode(codes.InvalidArgument))
			str.CancelWrite(streamCode(codes.InvalidArgument))
			return
		}
		dgID = id
	}
	headerDone()
	if op != opDNS && op != opPing {
		// Proxy streams may idle as long as the carried session does; the
		// handlers own their own timeouts.
		_ = str.SetReadDeadline(time.Time{})
	}

	ctx := rpc.WithUserID(str.Context(), user)
	ctx = peer.NewContext(ctx, &peer.Peer{Addr: conn.RemoteAddr(), LocalAddr: conn.LocalAddr()})

	switch op {
	case opProxy:
		ss := &serverStream[proxy.ProxySRC, proxy.ProxyDST]{stream: newStream(str), ctx: ctx}
		ss.finish(s.cfg.Handler.Proxy(ss), true)
	case opPacket:
		ss := &serverStream[proxy.PacketFrame, proxy.PacketFrame]{stream: newStream(str), ctx: ctx}
		if mux != nil && dgID != 0 && dgID <= 1<<32-1 {
			if d, ok := mux.register(uint32(dgID)); ok {
				ss.dg = d
				ss.hdrFlags = headerFlagDatagrams
			}
		}
		ss.finish(s.cfg.Handler.ProxyPacket(ss), true)
	case opDNS:
		s.serveDNS(ctx, str)
	case opPing:
		s.servePing(ctx, str)
	default:
		// A newer client asking for an operation this server lacks degrades
		// the same way an unknown gRPC method does.
		ss := &serverStream[proxy.PacketFrame, proxy.PacketFrame]{stream: newStream(str), ctx: ctx}
		ss.finish(status.Errorf(codes.Unimplemented, "quic: unknown operation %d", op), false)
	}
}

func (s *Server) serveDNS(ctx context.Context, str *qgo.Stream) {
	ss := &serverStream[proxy.DnsExchangeRequest, proxy.DnsExchangeResponse]{stream: newStream(str), ctx: ctx}
	req, err := ss.Recv()
	if err != nil {
		ss.finish(status.Error(codes.InvalidArgument, "quic: missing DNS exchange request"), false)
		return
	}
	resp, err := s.cfg.Handler.DnsExchange(ctx, req)
	if err == nil {
		if werr := ss.fw.writeMessage(resp); werr != nil {
			str.CancelWrite(streamCode(codes.Unavailable))
			str.CancelRead(streamCode(codes.Unavailable))
			ss.markDone()
			return
		}
	}
	ss.finish(err, false)
}

func (s *Server) servePing(ctx context.Context, str *qgo.Stream) {
	ss := &serverStream[proxy.PingRequest, proxy.PingResponse]{stream: newStream(str), ctx: ctx}
	ss.finish(nil, false)
}
