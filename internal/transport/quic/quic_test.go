package quic

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	qgo "github.com/quic-go/quic-go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
	proxy "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
)

const testUser = "0f8e1b9a-3c2d-4e5f-8a7b-6c5d4e3f2a1b"

// testCert returns a self-signed certificate for 127.0.0.1 and a pool that
// trusts it.
func testCert(t testing.TB) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "spaceship.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"spaceship.test"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// echoHandler echoes every carrier operation and records the user each
// stream authenticated as.
type echoHandler struct {
	calls atomic.Int64
	user  atomic.Value
}

func (h *echoHandler) Proxy(s proxy.Proxy_ProxyServer) error {
	h.calls.Add(1)
	uid, _ := rpc.UserIDFromContext(s.Context())
	h.user.Store(uid)
	if err := s.SendHeader(nil); err != nil {
		return err
	}
	for {
		m, err := s.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		p := m.GetPayload()
		if string(p) == "fail" {
			return status.Error(codes.PermissionDenied, "told to fail")
		}
		if err := s.Send(&proxy.ProxyDST{Status: proxy.ProxyStatus_Session, HeaderOrPayload: &proxy.ProxyDST_Payload{Payload: append([]byte(nil), p...)}}); err != nil {
			return err
		}
	}
}

func (h *echoHandler) ProxyPacket(s proxy.Proxy_ProxyPacketServer) error {
	h.calls.Add(1)
	for {
		f, err := s.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if f.Init != nil {
			if err := s.Send(&proxy.PacketFrame{Status: proxy.PacketStatus_PacketAccepted}); err != nil {
				return err
			}
			continue
		}
		if err := s.Send(&proxy.PacketFrame{Ip: f.Ip, Port: f.Port, Payload: f.Payload}); err != nil {
			return err
		}
	}
}

func (h *echoHandler) DnsExchange(_ context.Context, req *proxy.DnsExchangeRequest) (*proxy.DnsExchangeResponse, error) {
	h.calls.Add(1)
	if len(req.WireQuery) == 0 {
		return nil, status.Error(codes.InvalidArgument, "empty")
	}
	out := append([]byte("re:"), req.WireQuery...)
	return &proxy.DnsExchangeResponse{WireResponse: out}, nil
}

type testEnv struct {
	addr   string
	srv    *Server
	pool   *Pool
	h      *echoHandler
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
}

func startEnv(t *testing.T, mutate func(*ServerConfig), poolCfg func(*ClientConfig)) *testEnv {
	t.Helper()
	cert, roots := testCert(t)
	u := uuid.MustParse(testUser)
	h := &echoHandler{}
	cfg := ServerConfig{
		Handler:         h,
		Users:           map[[16]byte]string{u: testUser},
		TLS:             &tls.Config{Certificates: []tls.Certificate{cert}},
		EnableDatagrams: true,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	env := &testEnv{addr: pc.LocalAddr().String(), srv: srv, h: h, cancel: cancel, done: make(chan error, 1)}
	go func() { env.done <- srv.Serve(ctx, pc) }()
	ccfg := ClientConfig{
		Addr:            env.addr,
		TLS:             &tls.Config{RootCAs: roots, ServerName: "spaceship.test"},
		UserID:          func() string { return testUser },
		EnableDatagrams: true,
	}
	if poolCfg != nil {
		poolCfg(&ccfg)
	}
	env.pool, err = NewPool(ccfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(env.stop)
	return env
}

func (e *testEnv) stop() {
	e.once.Do(func() {
		_ = e.pool.Close()
		e.cancel()
		select {
		case <-e.done:
		case <-time.After(10 * time.Second):
			panic("quic server did not stop")
		}
	})
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestProxyStreamRoundTripAndStatus(t *testing.T) {
	env := startEnv(t, nil, nil)
	ctx := ctxT(t)
	s, err := env.pool.Proxy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Header(); err != nil {
		t.Fatalf("Header() = %v", err)
	}
	big := bytes.Repeat([]byte("0123456789abcdef"), 64*1024) // 1 MiB, several flow-control windows
	for _, p := range [][]byte{[]byte("hello"), big} {
		if err := s.Send(&proxy.ProxySRC{HeaderOrPayload: &proxy.ProxySRC_Payload{Payload: p}}); err != nil {
			t.Fatal(err)
		}
		m, err := s.Recv()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(m.GetPayload(), p) {
			t.Fatalf("echo of %d bytes returned %d bytes", len(p), len(m.GetPayload()))
		}
		rpc.ReleaseMessageBuffers(m)
	}
	if got, _ := env.h.user.Load().(string); got != testUser {
		t.Fatalf("handler user = %q, want %q", got, testUser)
	}
	if err := s.CloseSend(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("Recv after CloseSend = %v, want io.EOF", err)
	}

	// A handler error arrives as its gRPC status.
	s2, err := env.pool.Proxy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = s2.Send(&proxy.ProxySRC{HeaderOrPayload: &proxy.ProxySRC_Payload{Payload: []byte("fail")}})
	if _, err := s2.Recv(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("Recv = %v, want PermissionDenied", err)
	}
	waitStreams(t, env.pool, 0)
}

func waitStreams(t *testing.T, p *Pool, want int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if p.Stats().ActiveStreams == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("active streams = %d, want %d", p.Stats().ActiveStreams, want)
}

func TestPacketStreamDatagramsAndFallback(t *testing.T) {
	for _, tc := range []struct {
		name            string
		serverDatagrams bool
		clientDatagrams bool
		wantDatagrams   bool
	}{
		{"datagrams", true, true, true},
		{"server disabled", false, true, false},
		{"client disabled", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := startEnv(t,
				func(c *ServerConfig) { c.EnableDatagrams = tc.serverDatagrams },
				func(c *ClientConfig) { c.EnableDatagrams = tc.clientDatagrams })
			ctx := ctxT(t)
			s, err := env.pool.ProxyPacket(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Send(&proxy.PacketFrame{Init: &proxy.PacketInit{}}); err != nil {
				t.Fatal(err)
			}
			if f, err := s.Recv(); err != nil || f.Status != proxy.PacketStatus_PacketAccepted {
				t.Fatalf("accept = %v, %v", f, err)
			}
			small := []byte("small datagram")
			large := bytes.Repeat([]byte{'L'}, 8000) // larger than any QUIC datagram
			for _, p := range [][]byte{small, large, small} {
				if err := s.Send(&proxy.PacketFrame{Ip: []byte{127, 0, 0, 1}, Port: 53, Payload: p}); err != nil {
					t.Fatal(err)
				}
				f, err := s.Recv()
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(f.Payload, p) || f.Port != 53 {
					t.Fatalf("echo = %d bytes port %d, want %d bytes port 53", len(f.Payload), f.Port, len(p))
				}
			}
			env.pool.mu.Lock()
			c := env.pool.cur
			env.pool.mu.Unlock()
			var delivered uint64
			if c.mux != nil {
				delivered = c.mux.delivered.Load()
			}
			if tc.wantDatagrams && delivered != 2 {
				t.Fatalf("datagrams delivered to client = %d, want 2 (large frame on the stream)", delivered)
			}
			if !tc.wantDatagrams && delivered != 0 {
				t.Fatalf("datagrams delivered = %d without negotiation", delivered)
			}
			_ = s.CloseSend()
			if _, err := s.Recv(); !errors.Is(err, io.EOF) {
				t.Fatalf("final Recv = %v, want io.EOF", err)
			}
			waitStreams(t, env.pool, 0)
			if c.mux != nil {
				c.mux.mu.Lock()
				n := len(c.mux.sessions)
				c.mux.mu.Unlock()
				if n != 0 {
					t.Fatalf("%d datagram sessions left registered", n)
				}
			}
		})
	}
}

func TestDNSExchange(t *testing.T) {
	env := startEnv(t, nil, nil)
	ctx := ctxT(t)
	resp, err := env.pool.DnsExchange(ctx, &proxy.DnsExchangeRequest{WireQuery: []byte("q")})
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.WireResponse) != "re:q" {
		t.Fatalf("response = %q", resp.WireResponse)
	}
	if _, err := env.pool.DnsExchange(ctx, &proxy.DnsExchangeRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty query error = %v, want InvalidArgument", err)
	}
	if _, err := env.pool.DnsResolve(ctx, &proxy.DnsRequest{}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("DnsResolve = %v, want Unimplemented", err)
	}
	waitStreams(t, env.pool, 0)
}

func TestUnknownUserClosesConnectionWithoutHandler(t *testing.T) {
	env := startEnv(t, nil, func(c *ClientConfig) {
		c.UserID = func() string { return "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" }
	})
	ctx := ctxT(t)
	s, err := env.pool.Proxy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Header(); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("Header() = %v, want Unauthenticated", err)
	}
	if n := env.h.calls.Load(); n != 0 {
		t.Fatalf("handler ran %d times for an unknown user", n)
	}
	// A non-UUID user id never leaves the client.
	bad, err := NewPool(ClientConfig{Addr: env.addr, UserID: func() string { return "not-a-uuid" }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bad.Close() }()
	if _, err := bad.Proxy(ctx); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("non-UUID user = %v, want Unauthenticated", err)
	}
}

// rawConn dials the server with quic-go directly to send malformed headers.
func rawConn(t *testing.T, env *testEnv) *qgo.Conn {
	t.Helper()
	tlsConf := env.pool.tls.Clone()
	conn, err := qgo.DialAddr(ctxT(t), env.addr, tlsConf, &qgo.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "") })
	return conn
}

func appCode(err error) qgo.ApplicationErrorCode {
	var ae *qgo.ApplicationError
	if errors.As(err, &ae) {
		return ae.ErrorCode
	}
	return 0xffff
}

func TestServerRejectsBadVersionAndIdlePeers(t *testing.T) {
	env := startEnv(t, func(c *ServerConfig) { c.AuthTimeout = 300 * time.Millisecond }, nil)

	conn := rawConn(t, env)
	str, err := conn.OpenStreamSync(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	u := uuid.MustParse(testUser)
	hdr := appendStreamHeader(nil, opProxy, u)
	hdr[0] = 99
	if _, err := str.Write(hdr); err != nil {
		t.Fatal(err)
	}
	<-conn.Context().Done()
	if c := appCode(context.Cause(conn.Context())); c != appErrVersion {
		t.Fatalf("close code = %#x, want %#x", uint64(c), uint64(appErrVersion))
	}

	// A peer that never presents a stream header is closed after AuthTimeout.
	idle := rawConn(t, env)
	select {
	case <-idle.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("idle unauthenticated connection was not closed")
	}
	if c := appCode(context.Cause(idle.Context())); c != appErrUnauthenticated {
		t.Fatalf("idle close code = %#x, want %#x", uint64(c), uint64(appErrUnauthenticated))
	}
	if n := env.h.calls.Load(); n != 0 {
		t.Fatalf("handler ran %d times", n)
	}
}

func TestServerUnknownOperationIsUnimplemented(t *testing.T) {
	env := startEnv(t, nil, nil)
	conn := rawConn(t, env)
	str, err := conn.OpenStreamSync(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := str.Write(appendStreamHeader(nil, opControl, uuid.MustParse(testUser))); err != nil {
		t.Fatal(err)
	}
	_ = str.Close()
	fr := newFrameReader(str)
	typ, err := fr.next()
	if err != nil || typ != frameStatus {
		t.Fatalf("first frame = %d, %v; want status", typ, err)
	}
	st, err := fr.readStatus()
	if err != nil || st.Code() != codes.Unimplemented {
		t.Fatalf("status = %v, %v; want Unimplemented", st, err)
	}
}

func TestServerConnectionLimit(t *testing.T) {
	env := startEnv(t, func(c *ServerConfig) { c.MaxConnections = 1 }, nil)
	if err := env.pool.Ready(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for env.srv.Connections() != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	second := rawConn(t, env)
	select {
	case <-second.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("connection over the limit was not closed")
	}
	if c := appCode(context.Cause(second.Context())); c != appErrBusy {
		t.Fatalf("close code = %#x, want busy", uint64(c))
	}
	if _, err := env.pool.DnsExchange(ctxT(t), &proxy.DnsExchangeRequest{WireQuery: []byte("x")}); err != nil {
		t.Fatalf("admitted connection stopped working: %v", err)
	}
}

func TestResetNetworkDrainsOldConnection(t *testing.T) {
	env := startEnv(t, nil, nil)
	ctx := ctxT(t)
	s, err := env.pool.Proxy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Header(); err != nil {
		t.Fatal(err)
	}
	env.pool.mu.Lock()
	old := env.pool.cur
	env.pool.mu.Unlock()

	env.pool.ResetNetwork()
	if st := env.pool.Stats(); st.Draining != 1 || st.Connected {
		t.Fatalf("after reset: %+v, want one draining and no current connection", st)
	}
	// New work moves to a fresh connection.
	if _, err := env.pool.DnsExchange(ctx, &proxy.DnsExchangeRequest{WireQuery: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	env.pool.mu.Lock()
	fresh := env.pool.cur
	env.pool.mu.Unlock()
	if fresh == nil || fresh == old {
		t.Fatal("reset did not move new streams to a new connection")
	}
	// The open stream still works on the old connection.
	if err := s.Send(&proxy.ProxySRC{HeaderOrPayload: &proxy.ProxySRC_Payload{Payload: []byte("still")}}); err != nil {
		t.Fatal(err)
	}
	if m, err := s.Recv(); err != nil || string(m.GetPayload()) != "still" {
		t.Fatalf("draining stream echo = %v, %v", m, err)
	}
	_ = s.CloseSend()
	if _, err := s.Recv(); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	select {
	case <-old.conn.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("drained connection was not closed")
	}
	deadline := time.Now().Add(5 * time.Second)
	for env.pool.Stats().Draining != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := env.pool.Stats().Draining; n != 0 {
		t.Fatalf("draining = %d after the old connection closed", n)
	}
}

func TestContextCancelReleasesStream(t *testing.T) {
	env := startEnv(t, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	s, err := env.pool.Proxy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Header(); err != nil {
		t.Fatal(err)
	}
	recvErr := make(chan error, 1)
	go func() { _, err := s.Recv(); recvErr <- err }()
	cancel()
	select {
	case err := <-recvErr:
		if status.Code(err) != codes.Canceled {
			t.Fatalf("Recv after cancel = %v, want Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Recv did not return after cancel")
	}
	waitStreams(t, env.pool, 0)
}

func TestShutdownLeavesNoGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	func() {
		env := startEnv(t, nil, nil)
		ctx := ctxT(t)
		for range 5 {
			s, err := env.pool.ProxyPacket(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_ = s.Send(&proxy.PacketFrame{Init: &proxy.PacketInit{}})
			if _, err := s.Recv(); err != nil {
				t.Fatal(err)
			}
			_ = s.Send(&proxy.PacketFrame{Payload: []byte("x")})
			if _, err := s.Recv(); err != nil {
				t.Fatal(err)
			}
		}
		// Streams are left open on purpose: shutdown must end them.
		env.stop()
	}()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	buf := make([]byte, 1<<16)
	n := runtime.Stack(buf, true)
	t.Fatalf("goroutines: before %d, after %d\n%s", before, runtime.NumGoroutine(), buf[:n])
}

func TestWireHelpers(t *testing.T) {
	var buf bytes.Buffer
	fw := newFrameWriter(&buf)
	if err := fw.writeHeader(headerFlagDatagrams); err != nil {
		t.Fatal(err)
	}
	if err := fw.writeMessage(&proxy.DnsExchangeResponse{WireResponse: []byte("abc")}); err != nil {
		t.Fatal(err)
	}
	if err := fw.writeStatus(status.New(codes.Aborted, string(bytes.Repeat([]byte("m"), 5000)))); err != nil {
		t.Fatal(err)
	}
	fr := newFrameReader(&buf)
	if typ, _ := fr.next(); typ != frameHeader {
		t.Fatalf("type = %d", typ)
	}
	if f, _ := fr.readHeader(); f != headerFlagDatagrams {
		t.Fatalf("flags = %d", f)
	}
	if typ, _ := fr.next(); typ != frameMessage {
		t.Fatalf("type = %d", typ)
	}
	var resp proxy.DnsExchangeResponse
	if err := fr.readMessage(&resp); err != nil || string(resp.WireResponse) != "abc" {
		t.Fatalf("message = %q, %v", resp.WireResponse, err)
	}
	if typ, _ := fr.next(); typ != frameStatus {
		t.Fatalf("type = %d", typ)
	}
	st, err := fr.readStatus()
	if err != nil || st.Code() != codes.Aborted || len(st.Message()) != maxStatusMessage {
		t.Fatalf("status = %v (%d bytes), %v", st.Code(), len(st.Message()), err)
	}

	// A length beyond the message ceiling is refused before allocating.
	huge := []byte{frameMessage}
	huge = append(huge, 0xc0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff)
	fr = newFrameReader(bytes.NewReader(huge))
	_, _ = fr.next()
	if err := fr.readMessage(&resp); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("oversized frame = %v, want ResourceExhausted", err)
	}

	// Truncated frames are transport failures, not clean ends.
	fr = newFrameReader(bytes.NewReader([]byte{frameMessage, 5, 'a'}))
	_, _ = fr.next()
	if err := fr.readMessage(&resp); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated frame = %v", err)
	}

	for _, tc := range []struct {
		err  error
		want codes.Code
	}{
		{&qgo.StreamError{ErrorCode: streamCode(codes.Canceled), Remote: true}, codes.Canceled},
		{&qgo.StreamError{ErrorCode: 7}, codes.Unavailable},
		{&qgo.ApplicationError{ErrorCode: appErrUnauthenticated, Remote: true}, codes.Unauthenticated},
		{&qgo.ApplicationError{ErrorCode: appErrBusy, Remote: true}, codes.ResourceExhausted},
		{&qgo.IdleTimeoutError{}, codes.Unavailable},
		{context.DeadlineExceeded, codes.DeadlineExceeded},
		{io.ErrUnexpectedEOF, codes.Unavailable},
	} {
		if got := status.Code(toStatus(tc.err)); got != tc.want {
			t.Errorf("toStatus(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
	if err := toStatus(&qgo.StreamError{ErrorCode: streamCode(codes.OK), Remote: true}); !errors.Is(err, io.EOF) {
		t.Errorf("OK reset = %v, want io.EOF", err)
	}
}

func TestConfigValidationAndClamps(t *testing.T) {
	cert, _ := testCert(t)
	if _, err := NewServer(ServerConfig{TLS: &tls.Config{Certificates: []tls.Certificate{cert}}}); err == nil {
		t.Error("server without handler accepted")
	}
	if _, err := NewServer(ServerConfig{Handler: &echoHandler{}, TLS: &tls.Config{}}); err == nil {
		t.Error("server without certificate accepted")
	}
	s, err := NewServer(ServerConfig{
		Handler:            &echoHandler{},
		TLS:                &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		MaxIdleTimeout:     time.Hour,
		MaxIncomingStreams: 1 << 30,
		MaxConnections:     1 << 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.qconf.MaxIdleTimeout != MaxMaxIdleTimeout || s.qconf.MaxIncomingStreams != MaxMaxIncomingStreams ||
		s.cfg.MaxConnections != MaxMaxConnections {
		t.Errorf("limits not clamped: %+v", s.cfg)
	}
	if s.tls.MinVersion != tls.VersionTLS13 || s.qconf.Allow0RTT || s.tls.NextProtos[0] != DefaultALPN {
		t.Errorf("server TLS not hardened: min %x 0rtt %v alpn %v", s.tls.MinVersion, s.qconf.Allow0RTT, s.tls.NextProtos)
	}
	for _, cfg := range []ClientConfig{
		{UserID: func() string { return testUser }},
		{Addr: "no-port", UserID: func() string { return testUser }},
		{Addr: "127.0.0.1:443"},
	} {
		if _, err := NewPool(cfg); err == nil {
			t.Errorf("NewPool(%+v) accepted", cfg)
		}
	}
	p, err := NewPool(ClientConfig{Addr: "example.com:443", UserID: func() string { return testUser }, KeepAlive: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	if p.tls.ServerName != "example.com" || p.tls.MinVersion != tls.VersionTLS13 || p.qconf.KeepAlivePeriod != MaxKeepAlive {
		t.Errorf("pool defaults: sni %q min %x keepalive %v", p.tls.ServerName, p.tls.MinVersion, p.qconf.KeepAlivePeriod)
	}
	table, skipped := UserTable([]string{testUser, "plain-name", testUser})
	if len(table) != 1 || len(skipped) != 1 || skipped[0] != "plain-name" {
		t.Errorf("UserTable = %v, skipped %v", table, skipped)
	}
}

// TestServerBoundsUnauthenticatedStreams fills every pre-authentication slot
// with partial headers. A further stream must wait, even with a valid header,
// and must be served once a slot frees up.
func TestServerBoundsUnauthenticatedStreams(t *testing.T) {
	env := startEnv(t, func(c *ServerConfig) { c.AuthTimeout = 5 * time.Second }, nil)
	conn := rawConn(t, env)
	header := appendStreamHeader(nil, opProxy, uuid.MustParse(testUser))
	open := func(b []byte) *qgo.Stream {
		t.Helper()
		str, err := conn.OpenStreamSync(ctxT(t))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := str.Write(b); err != nil {
			t.Fatal(err)
		}
		return str
	}
	var parked []*qgo.Stream
	for range maxPreAuthStreams {
		parked = append(parked, open(header[:1]))
	}
	time.Sleep(100 * time.Millisecond) // let the server accept them all
	extra := open(header)
	time.Sleep(200 * time.Millisecond)
	if n := env.h.calls.Load(); n != 0 {
		t.Fatalf("%d handlers ran while every slot was taken", n)
	}
	if _, err := parked[0].Write(header[1:]); err != nil {
		t.Fatal(err)
	}
	_ = extra.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err != nil {
		t.Fatalf("the waiting stream was not served: %v", err)
	}
}

// TestBurstOnFreshConnectionIsServed opens many sessions at once before the
// connection's first header has been checked.
func TestBurstOnFreshConnectionIsServed(t *testing.T) {
	for range 25 {
		env := startEnv(t, nil, nil)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 64 {
			wg.Go(func() {
				<-start
				if _, err := env.pool.DnsExchange(ctxT(t), &proxy.DnsExchangeRequest{WireQuery: []byte("q")}); err != nil {
					t.Errorf("session refused: %v", err)
				}
			})
		}
		close(start)
		wg.Wait()
		env.stop()
		if t.Failed() {
			return
		}
	}
}

// TestCancelUnblocksMergedReceive cancels datagram-enabled UDP streams while
// Recv is blocked. The client ignores stream frames, so the merge goroutine
// is left holding the stream's end and competing with done: before done was
// observed by recvMerged, Recv could block forever.
func TestCancelUnblocksMergedReceive(t *testing.T) {
	env := startEnv(t, nil, nil)
	// Hold every merged item until the stream is finished, so the offer
	// always races with done and the goroutine often takes the done case.
	hold := func(s *stream) {
		select {
		case <-s.done:
		case <-time.After(50 * time.Millisecond):
		}
	}
	mergeHoldBeforeSend.Store(&hold)
	defer mergeHoldBeforeSend.Store(nil)
	for i := range 200 {
		ctx, cancel := context.WithCancel(context.Background())
		s, err := env.pool.ProxyPacket(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Send(&proxy.PacketFrame{Init: &proxy.PacketInit{}}); err != nil {
			t.Fatal(err)
		}
		if f, err := s.Recv(); err != nil || f.Status != proxy.PacketStatus_PacketAccepted {
			t.Fatalf("iteration %d: accept = %v, %v", i, f, err)
		}
		recvErr := make(chan error, 1)
		go func() { _, err := s.Recv(); recvErr <- err }()
		time.Sleep(time.Duration(i%5) * time.Millisecond)
		cancel()
		select {
		case err := <-recvErr:
			if status.Code(err) != codes.Canceled {
				t.Fatalf("iteration %d: Recv after cancel = %v, want Canceled", i, err)
			}
		case <-time.After(5 * time.Second):
			buf := make([]byte, 1<<16)
			n := runtime.Stack(buf, true)
			t.Fatalf("iteration %d: Recv stayed blocked after cancel\n%s", i, buf[:n])
		}
		waitStreams(t, env.pool, 0)
	}
}
