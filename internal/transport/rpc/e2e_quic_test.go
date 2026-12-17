package rpc_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	quictransport "github.com/SuzukiHonoka/spaceship/v2/internal/transport/quic"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/server"
	serverconfig "github.com/SuzukiHonoka/spaceship/v2/pkg/config/server"
	pkgdns "github.com/SuzukiHonoka/spaceship/v2/pkg/dns"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// quicTestUUID is a UUID because the QUIC wire carries the user id in binary.
const quicTestUUID = "3a1f6c2e-9b4d-4e8a-b7c5-1d2e3f4a5b6c"

type quicTestServer struct {
	addr     string // TCP (gRPC) and UDP (QUIC) on the same port
	certPath string
	stopQUIC func()
}

type quicServerOptions struct {
	datagrams bool
	resolver  string
	options   []server.Option
}

// startQUICTestServer runs one gRPC server over TLS and the QUIC listener over
// its handlers on the same port number, as launchServer does.
func startQUICTestServer(t *testing.T, o quicServerOptions) *quicTestServer {
	t.Helper()
	certPath, keyPath := generateTestCert(t)
	addr := freeLoopbackAddr(t)
	ctx, cancel := context.WithCancel(context.Background())

	var dnsCfg *pkgdns.DNS
	if o.resolver != "" {
		dnsCfg = &pkgdns.DNS{Type: pkgdns.TypeCommon, Server: o.resolver}
	}
	users := serverconfig.Users{{UUID: quicTestUUID}, {UUID: testUUID}}
	srv, err := server.NewServer(ctx, users, &serverconfig.SSL{PublicKey: certPath, PrivateKey: keyPath}, dnsCfg, o.options...)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	grpcDone := make(chan error, 1)
	go func() { grpcDone <- srv.ListenAndServe(addr) }()

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	table, _ := quictransport.UserTable([]string{quicTestUUID, testUUID})
	qs, err := quictransport.NewServer(quictransport.ServerConfig{
		Handler:         srv,
		Users:           table,
		TLS:             &tls.Config{Certificates: []tls.Certificate{cert}},
		EnableDatagrams: o.datagrams,
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	qctx, qcancel := context.WithCancel(ctx)
	quicDone := make(chan error, 1)
	go func() { quicDone <- qs.Serve(qctx, pc) }()

	var stopped bool
	stopQUIC := func() {
		if stopped {
			return
		}
		stopped = true
		qcancel()
		select {
		case <-quicDone:
		case <-time.After(10 * time.Second):
			t.Error("quic server did not shut down")
		}
	}
	t.Cleanup(func() {
		stopQUIC()
		cancel()
		select {
		case <-grpcDone:
		case <-time.After(10 * time.Second):
			t.Error("grpc server did not shut down")
		}
	})
	waitForListener(t, addr)
	return &quicTestServer{addr: addr, certPath: certPath, stopQUIC: stopQUIC}
}

func quicSpec(s *quicTestServer, datagrams bool) client.OutboundSpec {
	return client.OutboundSpec{
		ServerAddr: s.addr,
		Host:       testTLSHost,
		UUID:       quicTestUUID,
		TLS:        true,
		CAs:        []string{s.certPath},
		Transport:  client.TransportQUIC,
		QUIC:       client.QUICOptions{EnableDatagrams: datagrams},
	}
}

func initQUICOutbounds(t *testing.T, specs map[string]client.OutboundSpec) {
	t.Helper()
	if err := client.InitOutbounds(specs); err != nil {
		t.Fatalf("InitOutbounds: %v", err)
	}
	t.Cleanup(client.Destroy)
}

func startBulkEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return ln.Addr().String()
}

// proxyBulk sends payload through tag to an echo server and checks it returns.
func proxyBulk(t *testing.T, tag, echo string, payload []byte) {
	t.Helper()
	c, err := client.NewNamed(tag)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srcReader, srcWriter := io.Pipe()
	received := make(chan []byte, 1)
	proxyErr := make(chan error, 1)
	go func() {
		proxyErr <- c.Proxy(ctx, echo, make(chan string, 1), &signalWriter{want: len(payload), done: received}, srcReader)
	}()
	go func() { _, _ = srcWriter.Write(payload) }()
	select {
	case got := <-received:
		if !bytes.Equal(got[:len(payload)], payload) {
			t.Fatalf("%s: echo differs (%d bytes)", tag, len(got))
		}
	case err := <-proxyErr:
		t.Fatalf("%s: Proxy returned before the echo: %v", tag, err)
	case <-ctx.Done():
		t.Fatalf("%s: echo timed out", tag)
	}
	_ = srcWriter.Close()
	select {
	case <-proxyErr:
	case <-time.After(20 * time.Second):
		t.Fatalf("%s: Proxy did not return after the source closed", tag)
	}
}

// TestEndToEnd_QUICCoexistsWithGRPC carries TCP over QUIC and over gRPC to the
// same server port at the same time, then UDP, DNS and packet sessions over QUIC.
func TestEndToEnd_QUICCoexistsWithGRPC(t *testing.T) {
	routeAllDirect(t)
	echo := startBulkEcho(t)
	resolver := startTestResolver(t)
	srv := startQUICTestServer(t, quicServerOptions{datagrams: true, resolver: resolver})
	grpcSpec := client.OutboundSpec{ServerAddr: srv.addr, Host: testTLSHost, UUID: testUUID, TLS: true, TLSFingerprint: "golang", CAs: []string{srv.certPath}, Mux: 1}
	initQUICOutbounds(t, map[string]client.OutboundSpec{
		"q": quicSpec(srv, true),
		"g": grpcSpec,
	})
	if err := client.Probe("q"); err != nil {
		t.Fatalf("Probe(q) = %v", err)
	}
	if err := client.Probe("g"); err != nil {
		t.Fatalf("Probe(g) = %v", err)
	}

	payload := bytes.Repeat([]byte("quic-vs-grpc."), 40000) // ~520 KB
	done := make(chan struct{}, 2)
	for _, tag := range []string{"q", "g"} {
		go func() {
			defer func() { done <- struct{}{} }()
			proxyBulk(t, tag, echo, payload)
		}()
	}
	<-done
	<-done

	t.Run("legacy UDP stream", func(t *testing.T) {
		udpEcho := startUDPEcho(t)
		c, err := client.NewNamed("q")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		pc, err := c.DialPacket("udp", udpEcho)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = pc.Close() }()
		target, _ := net.ResolveUDPAddr("udp", udpEcho)
		if _, err := pc.WriteTo([]byte("udp over quic"), target); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(10 * time.Second))
		buf := make([]byte, 2048)
		n, _, err := pc.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "udp over quic" {
			t.Fatalf("ReadFrom = %q, %v", buf[:n], err)
		}
	})

	t.Run("DNS exchange", func(t *testing.T) {
		c, err := client.NewNamed("q")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		assertKnownDNSExchange(t, c)
	})

	t.Run("packet session EIM over datagrams and stream fallback", func(t *testing.T) {
		c, err := client.NewNamed("q")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		sess, err := c.DialPacketSession(context.Background(), "udp4", transport.PacketFilteringEIF)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sess.Close() }()
		peerA, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		defer func() { _ = peerA.Close() }()
		peerB, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		defer func() { _ = peerB.Close() }()

		large := bytes.Repeat([]byte{'x'}, 6000) // exceeds a QUIC datagram
		var mapped [2]net.Addr
		for i, peer := range []*net.UDPConn{peerA, peerB} {
			for _, p := range [][]byte{[]byte("small"), large} {
				if err := sess.WritePacketTo(p, transport.PacketTarget{Addr: peer.LocalAddr().(*net.UDPAddr).AddrPort()}); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 8192)
				_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
				n, from, err := peer.ReadFrom(buf)
				if err != nil || !bytes.Equal(buf[:n], p) {
					t.Fatalf("peer %d read %d bytes, err %v", i, n, err)
				}
				mapped[i] = from
			}
		}
		if mapped[0].String() != mapped[1].String() {
			t.Fatalf("EIM violated: %s vs %s", mapped[0], mapped[1])
		}
		// Endpoint-independent filtering: an uncontacted peer reaches us.
		peerC, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		defer func() { _ = peerC.Close() }()
		for _, p := range [][]byte{[]byte("unsolicited"), large} {
			if _, err := peerC.WriteTo(p, mapped[0]); err != nil {
				t.Fatal(err)
			}
			_ = sess.SetReadDeadline(time.Now().Add(5 * time.Second))
			got, from, err := sess.ReadPacketFrom()
			if err != nil || !bytes.Equal(got, p) {
				t.Fatalf("ReadPacketFrom = %d bytes, %v", len(got), err)
			}
			if from != peerC.LocalAddr().(*net.UDPAddr).AddrPort() {
				t.Fatalf("from = %s", from)
			}
		}
		if st := client.GetConnectionStatus(); !strings.Contains(st, "q: QUIC: connected") || !strings.Contains(st, "datagrams") {
			t.Fatalf("status = %q", st)
		}
	})

	details := client.GetConnectionDetails()
	var sawQUIC bool
	for _, d := range details {
		if d.Tag == "q" {
			sawQUIC = d.Transport == client.TransportQUIC && d.ConnectivityState == "READY" && d.BytesRx > 0
		}
	}
	if !sawQUIC {
		t.Fatalf("connection details lack a ready QUIC row: %+v", details)
	}
}

// TestEndToEnd_QUICSharesAdmissionLimits proves QUIC and gRPC streams count
// against the same per-user proxy session limit.
func TestEndToEnd_QUICSharesAdmissionLimits(t *testing.T) {
	routeAllDirect(t)
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Close() }()
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
		}
	}()
	srv := startQUICTestServer(t, quicServerOptions{options: []server.Option{
		server.WithProxySessionLimits(&serverconfig.ProxySessions{
			MaxConcurrent: 4, MaxConcurrentPerUser: 1, SessionsPerSecond: 100, SessionsPerUser: 100,
			Burst: 10, BurstPerUser: 10, HandshakeTimeoutSeconds: 5,
		}),
	}})
	initQUICOutbounds(t, map[string]client.OutboundSpec{
		"q": quicSpec(srv, false),
		"g": {ServerAddr: srv.addr, Host: testTLSHost, UUID: quicTestUUID, TLS: true, TLSFingerprint: "golang", CAs: []string{srv.certPath}, Mux: 1},
	})
	header := &proto.ProxySRC{HeaderOrPayload: &proto.ProxySRC_Header{Header: &proto.ProxySRC_ProxyHeader{Addr: target.Addr().String()}}}
	before := server.ProxySessionStatistics()

	qc, _ := client.NewNamed("q")
	defer func() { _ = qc.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first, err := qc.ProxyClient.Proxy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Send(header); err != nil {
		t.Fatal(err)
	}
	if resp, err := first.Recv(); err != nil || resp.Status != proto.ProxyStatus_Accepted {
		t.Fatalf("first QUIC session = %v, %v", resp, err)
	}

	gc, _ := client.NewNamed("g")
	defer func() { _ = gc.Close() }()
	gctx, gcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer gcancel()
	second, err := gc.ProxyClient.Proxy(gctx)
	if err == nil {
		err = second.Send(header)
	}
	if err == nil {
		_, err = second.Recv()
	}
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("gRPC session while the user holds a QUIC one = %v, want ResourceExhausted", err)
	}
	after := server.ProxySessionStatistics()
	if after.AdmittedTotal-before.AdmittedTotal != 1 || after.RejectedPerUserConcurrencyTotal-before.RejectedPerUserConcurrencyTotal != 1 {
		t.Fatalf("admission deltas: before=%+v after=%+v", before, after)
	}
	cancel()
	deadline := time.Now().Add(3 * time.Second)
	for server.ProxySessionStatistics().Active != before.Active && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if server.ProxySessionStatistics().Active != before.Active {
		t.Fatal("QUIC session was not released after cancel")
	}
}

// TestEndToEnd_QUICFailsOverToGRPC stops only the QUIC listener; a failover
// group then moves traffic to the gRPC outbound on the same server.
func TestEndToEnd_QUICFailsOverToGRPC(t *testing.T) {
	routeAllDirect(t)
	echo := startEcho(t)
	srv := startQUICTestServer(t, quicServerOptions{datagrams: true})
	initQUICOutbounds(t, map[string]client.OutboundSpec{
		"primary":   quicSpec(srv, true),
		"secondary": {ServerAddr: srv.addr, Host: testTLSHost, UUID: testUUID, TLS: true, TLSFingerprint: "golang", CAs: []string{srv.certPath}, Mux: 1},
	})
	router.SetOutboundGroups([]router.GroupSpec{{
		Tag: "auto", Kind: "failover", Members: []string{"primary", "secondary"},
		ProbeInterval: time.Second, FailThreshold: 1,
	}})
	t.Cleanup(func() { router.SetOutboundGroups(nil) })

	if err := proxyOnce(t, echo); err != nil {
		t.Fatalf("over QUIC: %v", err)
	}
	if got, _ := router.GroupActive("auto"); got != "primary" {
		t.Fatalf("active = %s, want primary", got)
	}
	srv.stopQUIC()
	// The server closes QUIC connections as it stops; wait until the client
	// has seen that, so the next request finds no live connection.
	deadline := time.Now().Add(5 * time.Second)
	for strings.Contains(client.GetConnectionStatus(), "primary: QUIC: connected") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if err := proxyOnce(t, echo); err != nil {
		t.Fatalf("over gRPC after failover: %v", err)
	}
	if got, _ := router.GroupActive("auto"); got != "secondary" {
		t.Fatalf("active = %s after the QUIC listener stopped, want secondary", got)
	}
}

// TestEndToEnd_QUICShutdownReleasesGoroutines opens sessions, then stops the
// server and the pools, and expects the goroutine count to return.
func TestEndToEnd_QUICShutdownReleasesGoroutines(t *testing.T) {
	routeAllDirect(t)
	echo := startBulkEcho(t)
	before := runtime.NumGoroutine()
	t.Run("traffic", func(t *testing.T) {
		srv := startQUICTestServer(t, quicServerOptions{datagrams: true})
		initQUICOutbounds(t, map[string]client.OutboundSpec{"q": quicSpec(srv, true)})
		for range 3 {
			proxyBulk(t, "q", echo, []byte("short"))
		}
		c, _ := client.NewNamed("q")
		sess, err := c.DialPacketSession(context.Background(), "udp4", transport.PacketFilteringEIF)
		if err != nil {
			t.Fatal(err)
		}
		_ = sess // left open: shutdown must end it
	})
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+3 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	buf := make([]byte, 1<<16)
	n := runtime.Stack(buf, true)
	t.Fatalf("goroutines before %d after %d\n%s", before, runtime.NumGoroutine(), buf[:n])
}
