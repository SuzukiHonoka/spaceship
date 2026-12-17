package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	rpcClient "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	config "github.com/SuzukiHonoka/spaceship/v2/pkg/config/server"
)

func TestFallbackTunnelsTCPAndUDP(t *testing.T) {
	const userID = "00000000-0000-0000-0000-000000000001"
	decoy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(decoy.Close)
	if err := router.SetRoutes(router.Routes{router.CloneRoute(router.RouteServerDefault)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = router.SetRoutes(router.Routes{router.CloneRoute(router.RouteServerDefault)})
	})

	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echo.Close() }()
	go func() {
		conn, err := echo.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		_, _ = conn.Write(buf)
	}()

	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()

	certPath, keyPath := writeSelfSigned(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := NewServer(
		ctx,
		config.Users{&config.User{UUID: userID}},
		&config.SSL{PublicKey: certPath, PrivateKey: keyPath},
		nil,
		WithFallback(&config.Fallback{Addr: decoy.Listener.Addr().String(), MaxConcurrent: 8}),
	)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.serve(ln) }()

	rpcClient.SetUUID(userID)
	if err := rpcClient.Init(ln.Addr().String(), "127.0.0.1", true, 1, []string{certPath}, "none"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rpcClient.Destroy)

	client, err := rpcClient.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	proxyCtx, proxyCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer proxyCancel()
	stream, err := client.ProxyClient.Proxy(proxyCtx)
	if err != nil {
		t.Fatalf("Proxy stream: %v", err)
	}
	if err := stream.Send(&proto.ProxySRC{
		HeaderOrPayload: &proto.ProxySRC_Header{
			Header: &proto.ProxySRC_ProxyHeader{Addr: echo.Addr().String()},
		},
	}); err != nil {
		t.Fatal(err)
	}
	accepted, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if accepted.GetStatus() != proto.ProxyStatus_Accepted {
		t.Fatalf("status = %s, want Accepted", accepted.GetStatus())
	}
	if err := stream.Send(&proto.ProxySRC{
		HeaderOrPayload: &proto.ProxySRC_Payload{Payload: []byte("ping")},
	}); err != nil {
		t.Fatal(err)
	}
	echoed, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if string(echoed.GetPayload()) != "ping" {
		t.Fatalf("tcp tunnel = %q, want ping", echoed.GetPayload())
	}

	udpCtx, udpCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer udpCancel()
	session, err := client.DialPacketSession(udpCtx, "udp4", transport.PacketFilteringEIF)
	if err != nil {
		t.Fatalf("DialPacketSession: %v", err)
	}
	defer func() { _ = session.Close() }()
	if err := session.WritePacketTo([]byte("pong"), transport.PacketTarget{
		Addr: peer.LocalAddr().(*net.UDPAddr).AddrPort(),
	}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := peer.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("udp tunnel n=%d payload=%q err=%v", n, string(buf[:n]), err)
	}

	cancel()
	select {
	case <-serveDone:
	case <-time.After(8 * time.Second):
		t.Fatal("fallback tunnel server did not shut down")
	}
}
