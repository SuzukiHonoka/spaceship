package rpc_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestPingContextEndToEnd(t *testing.T) {
	addr := startProxyServer(t)
	connectClient(t, addr)

	before := server.ProxySessionStatistics()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := client.PingContext(ctx, client.ProxyPool); err != nil {
		t.Fatalf("PingContext() error = %v", err)
	}

	// Ping must not consume proxy_sessions admission counters.
	after := server.ProxySessionStatistics()
	if after.RequestsTotal != before.RequestsTotal || after.AdmittedTotal != before.AdmittedTotal {
		t.Fatalf("Ping consumed proxy_sessions counters: before=%+v after=%+v", before, after)
	}

	// Wrong UUID must fail with Unauthenticated even though the TCP/H2 channel is Ready.
	client.SetUUID("wrong-user-uuid")
	t.Cleanup(func() { client.SetUUID(testUUID) })
	if err := client.PingContext(ctx, client.ProxyPool); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("PingContext() with wrong UUID = %v (code %v), want Unauthenticated", err, status.Code(err))
	}
}

// legacyNoPingServer simulates an older Spaceship server that supports
// early-admission Proxy headers but does not implement the Ping RPC.
type legacyNoPingServer struct {
	proto.UnimplementedProxyServer
}

func (legacyNoPingServer) Proxy(stream proto.Proxy_ProxyServer) error {
	if err := stream.SendHeader(metadata.MD{"x-spaceship-admitted": {"1"}}); err != nil {
		return err
	}
	_, err := stream.Recv()
	return err
}

func TestPingContextFallsBackToAdmitOnLegacyServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := grpc.NewServer()
	server.NewDynamicProxyServer(legacyNoPingServer{}).RegisterWithGRPC(grpcSrv)
	go func() { _ = grpcSrv.Serve(ln) }()
	t.Cleanup(grpcSrv.Stop)

	connectClient(t, ln.Addr().String())

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := client.PingContext(ctx, client.ProxyPool); err != nil {
		t.Fatalf("PingContext() fallback against legacy server error = %v", err)
	}
}
