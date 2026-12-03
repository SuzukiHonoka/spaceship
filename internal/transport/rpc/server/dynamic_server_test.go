package server

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type stubDynamicProxyImpl struct {
	proto.UnimplementedProxyServer
	dnsResolveCalled  bool
	dnsExchangeCalled bool
	proxyCalled       bool
	proxyPacketCalled bool
}

func (s *stubDynamicProxyImpl) DnsResolve(context.Context, *proto.DnsRequest) (*proto.DnsResponse, error) {
	s.dnsResolveCalled = true
	return &proto.DnsResponse{}, nil
}

func (s *stubDynamicProxyImpl) DnsExchange(context.Context, *proto.DnsExchangeRequest) (*proto.DnsExchangeResponse, error) {
	s.dnsExchangeCalled = true
	return &proto.DnsExchangeResponse{WireResponse: []byte("ok")}, nil
}

func (s *stubDynamicProxyImpl) Proxy(proto.Proxy_ProxyServer) error {
	s.proxyCalled = true
	return nil
}

func (s *stubDynamicProxyImpl) ProxyPacket(proto.Proxy_ProxyPacketServer) error {
	s.proxyPacketCalled = true
	return nil
}

func TestDynamicProxyServerWithInterceptors(t *testing.T) {
	rpc.SetServiceName("custom.DynamicServerTest")
	t.Cleanup(func() { rpc.SetServiceName("") })

	impl := &stubDynamicProxyImpl{}
	interceptorCalls := 0

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	grpcSrv := grpc.NewServer(
		grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			interceptorCalls++
			return handler(ctx, req)
		}),
	)
	dynSrv := NewDynamicProxyServer(impl)
	dynSrv.RegisterWithGRPC(grpcSrv)
	go func() { _ = grpcSrv.Serve(ln) }()
	defer grpcSrv.Stop()

	cc, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cc.Close() }()

	if err := cc.Invoke(context.Background(), rpc.GetDnsResolveMethodName(), &proto.DnsRequest{}, &proto.DnsResponse{}); err != nil {
		t.Fatalf("DnsResolve invoke error = %v", err)
	}
	if err := cc.Invoke(context.Background(), rpc.GetDnsExchangeMethodName(), &proto.DnsExchangeRequest{}, &proto.DnsExchangeResponse{}); err != nil {
		t.Fatalf("DnsExchange invoke error = %v", err)
	}

	ps, err := cc.NewStream(context.Background(), &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, rpc.GetProxyMethodName())
	if err != nil {
		t.Fatal(err)
	}
	_ = ps.RecvMsg(&proto.ProxyDST{})

	pps, err := cc.NewStream(context.Background(), &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, rpc.GetProxyPacketMethodName())
	if err != nil {
		t.Fatal(err)
	}
	_ = pps.RecvMsg(&proto.PacketFrame{})

	if !impl.dnsResolveCalled || !impl.dnsExchangeCalled || !impl.proxyCalled || !impl.proxyPacketCalled {
		t.Fatalf("impl flags = (%v,%v,%v,%v), want all true",
			impl.dnsResolveCalled, impl.dnsExchangeCalled, impl.proxyCalled, impl.proxyPacketCalled)
	}
	if interceptorCalls != 2 {
		t.Fatalf("interceptorCalls = %d, want 2", interceptorCalls)
	}

	// Direct decode error paths on unary handlers.
	decErr := errors.New("bad frame")
	if _, err := dynSrv.createDnsResolveHandler()(impl, context.Background(), func(any) error { return decErr }, nil); !errors.Is(err, decErr) {
		t.Fatalf("createDnsResolveHandler decErr = %v", err)
	}
	if _, err := dynSrv.createDnsExchangeHandler()(impl, context.Background(), func(any) error { return decErr }, nil); !errors.Is(err, decErr) {
		t.Fatalf("createDnsExchangeHandler decErr = %v", err)
	}
}
