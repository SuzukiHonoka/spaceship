package client

import (
	"context"
	"errors"
	"testing"

	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"google.golang.org/grpc"
)

type stubConnInterface struct {
	invokeErr    error
	newStreamErr error
	lastMethod   string
	lastOptsLen  int
}

func (s *stubConnInterface) Invoke(_ context.Context, method string, _ any, _ any, opts ...grpc.CallOption) error {
	s.lastMethod = method
	s.lastOptsLen = len(opts)
	return s.invokeErr
}

func (s *stubConnInterface) NewStream(_ context.Context, _ *grpc.StreamDesc, method string, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	s.lastMethod = method
	s.lastOptsLen = len(opts)
	if s.newStreamErr != nil {
		return nil, s.newStreamErr
	}
	return nil, nil
}

func TestDynamicProxyClientMethodsAndErrors(t *testing.T) {
	conn := &stubConnInterface{}
	dc := NewDynamicProxyClient(conn)

	if _, err := dc.DnsResolve(context.Background(), &proto.DnsRequest{}, grpc.WaitForReady(true)); err != nil {
		t.Fatalf("DnsResolve error = %v", err)
	}
	if conn.lastOptsLen != 2 {
		t.Fatalf("expected static + caller call option, got %d", conn.lastOptsLen)
	}
	if _, err := dc.DnsExchange(context.Background(), &proto.DnsExchangeRequest{}); err != nil {
		t.Fatalf("DnsExchange error = %v", err)
	}
	if _, err := dc.Proxy(context.Background()); err != nil {
		t.Fatalf("Proxy error = %v", err)
	}

	// Empty proxyPacketMethodName falls back to rpc.GetProxyPacketMethodName()
	dc.proxyPacketMethodName = ""
	if _, err := dc.ProxyPacket(context.Background()); err != nil {
		t.Fatalf("ProxyPacket error = %v", err)
	}
	if conn.lastMethod == "" {
		t.Fatal("expected ProxyPacket fallback method name")
	}

	wantErr := errors.New("rpc failure")
	errConn := &stubConnInterface{invokeErr: wantErr, newStreamErr: wantErr}
	edc := NewDynamicProxyClient(errConn)
	if _, err := edc.DnsResolve(context.Background(), &proto.DnsRequest{}); !errors.Is(err, wantErr) {
		t.Fatalf("DnsResolve err = %v", err)
	}
	if _, err := edc.DnsExchange(context.Background(), &proto.DnsExchangeRequest{}); !errors.Is(err, wantErr) {
		t.Fatalf("DnsExchange err = %v", err)
	}
	if _, err := edc.Proxy(context.Background()); !errors.Is(err, wantErr) {
		t.Fatalf("Proxy err = %v", err)
	}
	if _, err := edc.ProxyPacket(context.Background()); !errors.Is(err, wantErr) {
		t.Fatalf("ProxyPacket err = %v", err)
	}
}
