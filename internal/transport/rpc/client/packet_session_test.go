package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type mockPacketClientStream struct {
	ctx       context.Context
	recvCh    chan *proto.PacketFrame
	sendCh    chan *proto.PacketFrame
	recvErr   error
	sendErr   error
	blockSend bool
	onSend    func(*proto.PacketFrame) error
}

func newMockPacketClientStream(ctx context.Context) *mockPacketClientStream {
	return &mockPacketClientStream{
		ctx:    ctx,
		recvCh: make(chan *proto.PacketFrame, 8),
		sendCh: make(chan *proto.PacketFrame, 8),
	}
}

func (m *mockPacketClientStream) Send(frame *proto.PacketFrame) error {
	if m.onSend != nil {
		return m.onSend(frame)
	}
	if m.sendErr != nil {
		return m.sendErr
	}
	if m.blockSend {
		<-m.ctx.Done()
		return m.ctx.Err()
	}
	select {
	case m.sendCh <- frame:
		return nil
	case <-m.ctx.Done():
		return m.ctx.Err()
	}
}

func (m *mockPacketClientStream) Recv() (*proto.PacketFrame, error) {
	if m.recvErr != nil {
		return nil, m.recvErr
	}
	select {
	case frame, ok := <-m.recvCh:
		if !ok {
			return nil, io.EOF
		}
		return frame, nil
	case <-m.ctx.Done():
		return nil, m.ctx.Err()
	}
}

func (m *mockPacketClientStream) Header() (metadata.MD, error) { return nil, nil }
func (m *mockPacketClientStream) Trailer() metadata.MD         { return nil }
func (m *mockPacketClientStream) CloseSend() error             { return nil }
func (m *mockPacketClientStream) Context() context.Context     { return m.ctx }
func (m *mockPacketClientStream) SendMsg(any) error            { return nil }
func (m *mockPacketClientStream) RecvMsg(any) error            { return nil }

type mockPacketProxyClient struct {
	proxyPacketFn func(ctx context.Context, opts ...grpc.CallOption) (grpc.BidiStreamingClient[proto.PacketFrame, proto.PacketFrame], error)
}

func (m *mockPacketProxyClient) DnsResolve(context.Context, *proto.DnsRequest, ...grpc.CallOption) (*proto.DnsResponse, error) {
	return nil, nil
}
func (m *mockPacketProxyClient) DnsExchange(context.Context, *proto.DnsExchangeRequest, ...grpc.CallOption) (*proto.DnsExchangeResponse, error) {
	return nil, nil
}
func (m *mockPacketProxyClient) Proxy(context.Context, ...grpc.CallOption) (grpc.BidiStreamingClient[proto.ProxySRC, proto.ProxyDST], error) {
	return nil, nil
}
func (m *mockPacketProxyClient) ProxyPacket(ctx context.Context, opts ...grpc.CallOption) (grpc.BidiStreamingClient[proto.PacketFrame, proto.PacketFrame], error) {
	return m.proxyPacketFn(ctx, opts...)
}
func (m *mockPacketProxyClient) Ping(context.Context, *proto.PingRequest, ...grpc.CallOption) (*proto.PingResponse, error) {
	return &proto.PingResponse{}, nil
}

func TestDialPacketSessionErrorsAndLegacyFallback(t *testing.T) {
	resetPacketSessionLegacy()
	t.Cleanup(resetPacketSessionLegacy)

	var nilClient *Client
	if _, err := nilClient.DialPacketSession(context.Background(), "udp4", transport.PacketFilteringEIF); err == nil {
		t.Fatal("expected error for nil Client")
	}
	if _, err := (&Client{}).DialPacketSession(context.Background(), "udp4", transport.PacketFilteringEIF); err == nil {
		t.Fatal("expected error for nil ProxyClient")
	}

	c := &Client{ProxyClient: &mockPacketProxyClient{}}
	if _, err := c.DialPacketSession(context.Background(), "tcp", transport.PacketFilteringEIF); err == nil {
		t.Fatal("expected error for unsupported network tcp")
	}

	// ProxyPacket returning non-Unimplemented error
	c.ProxyClient = &mockPacketProxyClient{
		proxyPacketFn: func(context.Context, ...grpc.CallOption) (grpc.BidiStreamingClient[proto.PacketFrame, proto.PacketFrame], error) {
			return nil, status.Error(codes.Unavailable, "down")
		},
	}
	if _, err := c.DialPacketSession(context.Background(), "udp4", transport.PacketFilteringAD); err == nil || errors.Is(err, transport.ErrPacketSessionUnsupported) {
		t.Fatalf("unexpected error = %v", err)
	}

	// Send error followed by Recv Unimplemented marks legacy and returns ErrPacketSessionUnsupported.
	c.ProxyClient = &mockPacketProxyClient{
		proxyPacketFn: func(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[proto.PacketFrame, proto.PacketFrame], error) {
			s := newMockPacketClientStream(ctx)
			s.sendErr = io.EOF
			s.recvErr = status.Error(codes.Unimplemented, "missing")
			return s, nil
		},
	}
	if _, err := c.DialPacketSession(context.Background(), "udp6", transport.PacketFilteringAPD); !errors.Is(err, transport.ErrPacketSessionUnsupported) {
		t.Fatalf("expected ErrPacketSessionUnsupported, got %v", err)
	}
	// Subsequent call hits legacyUntil cache directly without calling ProxyPacket.
	called := false
	c.ProxyClient = &mockPacketProxyClient{
		proxyPacketFn: func(context.Context, ...grpc.CallOption) (grpc.BidiStreamingClient[proto.PacketFrame, proto.PacketFrame], error) {
			called = true
			return nil, nil
		},
	}
	if _, err := c.DialPacketSession(context.Background(), "udp4", transport.PacketFilteringEIF); !errors.Is(err, transport.ErrPacketSessionUnsupported) {
		t.Fatalf("expected cached ErrPacketSessionUnsupported, got %v", err)
	}
	if called {
		t.Fatal("expected cached legacy fallback to skip ProxyPacket RPC")
	}

	resetPacketSessionLegacy()
	// Unexpected PacketStatus in handshake
	c.ProxyClient = &mockPacketProxyClient{
		proxyPacketFn: func(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[proto.PacketFrame, proto.PacketFrame], error) {
			s := newMockPacketClientStream(ctx)
			s.recvCh <- &proto.PacketFrame{Status: proto.PacketStatus_PacketSession}
			return s, nil
		},
	}
	if _, err := c.DialPacketSession(context.Background(), "", transport.PacketFilteringEIF); err == nil {
		t.Fatal("expected error for unexpected handshake status")
	}

	// Handshake timeout when server never replies
	origTimeout := transport.GetDialTimeout()
	transport.SetDialTimeout(30 * time.Millisecond)
	t.Cleanup(func() { transport.SetDialTimeout(origTimeout) })
	c.ProxyClient = &mockPacketProxyClient{
		proxyPacketFn: func(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[proto.PacketFrame, proto.PacketFrame], error) {
			return newMockPacketClientStream(ctx), nil
		},
	}
	var nilCtx context.Context
	if _, err := c.DialPacketSession(nilCtx, "udp4", transport.PacketFilteringEIF); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
}

func TestRPCPacketSessionReadWriteDeadlinesAndClose(t *testing.T) {
	resetPacketSessionLegacy()
	t.Cleanup(resetPacketSessionLegacy)

	var stream *mockPacketClientStream
	c := &Client{
		ProxyClient: &mockPacketProxyClient{
			proxyPacketFn: func(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[proto.PacketFrame, proto.PacketFrame], error) {
				stream = newMockPacketClientStream(ctx)
				stream.recvCh <- &proto.PacketFrame{
					Status: proto.PacketStatus_PacketAccepted,
					Ip:     []byte{127, 0, 0, 1},
					Port:   41234,
				}
				return stream, nil
			},
		},
	}

	sess, err := c.DialPacketSession(context.Background(), "udp4", transport.PacketFilteringEIF)
	if err != nil {
		t.Fatalf("DialPacketSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if got := sess.LocalAddr().String(); got != "127.0.0.1:41234" {
		t.Fatalf("LocalAddr = %q, want 127.0.0.1:41234", got)
	}

	// Write IPv4 target and hostname target; reject invalid target.
	if err := sess.WritePacketTo([]byte("a"), transport.PacketTarget{Addr: netip.MustParseAddrPort("8.8.8.8:53")}); err != nil {
		t.Fatalf("WritePacketTo(addr): %v", err)
	}
	if err := sess.WritePacketTo([]byte("b"), transport.PacketTarget{Host: "dns.google", Port: 53}); err != nil {
		t.Fatalf("WritePacketTo(host): %v", err)
	}
	if err := sess.WritePacketTo([]byte("c"), transport.PacketTarget{}); err == nil {
		t.Fatal("WritePacketTo(empty) expected error")
	}

	// Drain init + 2 data frames.
	<-stream.sendCh
	f1 := <-stream.sendCh
	f2 := <-stream.sendCh
	if f1.GetPort() != 53 || f2.GetHost() != "dns.google" {
		t.Fatalf("unexpected sent frames: f1=%+v f2=%+v", f1, f2)
	}

	// Recv ignores malformed/non-session frames and delivers valid frame.
	stream.recvCh <- &proto.PacketFrame{Status: proto.PacketStatus_PacketAccepted}
	stream.recvCh <- &proto.PacketFrame{Status: proto.PacketStatus_PacketSession, Ip: []byte{1}, Port: 53}
	stream.recvCh <- &proto.PacketFrame{Status: proto.PacketStatus_PacketSession, Ip: []byte{1, 1, 1, 1}, Port: 53, Payload: []byte("pong")}

	data, peer, err := sess.ReadPacketFrom()
	if err != nil || string(data) != "pong" || peer != netip.MustParseAddrPort("1.1.1.1:53") {
		t.Fatalf("ReadPacketFrom = (%q, %v, %v)", string(data), peer, err)
	}

	// Read deadline
	if err := sess.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if _, _, err := sess.ReadPacketFrom(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadPacketFrom after deadline = %v, want os.ErrDeadlineExceeded", err)
	}
	_ = sess.SetReadDeadline(time.Time{})

	// Write deadline while Send is blocked
	stream.blockSend = true
	if err := sess.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if err := sess.WritePacketTo([]byte("blocked"), transport.PacketTarget{Host: "slow.example", Port: 53}); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WritePacketTo on write deadline = %v, want os.ErrDeadlineExceeded", err)
	}

	// Close causes subsequent read/write to return net.ErrClosed.
	_ = sess.Close()
	if _, _, err := sess.ReadPacketFrom(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ReadPacketFrom after Close = %v, want net.ErrClosed", err)
	}
	if err := sess.WritePacketTo([]byte("x"), transport.PacketTarget{Host: "a.example", Port: 53}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WritePacketTo after Close = %v, want net.ErrClosed", err)
	}
}
