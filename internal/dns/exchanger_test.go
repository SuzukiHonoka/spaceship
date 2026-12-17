package dns

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc"
	rpcClient "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	rpcServer "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/server"
	rpcutils "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/utils"
	mdns "github.com/miekg/dns"
	"google.golang.org/grpc"
)

type stubDNSProxyServer struct {
	proto.UnimplementedProxyServer
}

func (stubDNSProxyServer) DnsExchange(_ context.Context, req *proto.DnsExchangeRequest) (*proto.DnsExchangeResponse, error) {
	msg := new(mdns.Msg)
	if err := msg.Unpack(req.GetWireQuery()); err != nil {
		return nil, err
	}
	resp := new(mdns.Msg)
	resp.SetReply(msg)
	wire, err := resp.Pack()
	if err != nil {
		return nil, err
	}
	return &proto.DnsExchangeResponse{WireResponse: wire}, nil
}

func (stubDNSProxyServer) DnsResolve(_ context.Context, req *proto.DnsRequest) (*proto.DnsResponse, error) {
	var results []*proto.DnsResult
	for _, item := range req.GetItems() {
		rr := &mdns.A{
			Hdr: mdns.RR_Header{
				Name:   mdns.Fqdn(item.GetFqdn()),
				Rrtype: mdns.TypeA,
				Class:  mdns.ClassINET,
				Ttl:    30,
			},
			A: net.IPv4(192, 0, 2, 77).To4(),
		}
		pbRRs, err := rpcutils.ConvertRRSliceToProto([]mdns.RR{rr})
		if err != nil {
			return nil, err
		}
		results = append(results, &proto.DnsResult{
			Fqdn:    item.GetFqdn(),
			Rcode:   mdns.RcodeSuccess,
			Records: pbRRs,
		})
	}
	return &proto.DnsResponse{Result: results}, nil
}

func TestRPCExchangerAndLegacyResolver(t *testing.T) {
	rpcClient.Destroy()
	t.Cleanup(rpcClient.Destroy)

	query := new(mdns.Msg).SetQuestion("exchanger.example.", mdns.TypeA)
	wireQuery, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}

	// Uninitialized RPC pool must fail cleanly.
	if _, err := NewRPCExchanger().Exchange(context.Background(), wireQuery, proto.Network_UDP, false); err == nil {
		t.Fatal("Exchange() expected error when RPC client pool is uninitialized")
	}
	if _, rcode, err := (rpcLegacyResolver{}).Resolve(context.Background(), query, false); err == nil || rcode != mdns.RcodeServerFailure {
		t.Fatalf("Resolve() = (%d, %v), want SERVFAIL + error when uninitialized", rcode, err)
	}

	rpc.SetServiceName("custom.DnsExchangerTest")
	t.Cleanup(func() { rpc.SetServiceName("") })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	grpcSrv := grpc.NewServer()
	rpcServer.NewDynamicProxyServer(stubDNSProxyServer{}).RegisterWithGRPC(grpcSrv)
	go func() { _ = grpcSrv.Serve(ln) }()
	defer grpcSrv.Stop()

	rpcClient.SetUUID("11111111-2222-3333-4444-555555555555")
	if err := rpcClient.Init(ln.Addr().String(), "", false, 1, nil); err != nil {
		t.Fatalf("rpcClient.Init: %v", err)
	}

	wireResp, err := NewRPCExchanger().Exchange(context.Background(), wireQuery, proto.Network_UDP, false)
	if err != nil {
		t.Fatalf("Exchange() error = %v", err)
	}
	var unpacked mdns.Msg
	if err := unpacked.Unpack(wireResp); err != nil || unpacked.Id != query.Id {
		t.Fatalf("Exchange() returned invalid reply: err=%v id=%d want=%d", err, unpacked.Id, query.Id)
	}

	rrs, rcode, err := (rpcLegacyResolver{}).Resolve(context.Background(), query, true)
	if err != nil || rcode != mdns.RcodeSuccess || len(rrs) != 1 {
		t.Fatalf("Resolve() = (%v, %d, %v), want 1 RR with RcodeSuccess", rrs, rcode, err)
	}
}

func TestTunnelDNSUsesDefaultOutbound(t *testing.T) {
	rpcClient.Destroy()
	t.Cleanup(func() {
		rpcClient.Destroy()
		router.SetDefaultOutbound("")
	})
	if err := rpcClient.Init("127.0.0.1:1", "", false, 0, nil); err != nil {
		t.Fatal(err)
	}
	router.SetDefaultOutbound("tokyo")
	query := new(mdns.Msg).SetQuestion("tokyo.example.", mdns.TypeA)
	wireQuery, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewRPCExchanger().Exchange(context.Background(), wireQuery, proto.Network_UDP, false)
	if err == nil || !strings.Contains(err.Error(), "tokyo") {
		t.Fatalf("Exchange() = %v, want the tokyo pool", err)
	}
	if _, _, err = (rpcLegacyResolver{}).Resolve(context.Background(), query, false); err == nil || !strings.Contains(err.Error(), "tokyo") {
		t.Fatalf("Resolve() = %v, want the tokyo pool", err)
	}
}
