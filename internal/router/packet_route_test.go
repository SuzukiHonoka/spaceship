package router

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	rpcClient "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
)

// deadServer accepts TCP connections and never answers on them.
func deadServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String()
}

func initDeadOutbounds(t *testing.T, tags ...string) {
	t.Helper()
	specs := make(map[string]rpcClient.OutboundSpec, len(tags))
	for _, tag := range tags {
		specs[tag] = rpcClient.OutboundSpec{ServerAddr: deadServer(t), UUID: "11111111-1111-1111-1111-111111111111", Mux: 1}
	}
	if err := rpcClient.InitOutbounds(specs); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		rpcClient.Destroy()
		SetOutboundGroups(nil)
		_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
	})
}

func TestPacketRouteDoesNotWaitForTheOutbound(t *testing.T) {
	initDeadOutbounds(t, "us", "jp")
	SetOutboundGroups([]GroupSpec{{Tag: "auto", Kind: "failover", Members: []string{"jp", "us"}, FailThreshold: 1}})
	if err := SetRoutes(Routes{
		{MatchType: TypeExact, Sources: []string{"us.example"}, Destination: "us"},
		{MatchType: TypeExact, Sources: []string{"blocked.example"}, Destination: EgressBlock},
		{MatchType: TypeExact, Sources: []string{"direct.example"}, Destination: EgressDirect},
		{MatchType: TypeDefault, Destination: "auto"},
	}); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	us, err := GetPacketRoute("us.example")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = us.Close() }()
	auto, err := GetPacketRouteObserved("203.0.113.9", "other.example")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = auto.Close() }()
	if took := time.Since(start); took > time.Second {
		t.Fatalf("route lookup waited %s for a dead outbound", took)
	}
	if us.String() != "us" || auto.String() != "jp" {
		t.Fatalf("classes = %q, %q; want the outbound tags us and jp", us, auto)
	}

	if _, err := GetPacketRoute("blocked.example"); !errors.Is(err, transport.ErrBlocked) {
		t.Fatalf("blocked = %v, want ErrBlocked", err)
	}
	if tr, err := GetPacketRoute("direct.example"); err != nil || tr.String() != "direct" {
		t.Fatalf("direct = %v %v", tr, err)
	}

	// A caller that gives up ends the wait, and that is not an outage.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start = time.Now()
	_, err = auto.(transport.PacketSessionDialer).DialPacketSession(ctx, "udp4", transport.PacketFilteringEIF)
	if err == nil {
		t.Fatal("dialed a dead outbound")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("canceled dial returned after %s", took)
	}
	if active, _ := GroupActive("auto"); active != "jp" {
		t.Fatalf("active = %s; a canceled dial counted as a failure", active)
	}

	_ = us.Close()
	if _, err := us.(transport.PacketDialer).DialPacket("udp", "203.0.113.9:53"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("dial after close = %v, want net.ErrClosed", err)
	}
}
