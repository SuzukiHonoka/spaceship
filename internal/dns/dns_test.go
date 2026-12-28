package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/testutil"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	mdns "github.com/miekg/dns"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type responseRecorder struct {
	msg       *mdns.Msg
	localAddr net.Addr
}

func (r *responseRecorder) LocalAddr() net.Addr {
	if r.localAddr != nil {
		return r.localAddr
	}
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53}
}

func (r *responseRecorder) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53000}
}

func (r *responseRecorder) WriteMsg(m *mdns.Msg) error {
	r.msg = m.Copy()
	return nil
}

func (r *responseRecorder) Write(b []byte) (int, error) {
	msg := new(mdns.Msg)
	if err := msg.Unpack(b); err != nil {
		return 0, err
	}
	r.msg = msg
	return len(b), nil
}

func (r *responseRecorder) Close() error {
	return nil
}

func (r *responseRecorder) TsigStatus() error {
	return nil
}

func (r *responseRecorder) TsigTimersOnly(bool) {}

func (r *responseRecorder) Hijack() {}

type fakeWireExchanger struct {
	exchange func(context.Context, []byte, proto.Network, bool) ([]byte, error)
}

func TestLegacyCapabilityCacheExpiresAfterUpgrade(t *testing.T) {
	s, err := NewServer("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	probes, legacyCalls := 0, 0
	upgraded := false
	inner := fakeWireExchanger{exchange: func(_ context.Context, wire []byte, _ proto.Network, _ bool) ([]byte, error) {
		probes++
		if !upgraded {
			return nil, status.Error(codes.Unimplemented, "old server")
		}
		query := new(mdns.Msg)
		if err := query.Unpack(wire); err != nil {
			return nil, err
		}
		return new(mdns.Msg).SetReply(query).Pack()
	}}
	legacy := fakeLegacyResolver{resolve: func(context.Context, *mdns.Msg, bool) ([]mdns.RR, int, error) {
		legacyCalls++
		return nil, mdns.RcodeSuccess, nil
	}}
	wrapped := newLegacyFallbackExchanger(inner, legacy).(*legacyFallbackExchanger)
	s.exchanger = wrapped
	query := new(mdns.Msg).SetQuestion("example.com.", mdns.TypeA)
	for range 10 {
		s.ServeDNS(new(responseRecorder), query)
	}
	if probes != 1 || legacyCalls != 10 {
		t.Fatalf("probes=%d legacy=%d", probes, legacyCalls)
	}
	upgraded = true
	wrapped.until.Store(time.Now().Add(-time.Second).UnixNano())
	s.ServeDNS(new(responseRecorder), query)
	if probes != 2 || legacyCalls != 10 {
		t.Fatal("capability cache masked server upgrade")
	}
}

func (e fakeWireExchanger) Exchange(
	ctx context.Context,
	wire []byte,
	network proto.Network,
	blockIPv6 bool,
) ([]byte, error) {
	return e.exchange(ctx, wire, network, blockIPv6)
}

func TestServeDNSReturnsServfailWhenRPCClientUnavailable(t *testing.T) {
	s, err := NewServer("127.0.0.1:0", false)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}
	s.exchanger = fakeWireExchanger{exchange: func(
		context.Context,
		[]byte,
		proto.Network,
		bool,
	) ([]byte, error) {
		return nil, errors.New("RPC unavailable")
	}}

	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	rec := new(responseRecorder)

	s.ServeDNS(rec, req)
	if rec.msg == nil {
		t.Fatal("ServeDNS did not write a response")
	}
	if rec.msg.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("Rcode = %d, want SERVFAIL", rec.msg.Rcode)
	}
}

func TestServeDNSWritesExactRPCResponse(t *testing.T) {
	s, err := NewServer("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	var gotNetwork proto.Network
	var gotBlock bool
	s.exchanger = fakeWireExchanger{exchange: func(
		_ context.Context,
		wire []byte,
		network proto.Network,
		blockIPv6 bool,
	) ([]byte, error) {
		gotNetwork = network
		gotBlock = blockIPv6
		query := new(mdns.Msg)
		if err := query.Unpack(wire); err != nil {
			return nil, err
		}
		response := new(mdns.Msg)
		response.SetReply(query)
		response.Rcode = mdns.RcodeNameError
		response.Ns = []mdns.RR{&mdns.SOA{
			Hdr: mdns.RR_Header{
				Name:   "example.",
				Rrtype: mdns.TypeSOA,
				Class:  mdns.ClassINET,
				Ttl:    60,
			},
			Ns:      "ns.example.",
			Mbox:    "hostmaster.example.",
			Serial:  1,
			Refresh: 60,
			Retry:   60,
			Expire:  60,
			Minttl:  60,
		}}
		return response.Pack()
	}}

	query := new(mdns.Msg)
	query.SetQuestion("missing.example.", mdns.TypeA)
	recorder := new(responseRecorder)
	s.ServeDNS(recorder, query)

	if recorder.msg == nil || recorder.msg.Rcode != mdns.RcodeNameError ||
		len(recorder.msg.Ns) != 1 {
		t.Fatalf("ServeDNS response = %+v", recorder.msg)
	}
	if gotNetwork != proto.Network_UDP || !gotBlock {
		t.Fatalf("Exchange policy = network %v, blockIPv6 %t", gotNetwork, gotBlock)
	}

	tcpRecorder := &responseRecorder{
		localAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53},
	}
	s.ServeDNS(tcpRecorder, query)
	if tcpRecorder.msg == nil || tcpRecorder.msg.Rcode != mdns.RcodeNameError ||
		len(tcpRecorder.msg.Ns) != 1 {
		t.Fatalf("ServeDNS(TCP) response = %+v", tcpRecorder.msg)
	}
	if gotNetwork != proto.Network_TCP || !gotBlock {
		t.Fatalf("Exchange(TCP) policy = network %v, blockIPv6 %t", gotNetwork, gotBlock)
	}
}

func TestServeDNSRejectsInvalidQueriesWithoutRPC(t *testing.T) {
	s, err := NewServer("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	s.exchanger = fakeWireExchanger{exchange: func(
		context.Context,
		[]byte,
		proto.Network,
		bool,
	) ([]byte, error) {
		calls++
		return nil, errors.New("must not be called")
	}}

	tests := []struct {
		name  string
		query *mdns.Msg
		rcode int
	}{
		{
			name: "multiple questions",
			query: &mdns.Msg{Question: []mdns.Question{
				{Name: "one.example.", Qtype: mdns.TypeA, Qclass: mdns.ClassINET},
				{Name: "two.example.", Qtype: mdns.TypeA, Qclass: mdns.ClassINET},
			}},
			rcode: mdns.RcodeFormatError,
		},
		{
			name: "unsupported opcode",
			query: func() *mdns.Msg {
				query := new(mdns.Msg)
				query.SetQuestion("example.com.", mdns.TypeA)
				query.Opcode = mdns.OpcodeUpdate
				return query
			}(),
			rcode: mdns.RcodeNotImplemented,
		},
		{
			name: "zone transfer",
			query: func() *mdns.Msg {
				query := new(mdns.Msg)
				query.SetQuestion("example.com.", mdns.TypeAXFR)
				return query
			}(),
			rcode: mdns.RcodeRefused,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder := new(responseRecorder)
			s.ServeDNS(recorder, test.query)
			if recorder.msg == nil || recorder.msg.Rcode != test.rcode {
				t.Fatalf("ServeDNS() response = %+v, want rcode %d", recorder.msg, test.rcode)
			}
		})
	}
	if calls != 0 {
		t.Fatalf("invalid queries reached RPC exchanger %d times", calls)
	}
}

type fakeLegacyResolver struct {
	resolve func(context.Context, *mdns.Msg, bool) ([]mdns.RR, int, error)
}

func (r fakeLegacyResolver) Resolve(
	ctx context.Context,
	query *mdns.Msg,
	blockIPv6 bool,
) ([]mdns.RR, int, error) {
	return r.resolve(ctx, query, blockIPv6)
}

func TestServeDNSFallsBackToLegacyResolveOnOlderServer(t *testing.T) {
	s, err := NewServer("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	var gotBlock bool
	var gotQuestion mdns.Question
	s.exchanger = newLegacyFallbackExchanger(fakeWireExchanger{exchange: func(
		context.Context,
		[]byte,
		proto.Network,
		bool,
	) ([]byte, error) {
		// Wrapped the way the RPC client wraps it.
		return nil, fmt.Errorf("rpc dns exchange: %w",
			status.Error(codes.Unimplemented, "unknown method DnsExchange"))
	}}, fakeLegacyResolver{resolve: func(
		_ context.Context,
		query *mdns.Msg,
		blockIPv6 bool,
	) ([]mdns.RR, int, error) {
		gotBlock = blockIPv6
		gotQuestion = query.Question[0]
		return []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{
				Name:   "example.com.",
				Rrtype: mdns.TypeA,
				Class:  mdns.ClassINET,
				Ttl:    60,
			},
			A: net.IPv4(192, 0, 2, 1),
		}}, mdns.RcodeSuccess, nil
	}})

	query := new(mdns.Msg)
	query.SetQuestion("example.com.", mdns.TypeA)
	recorder := new(responseRecorder)
	s.ServeDNS(recorder, query)

	if recorder.msg == nil || recorder.msg.Rcode != mdns.RcodeSuccess {
		t.Fatalf("ServeDNS() response = %+v, want NOERROR", recorder.msg)
	}
	if recorder.msg.Id != query.Id || !recorder.msg.Response {
		t.Fatalf("response header = %+v, want a reply to query %d", recorder.msg.MsgHdr, query.Id)
	}
	if len(recorder.msg.Answer) != 1 {
		t.Fatalf("answers = %v, want the legacy answer", recorder.msg.Answer)
	}
	if !gotBlock || gotQuestion.Name != "example.com." || gotQuestion.Qtype != mdns.TypeA {
		t.Fatalf("legacy resolve got question %+v, blockIPv6 %t", gotQuestion, gotBlock)
	}
}

func TestServeDNSDoesNotFallBackOnOtherRPCErrors(t *testing.T) {
	s, err := NewServer("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	s.exchanger = newLegacyFallbackExchanger(fakeWireExchanger{exchange: func(
		context.Context,
		[]byte,
		proto.Network,
		bool,
	) ([]byte, error) {
		return nil, fmt.Errorf("rpc dns exchange: %w",
			status.Error(codes.ResourceExhausted, "dns: exchange capacity exhausted"))
	}}, fakeLegacyResolver{resolve: func(
		context.Context,
		*mdns.Msg,
		bool,
	) ([]mdns.RR, int, error) {
		t.Fatal("legacy resolve must only serve servers without DnsExchange")
		return nil, 0, nil
	}})

	query := new(mdns.Msg)
	query.SetQuestion("example.com.", mdns.TypeA)
	recorder := new(responseRecorder)
	s.ServeDNS(recorder, query)

	if recorder.msg == nil || recorder.msg.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("ServeDNS() response = %+v, want SERVFAIL", recorder.msg)
	}
}

func TestServeDNSLegacyFailureReturnsServfail(t *testing.T) {
	s, err := NewServer("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	s.exchanger = newLegacyFallbackExchanger(fakeWireExchanger{exchange: func(
		context.Context,
		[]byte,
		proto.Network,
		bool,
	) ([]byte, error) {
		return nil, status.Error(codes.Unimplemented, "unknown method DnsExchange")
	}}, fakeLegacyResolver{resolve: func(
		context.Context,
		*mdns.Msg,
		bool,
	) ([]mdns.RR, int, error) {
		return nil, mdns.RcodeServerFailure, errors.New("rpc dns: unavailable")
	}})

	query := new(mdns.Msg)
	query.SetQuestion("example.com.", mdns.TypeA)
	recorder := new(responseRecorder)
	s.ServeDNS(recorder, query)

	if recorder.msg == nil || recorder.msg.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("ServeDNS() response = %+v, want SERVFAIL", recorder.msg)
	}
}

func TestDNSServerStartAndClose(t *testing.T) {
	addr := testutil.FreeLoopbackAddr(t)
	s, err := NewServer(addr, false)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	var (
		mu       sync.Mutex
		networks []proto.Network
	)
	s.exchanger = fakeWireExchanger{exchange: func(_ context.Context, wire []byte, network proto.Network, _ bool) ([]byte, error) {
		mu.Lock()
		networks = append(networks, network)
		mu.Unlock()
		q := new(mdns.Msg)
		if err := q.Unpack(wire); err != nil {
			return nil, err
		}
		resp := new(mdns.Msg)
		resp.SetReply(q)
		if q.Question[0].Qtype == mdns.TypeTXT {
			// Exceed the 512-byte classic UDP limit to confirm TCP carries large replies.
			for range 12 {
				resp.Answer = append(resp.Answer, &mdns.TXT{
					Hdr: mdns.RR_Header{
						Name:   q.Question[0].Name,
						Rrtype: mdns.TypeTXT,
						Class:  mdns.ClassINET,
						Ttl:    60,
					},
					Txt: []string{strings.Repeat("a", 80)},
				})
			}
		}
		return resp.Pack()
	}}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- s.Start(ctx)
	}()

	// Poll briefly until UDP socket is bound and answers queries.
	udpClient := &mdns.Client{Net: "udp", Timeout: 500 * time.Millisecond}
	q := new(mdns.Msg).SetQuestion("start-test.example.", mdns.TypeA)
	var resp *mdns.Msg
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		resp, _, err = udpClient.Exchange(q, addr)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || resp == nil || resp.Rcode != mdns.RcodeSuccess {
		cancel()
		<-done
		t.Fatalf("UDP query to started server failed: resp=%+v err=%v", resp, err)
	}

	// Verify TCP answers on the same address, carries large responses, and
	// forwards proto.Network_TCP to the exchanger.
	tcpClient := &mdns.Client{Net: "tcp", Timeout: 500 * time.Millisecond}
	largeQ := new(mdns.Msg).SetQuestion("large-tcp.example.", mdns.TypeTXT)
	tcpResp, _, err := tcpClient.Exchange(largeQ, addr)
	if err != nil || tcpResp == nil || tcpResp.Rcode != mdns.RcodeSuccess {
		cancel()
		<-done
		t.Fatalf("TCP query to started server failed: resp=%+v err=%v", tcpResp, err)
	}
	if len(tcpResp.Answer) != 12 {
		cancel()
		<-done
		t.Fatalf("TCP response answers = %d, want 12", len(tcpResp.Answer))
	}

	// Persistent TCP connection should serve multiple sequential queries.
	tcpConn, err := tcpClient.Dial(addr)
	if err != nil {
		cancel()
		<-done
		t.Fatalf("TCP dial failed: %v", err)
	}
	for i := range 2 {
		qMulti := new(mdns.Msg).SetQuestion(fmt.Sprintf("multi-%d.example.", i), mdns.TypeA)
		multiResp, _, err := tcpClient.ExchangeWithConn(qMulti, tcpConn)
		if err != nil || multiResp == nil || multiResp.Rcode != mdns.RcodeSuccess {
			_ = tcpConn.Close()
			cancel()
			<-done
			t.Fatalf("TCP persistent query %d failed: resp=%+v err=%v", i, multiResp, err)
		}
	}
	_ = tcpConn.Close()

	mu.Lock()
	var sawUDP, sawTCP bool
	for _, n := range networks {
		switch n {
		case proto.Network_UDP:
			sawUDP = true
		case proto.Network_TCP:
			sawTCP = true
		}
	}
	mu.Unlock()
	if !sawUDP || !sawTCP {
		cancel()
		<-done
		t.Fatalf("exchanger networks sawUDP=%t sawTCP=%t, want both", sawUDP, sawTCP)
	}

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Start() after cancel = %v, want context.Canceled", err)
	}

	// Idempotent Close after shutdown.
	if err := s.Close(); err != nil {
		t.Fatalf("second Close() = %v", err)
	}

	// Start with invalid address returns bind error immediately.
	bad, err := NewServer("invalid-addr", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.Start(context.Background()); err == nil {
		t.Fatal("Start(invalid-addr) expected error")
	}
	// Close on nil srv is safe.
	if err := (&Server{}).Close(); err != nil {
		t.Fatalf("(&Server{}).Close() = %v", err)
	}
}

func TestDNSServerPartialBindFailureCleansUp(t *testing.T) {
	// Occupy only the UDP port so TCP bind succeeds and UDP bind fails;
	// Start must return an error and release the TCP listener.
	udpBlocker, err := net.ListenPacket("udp", testutil.FreeLoopbackAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpBlocker.Close() }()
	addr := udpBlocker.LocalAddr().String()

	s, err := NewServer(addr, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err == nil {
		t.Fatal("Start() succeeded despite occupied UDP port")
	}

	// Confirm the TCP port was closed and can be bound immediately.
	tcpCheck, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("TCP listener leaked after UDP bind failure: %v", err)
	}
	_ = tcpCheck.Close()
}
