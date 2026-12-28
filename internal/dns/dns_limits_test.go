package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/testutil"
	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	mdns "github.com/miekg/dns"
)

// startLimited runs a server whose replies are close to the TCP maximum.
func startLimited(t *testing.T, configure func(*Server)) (*Server, string, <-chan error) {
	t.Helper()
	addr := testutil.FreeLoopbackAddr(t)
	s, err := NewServer(addr, false)
	if err != nil {
		t.Fatal(err)
	}
	s.SetExchanger(fakeWireExchanger{exchange: func(_ context.Context, wire []byte, _ proto.Network, _ bool) ([]byte, error) {
		q := new(mdns.Msg)
		if err := q.Unpack(wire); err != nil {
			return nil, err
		}
		resp := new(mdns.Msg)
		resp.SetReply(q)
		if q.Question[0].Qtype == mdns.TypeTXT {
			for range 200 {
				resp.Answer = append(resp.Answer, &mdns.TXT{
					Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: 1},
					Txt: []string{strings.Repeat("a", 250)},
				})
			}
		}
		return resp.Pack()
	}})
	configure(s)
	done := make(chan error, 1)
	go func() { done <- s.Start(context.Background()) }()
	t.Cleanup(func() { _ = s.Close() })
	client := &mdns.Client{Net: "udp", Timeout: 200 * time.Millisecond}
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, _, err := client.Exchange(new(mdns.Msg).SetQuestion("up.example.", mdns.TypeA), addr)
		select {
		case startErr := <-done:
			t.Fatalf("Start() = %v", startErr)
		default:
		}
		if err == nil {
			return s, addr, done
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not start: %v", err)
		}
	}
}

func tcpQuery(t *testing.T, name string, qtype uint16) []byte {
	t.Helper()
	wire, err := new(mdns.Msg).SetQuestion(name, qtype).Pack()
	if err != nil {
		t.Fatal(err)
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...) // #nosec G115 -- a short test query
}

// TestTCPClientThatNeverReadsIsDropped fills the socket buffers with replies
// nobody reads. The handler must give up instead of blocking for good.
func TestTCPClientThatNeverReadsIsDropped(t *testing.T) {
	s, addr, done := startLimited(t, func(s *Server) { s.tcpWriteTimeout = 200 * time.Millisecond })
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.(*net.TCPConn).SetReadBuffer(1024)
	query := tcpQuery(t, "big.example.", mdns.TypeTXT)
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	for range 120 {
		if _, err := conn.Write(query); err != nil {
			break // the server has already dropped the connection
		}
	}
	time.Sleep(time.Second)

	start := time.Now()
	if err := s.Close(); err != nil {
		t.Fatalf("Close() = %v; a handler was still blocked", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("Close() took %s", took)
	}
	if err := <-done; err != nil {
		t.Fatalf("Start() after Close = %v, want nil", err)
	}
}

func TestTCPConnectionLimit(t *testing.T) {
	_, addr, _ := startLimited(t, func(s *Server) { s.maxTCPConns = 1 })
	query := tcpQuery(t, "a.example.", mdns.TypeA)
	ask := func(conn net.Conn, wait time.Duration) error {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(wait))
		_, err := io.ReadFull(conn, make([]byte, 2))
		return err
	}
	dial := func() net.Conn {
		t.Helper()
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if _, err := conn.Write(query); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	first := dial()
	if err := ask(first, 3*time.Second); err != nil {
		t.Fatalf("first connection: %v", err)
	}
	second := dial()
	if err := ask(second, 200*time.Millisecond); err == nil {
		t.Fatal("a connection over the limit was served")
	}
	_ = first.Close()
	if err := ask(second, 3*time.Second); err != nil {
		t.Fatalf("waiting connection was not served after a slot freed: %v", err)
	}
}

// TestCloseReachesAServerThatIsStillStarting closes at varying points during
// startup. Once Close and Start return, the address must be free again.
func TestCloseReachesAServerThatIsStillStarting(t *testing.T) {
	addr := testutil.FreeLoopbackAddr(t)
	for i := range 100 {
		s, err := NewServer(addr, false)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- s.Start(context.Background()) }()
		for registered := false; !registered; {
			s.mu.Lock()
			registered = s.done != nil
			s.mu.Unlock()
		}
		time.Sleep(time.Duration(i%10) * 20 * time.Microsecond)
		if err := s.Close(); err != nil {
			t.Fatalf("round %d: Close() = %v", i, err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("round %d: Start() = %v", i, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: Start kept running after Close", i)
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("round %d: port still held: %v", i, err)
		}
		_ = ln.Close()
	}
}
