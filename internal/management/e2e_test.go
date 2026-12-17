package management

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	spaceshipHTTP "github.com/SuzukiHonoka/spaceship/v2/internal/http"
	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/socks"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

// startEcho runs a TCP echo server.
func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// startUDPEcho runs a UDP echo server.
func startUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitDial(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("listener %s not up: %v", addr, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// directRoutes sends everything direct for the test.
func directRoutes(t *testing.T) {
	t.Helper()
	if err := router.SetRoutes(router.Routes{{MatchType: router.TypeDefault, Destination: router.EgressDirect}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = router.SetRoutes(router.Routes{router.CloneRoute(router.RouteClientDefault)}) })
}

func socksConnect(t *testing.T, proxy, target string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxy, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	host, portStr, _ := net.SplitHostPort(target)
	var port uint16
	_, _ = fmt.Sscan(portStr, &port)
	req := []byte{5, 1, 0, 5, 1, 0, 1}
	req = append(req, net.ParseIP(host).To4()...)
	req = binary.BigEndian.AppendUint16(req, port)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2+10)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatal(err)
	}
	if resp[0] != 5 || resp[1] != 0 || resp[3] != 0 {
		t.Fatalf("socks reply = %v", resp)
	}
	_ = c.SetDeadline(time.Time{})
	return c
}

func getConnections(t *testing.T, base, query string) transport.FlowSnapshot {
	t.Helper()
	resp, err := http.Get(base + "/api/connections" + query)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var snap transport.FlowSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatal(err)
	}
	return snap
}

// waitFlow polls the API until match finds a flow.
func waitFlow(t *testing.T, base, query string, closed bool, match func(transport.FlowRecord) bool) transport.FlowRecord {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		snap := getConnections(t, base, query)
		list := snap.Active
		if closed {
			list = snap.Closed
		}
		for _, r := range list {
			if match(r) {
				return r
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("flow not found (closed=%v) in %+v", closed, snap)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func deleteConnection(t *testing.T, base string, id uint64) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodDelete, fmt.Sprintf("%s/api/connections/%d", base, id), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func echoOnce(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != msg {
		t.Fatalf("echo = %q", buf)
	}
	_ = c.SetDeadline(time.Time{})
}

func waitClosedByPeer(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection still open after DELETE")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("DELETE did not close the client connection")
	}
}

// TestEndToEndSOCKSFlowsThroughAPI runs real SOCKS5 TCP and UDP sessions and
// follows them through GET /api/connections and DELETE /api/connections/{id}.
func TestEndToEndSOCKSFlowsThroughAPI(t *testing.T) {
	directRoutes(t)
	withTracker(t, transport.NewTracker(64, 64))

	echo := startEcho(t)
	udpEcho := startUDPEcho(t)
	// The echo servers live until cleanup; everything started below must be
	// gone by the end.
	baseline := runtime.NumGoroutine()
	base, stopAPI := startServer(t, Options{Token: "tkn", Controller: newFake()})

	ctx, cancel := context.WithCancel(context.Background())
	proxyAddr := freeAddr(t)
	srv := socks.New(ctx, &socks.Config{})
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.ListenAndServe("tcp", proxyAddr)
	}()
	waitDial(t, proxyAddr)

	// TCP: the flow is live with its route, then closes with its bytes.
	c := socksConnect(t, proxyAddr, echo)
	echoOnce(t, c, "hello tracker")
	rec := waitFlow(t, base, "?inbound=socks5&state=active", false, func(r transport.FlowRecord) bool {
		return r.Target == echo && r.Network == "tcp"
	})
	if rec.Egress != "direct" || rec.MatchedRule != "default" || !strings.HasPrefix(rec.Source, "127.0.0.1:") {
		t.Fatalf("active flow = %+v", rec)
	}
	_ = c.Close()
	closed := waitFlow(t, base, "?state=closed", true, func(r transport.FlowRecord) bool { return r.ID == rec.ID })
	if closed.TxBytes != uint64(len("hello tracker")) || closed.RxBytes != uint64(len("hello tracker")) || closed.EndTime == nil {
		t.Fatalf("closed flow = %+v", closed)
	}

	// DELETE needs the token, then ends the session.
	c = socksConnect(t, proxyAddr, echo)
	echoOnce(t, c, "kill me")
	rec = waitFlow(t, base, "?state=active", false, func(r transport.FlowRecord) bool { return r.Target == echo })
	if code := deleteConnection(t, base, rec.ID); code != http.StatusUnauthorized {
		t.Fatalf("DELETE without token = %d", code)
	}
	req, _ := http.NewRequest(http.MethodDelete, fmt.Sprintf("%s/api/connections/%d", base, rec.ID), nil)
	req.Header.Set("Authorization", "Bearer tkn")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE = %d", resp.StatusCode)
	}
	waitClosedByPeer(t, c)
	_ = c.Close()
	waitFlow(t, base, "?state=closed", true, func(r transport.FlowRecord) bool { return r.ID == rec.ID })

	// UDP ASSOCIATE: one flow for the association, bytes per datagram.
	ctrl, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = ctrl.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := ctrl.Write([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2+10)
	if _, err := io.ReadFull(ctrl, reply); err != nil {
		t.Fatal(err)
	}
	if reply[3] != 0 {
		t.Fatalf("associate reply = %v", reply)
	}
	relay := &net.UDPAddr{IP: net.IP(reply[6:10]), Port: int(binary.BigEndian.Uint16(reply[10:12]))}
	uc, err := net.DialUDP("udp4", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = uc.Close() }()
	pkt := []byte{0, 0, 0, 1}
	pkt = append(pkt, udpEcho.IP.To4()...)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(udpEcho.Port))
	pkt = append(pkt, []byte("udp-ping")...)
	if _, err := uc.Write(pkt); err != nil {
		t.Fatal(err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, err := uc.Read(buf)
	if err != nil || !strings.HasSuffix(string(buf[:n]), "udp-ping") {
		t.Fatalf("udp echo = %q %v", buf[:n], err)
	}
	udpRec := waitFlow(t, base, "?network=udp", false, func(r transport.FlowRecord) bool {
		return r.Inbound == transport.InboundSOCKS5 && r.TxBytes >= 8 && r.RxBytes >= 8
	})
	_ = ctrl.Close()
	waitFlow(t, base, "?state=closed&network=udp", true, func(r transport.FlowRecord) bool { return r.ID == udpRec.ID })

	cancel()
	<-served
	stopAPI()
	if n := transport.CurrentTracker().ActiveCount(); n != 0 {
		t.Fatalf("active flows after shutdown = %d", n)
	}
	waitGoroutines(t, baseline)
}

// TestEndToEndHTTPConnectFlow runs an HTTP CONNECT tunnel and kills it.
func TestEndToEndHTTPConnectFlow(t *testing.T) {
	directRoutes(t)
	withTracker(t, transport.NewTracker(64, 64))
	echo := startEcho(t)
	base, _ := startServer(t, Options{Controller: newFake()})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr := freeAddr(t)
	h := spaceshipHTTP.New(ctx, &spaceshipHTTP.Config{})
	go func() { _ = h.ListenAndServe("tcp", proxyAddr) }()
	waitDial(t, proxyAddr)

	c, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echo, echo); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = %v %v", resp, err)
	}
	if _, err := c.Write([]byte("via http")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 8)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "via http" {
		t.Fatalf("echo = %q %v", got, err)
	}
	rec := waitFlow(t, base, "?inbound=http", false, func(r transport.FlowRecord) bool { return r.Target == echo })
	if rec.Egress != "direct" || rec.Network != "tcp" {
		t.Fatalf("http flow = %+v", rec)
	}
	if code := deleteConnection(t, base, rec.ID); code != http.StatusNoContent {
		t.Fatalf("DELETE = %d", code)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("tunnel open after DELETE")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("DELETE did not close the tunnel")
	}
	closed := waitFlow(t, base, "?state=closed", true, func(r transport.FlowRecord) bool { return r.ID == rec.ID })
	if closed.TxBytes < 8 || closed.RxBytes < 8 {
		t.Fatalf("closed http flow = %+v", closed)
	}
}

// TestUntrackedProxyingIsUnchanged proves a front end keeps working with the
// tracker off and records nothing.
func TestUntrackedProxyingIsUnchanged(t *testing.T) {
	directRoutes(t)
	withTracker(t, nil)
	echo := startEcho(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyAddr := freeAddr(t)
	srv := socks.New(ctx, &socks.Config{})
	go func() { _ = srv.ListenAndServe("tcp", proxyAddr) }()
	waitDial(t, proxyAddr)
	c := socksConnect(t, proxyAddr, echo)
	echoOnce(t, c, "plain")
	_ = c.Close()
	h := newHandler(Options{}, nil)
	rec := do(t, h, http.MethodGet, "/api/connections", "", nil)
	if !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("connections = %s", rec.Body.String())
	}
}
