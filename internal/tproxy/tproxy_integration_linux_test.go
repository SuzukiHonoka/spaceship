//go:build linux

package tproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

const (
	tproxyIntegrationEnv       = "SPACESHIP_TPROXY_INTEGRATION"
	tproxyIntegrationIPv6Env   = "SPACESHIP_TPROXY_INTEGRATION_IPV6"
	tproxyIntegrationHelperEnv = "SPACESHIP_TPROXY_INTEGRATION_HELPER"
)

// TestNetfilterTPROXYIntegration exercises the real Linux kernel TPROXY path
// (IP_TRANSPARENT, IP_RECVORIGDSTADDR / IPV6_RECVORIGDSTADDR, policy routing
// table 100 local delivery, and transparent spoofed-source UDP replies) in a
// disposable network namespace.
func TestNetfilterTPROXYIntegration(t *testing.T) {
	if os.Getenv(tproxyIntegrationHelperEnv) == "1" {
		runTPROXYIntegrationHelper(t)
		return
	}
	if os.Getenv(tproxyIntegrationEnv) != "1" {
		t.Skipf("set %s=1 to run the isolated netfilter TPROXY integration test", tproxyIntegrationEnv)
	}

	required := []string{"unshare", "ip", "iptables"}
	if os.Getenv(tproxyIntegrationIPv6Env) == "1" {
		required = append(required, "ip6tables")
	}
	for _, name := range required {
		if _, err := exec.LookPath(name); err != nil {
			t.Fatalf("required integration tool %q not found: %v", name, err)
		}
	}

	args := []string{"--net", "--mount", "--mount-proc", "--fork"}
	if os.Geteuid() != 0 {
		args = append([]string{"--user", "--map-root-user"}, args...)
	}
	args = append(args, "--", os.Args[0], "-test.run=^TestNetfilterTPROXYIntegration$", "-test.count=1", "-test.v")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "unshare", args...)
	cmd.Env = append(os.Environ(), tproxyIntegrationHelperEnv+"=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("isolated TPROXY test timed out: %v\n%s", ctx.Err(), output)
	}
	if err != nil {
		t.Fatalf("isolated TPROXY test failed: %v\n%s", err, output)
	}
	t.Logf("isolated TPROXY test output:\n%s", output)
}

func runTPROXYIntegrationHelper(t *testing.T) {
	runCmd(t, "ip", "link", "set", "lo", "up")
	// Add a dummy interface with routes for non-local test destinations so
	// locally originated packets pass the initial route lookup and enter
	// OUTPUT mangle before being rerouted via fwmark 1 to local table 100.
	runCmd(t, "ip", "link", "add", "dummy0", "type", "dummy")
	runCmd(t, "ip", "link", "set", "dummy0", "up")
	runCmd(t, "ip", "addr", "add", "192.0.2.2/24", "dev", "dummy0")
	runCmd(t, "ip", "route", "add", "198.51.100.0/24", "dev", "dummy0")

	runCmd(t, "ip", "rule", "add", "fwmark", "1", "lookup", "100")
	runCmd(t, "ip", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", "100")

	oldMark := transport.BypassMark()
	transport.SetBypassMark(transport.DefaultBypassMark)
	t.Cleanup(func() { transport.SetBypassMark(oldMark) })

	t.Run("IPv4 TCP and UDP", func(t *testing.T) {
		runTPROXYFlow(t, "127.0.0.1:0", "tcp4", "udp4", "198.51.100.1", "198.51.100.2", "iptables")
	})
	t.Run("IPv4 through dual-stack listener", func(t *testing.T) {
		runTPROXYFlow(t, "[::]:0", "tcp4", "udp4", "198.51.100.11", "198.51.100.12", "iptables")
	})
	if os.Getenv(tproxyIntegrationIPv6Env) == "1" {
		runCmd(t, "ip", "-6", "addr", "add", "fd00:1::2/64", "dev", "dummy0", "nodad")
		runCmd(t, "ip", "-6", "route", "add", "2001:db8::/32", "dev", "dummy0")
		runCmd(t, "ip", "-6", "rule", "add", "fwmark", "1", "lookup", "100")
		runCmd(t, "ip", "-6", "route", "add", "local", "::/0", "dev", "lo", "table", "100")
		t.Run("IPv6 TCP and UDP", func(t *testing.T) {
			runTPROXYFlow(t, "[::]:0", "tcp6", "udp6", "2001:db8::1", "2001:db8::2", "ip6tables")
		})
	}
}

type integrationTPROXYTransport struct {
	tcpTarget chan string
	udpMulti  *integrationEchoMultiPacketConn
}

func (tr *integrationTPROXYTransport) String() string { return "integration-tproxy" }
func (tr *integrationTPROXYTransport) Proxy(_ context.Context, addr string, localAddr chan<- string, dst io.Writer, src io.Reader) error {
	defer close(localAddr)
	localAddr <- "127.0.0.1:1"
	tr.tcpTarget <- addr
	buf := make([]byte, 4)
	if _, err := io.ReadFull(src, buf); err != nil {
		return err
	}
	_, err := dst.Write(bytes.ToUpper(buf))
	return err
}
func (tr *integrationTPROXYTransport) Dial(string, string) (net.Conn, error) {
	return nil, errors.New("not used")
}
func (tr *integrationTPROXYTransport) Close() error { return nil }
func (tr *integrationTPROXYTransport) DialPacketSession(context.Context, string, transport.PacketFiltering) (transport.MultiPacketConn, error) {
	return tr.udpMulti, nil
}

type integrationEchoMultiPacketConn struct {
	mu      sync.Mutex
	closed  bool
	done    chan struct{}
	altPeer netip.AddrPort
	replies chan struct {
		payload []byte
		peer    netip.AddrPort
	}
}

func newIntegrationEchoMultiPacketConn(altPeer netip.AddrPort) *integrationEchoMultiPacketConn {
	return &integrationEchoMultiPacketConn{
		done:    make(chan struct{}),
		altPeer: altPeer,
		replies: make(chan struct {
			payload []byte
			peer    netip.AddrPort
		}, 16),
	}
}

func (c *integrationEchoMultiPacketConn) WritePacketTo(payload []byte, dst transport.PacketTarget) error {
	peer := dst.Addr
	if bytes.Equal(payload, []byte("eif!")) && c.altPeer.IsValid() {
		peer = c.altPeer
	}
	c.replies <- struct {
		payload []byte
		peer    netip.AddrPort
	}{payload: bytes.ToUpper(payload), peer: peer}
	return nil
}

func (c *integrationEchoMultiPacketConn) ReadPacketFrom() ([]byte, netip.AddrPort, error) {
	select {
	case <-c.done:
		return nil, netip.AddrPort{}, net.ErrClosed
	case item := <-c.replies:
		return item.payload, item.peer, nil
	}
}

func (c *integrationEchoMultiPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *integrationEchoMultiPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *integrationEchoMultiPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *integrationEchoMultiPacketConn) SetWriteDeadline(time.Time) error { return nil }
func (c *integrationEchoMultiPacketConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		close(c.done)
	}
	return nil
}

func runTPROXYFlow(
	t *testing.T,
	listenAddr string,
	tcpNet string,
	udpNet string,
	targetIP string,
	altPeerIP string,
	ipt string,
) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tcpLn, err := listenTCP(ctx, listenAddr)
	if err != nil {
		t.Fatalf("listenTCP(%s): %v", listenAddr, err)
	}
	tproxyPort := tcpLn.Addr().(*net.TCPAddr).Port
	host, _, _ := net.SplitHostPort(listenAddr)
	udpLn, err := listenUDP(ctx, net.JoinHostPort(host, strconv.Itoa(tproxyPort)))
	if err != nil {
		_ = tcpLn.Close()
		t.Fatalf("listenUDP(%s:%d): %v", host, tproxyPort, err)
	}

	bypassHex := "0x5350/0xffffffff"
	portStr := strconv.Itoa(tproxyPort)
	rules := [][]string{
		// Exempt Spaceship's own bypass-marked sockets (including UDP replies!).
		{"-w", "-t", "mangle", "-A", "OUTPUT", "-m", "mark", "--mark", bypassHex, "-j", "RETURN"},
		// Mark local TCP and UDP to the non-local test target so they reroute to lo.
		{"-w", "-t", "mangle", "-A", "OUTPUT", "-p", "tcp", "-d", targetIP, "-j", "MARK", "--set-mark", "1"},
		{"-w", "-t", "mangle", "-A", "OUTPUT", "-p", "udp", "-d", targetIP, "-j", "MARK", "--set-mark", "1"},
		// Deliver marked packets in PREROUTING to the TPROXY listeners.
		{"-w", "-t", "mangle", "-A", "PREROUTING", "-p", "tcp", "-m", "mark", "--mark", "1", "-j", "TPROXY", "--on-port", portStr, "--tproxy-mark", "1"},
		{"-w", "-t", "mangle", "-A", "PREROUTING", "-p", "udp", "-m", "mark", "--mark", "1", "-j", "TPROXY", "--on-port", portStr, "--tproxy-mark", "1"},
	}
	for _, r := range rules {
		runCmd(t, ipt, r...)
	}
	t.Cleanup(func() {
		for i := len(rules) - 1; i >= 0; i-- {
			del := append([]string(nil), rules[i]...)
			del[3] = "-D"
			_ = exec.Command(ipt, del...).Run()
		}
	})

	altPeer := netip.MustParseAddrPort(net.JoinHostPort(altPeerIP, "9999"))
	tr := &integrationTPROXYTransport{
		tcpTarget: make(chan string, 1),
		udpMulti:  newIntegrationEchoMultiPacketConn(altPeer),
	}

	s, err := New(ctx, &Config{
		Network:        NetworkBoth,
		MaxConnections: 8,
		MaxUDPSessions: 8,
		UDPMapping:     UDPMappingEIM,
		UDPFiltering:   UDPFilteringEIF,
		UDPIdleTimeout: 5 * time.Second,
	})
	if err != nil {
		_ = tcpLn.Close()
		_ = udpLn.Close()
		t.Fatal(err)
	}
	s.resolveRoute = func(string) (transport.Transport, error) {
		return tr, nil
	}

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- s.Serve(tcpLn, udpLn)
	}()

	// 1. Verify TCP TPROXY recovers the unmodified non-local original destination.
	tcpTarget := net.JoinHostPort(targetIP, "8443")
	tcpConn, err := net.DialTimeout(tcpNet, tcpTarget, 3*time.Second)
	if err != nil {
		cancel()
		<-serveErr
		t.Fatalf("%s TPROXY dial %s: %v", tcpNet, tcpTarget, err)
	}
	_ = tcpConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := tcpConn.Write([]byte("ping")); err != nil {
		_ = tcpConn.Close()
		cancel()
		<-serveErr
		t.Fatalf("tcp write: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(tcpConn, reply); err != nil {
		_ = tcpConn.Close()
		cancel()
		<-serveErr
		t.Fatalf("tcp read: %v", err)
	}
	_ = tcpConn.Close()
	if string(reply) != "PING" {
		cancel()
		<-serveErr
		t.Fatalf("tcp reply = %q, want PING", reply)
	}
	select {
	case got := <-tr.tcpTarget:
		if got != tcpTarget {
			cancel()
			<-serveErr
			t.Fatalf("tcp original dst = %q, want %q", got, tcpTarget)
		}
	case <-time.After(3 * time.Second):
		cancel()
		<-serveErr
		t.Fatal("tcp transport did not receive target")
	}

	// 2. Verify UDP TPROXY:
	//    - first packet via main TPROXY listener (IP_RECVORIGDSTADDR)
	//    - spoofed-source reply via IP_TRANSPARENT reply socket
	//    - second packet routed by kernel xt_TPROXY established lookup directly
	//      to the connected reply socket
	//    - third packet answered from an alternate non-local peer (EIM Full Cone)
	udpTarget := netip.MustParseAddrPort(net.JoinHostPort(targetIP, "5353"))
	bindAddr := "0.0.0.0:0"
	if udpNet == "udp6" {
		bindAddr = "[::]:0"
	}
	clientUDP, err := net.ListenPacket(udpNet, bindAddr)
	if err != nil {
		cancel()
		<-serveErr
		t.Fatalf("client udp listen: %v", err)
	}
	defer func() { _ = clientUDP.Close() }()
	_ = clientUDP.SetDeadline(time.Now().Add(5 * time.Second))

	dstUDPAddr := net.UDPAddrFromAddrPort(udpTarget)
	buf := make([]byte, 64)

	for _, tc := range []struct {
		send     string
		wantRecv string
		wantFrom netip.AddrPort
	}{
		{"one!", "ONE!", udpTarget},
		{"two!", "TWO!", udpTarget},
		{"eif!", "EIF!", altPeer},
	} {
		if _, err := clientUDP.WriteTo([]byte(tc.send), dstUDPAddr); err != nil {
			cancel()
			<-serveErr
			t.Fatalf("udp write %q: %v", tc.send, err)
		}
		n, from, err := clientUDP.ReadFrom(buf)
		if err != nil {
			cancel()
			<-serveErr
			t.Fatalf("udp read for %q: %v", tc.send, err)
		}
		if got := string(buf[:n]); got != tc.wantRecv {
			cancel()
			<-serveErr
			t.Fatalf("udp reply for %q = %q, want %q", tc.send, got, tc.wantRecv)
		}
		fromAP := from.(*net.UDPAddr).AddrPort()
		fromAP = netip.AddrPortFrom(fromAP.Addr().Unmap(), fromAP.Port())
		if fromAP != tc.wantFrom {
			cancel()
			<-serveErr
			t.Fatalf("udp reply source for %q = %s, want %s", tc.send, fromAP, tc.wantFrom)
		}
	}

	cancel()
	select {
	case err := <-serveErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("server shutdown error = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("tproxy server did not stop")
	}
}

func runCmd(t *testing.T, name string, args ...string) {
	t.Helper()
	output, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, output)
	}
}
