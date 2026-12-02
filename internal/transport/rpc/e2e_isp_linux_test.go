//go:build linux

package rpc_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
)

const (
	ispIntegrationEnv       = "SPACESHIP_ISP_INTEGRATION"
	ispIntegrationHelperEnv = "SPACESHIP_ISP_INTEGRATION_HELPER"
)

// TestKernelISPDegradationIntegration reproduces real kernel-level L3/L4 ISP
// packet drops and tc netem shaping inside a disposable Linux network namespace
// (requiring unshare, ip, tc, and iptables — all preinstalled in
// scripts/e2e/Dockerfile.linux).
//
// Unlike userspace relays, kernel packet drops actually increment TCP_INFO
// Total_retrans and collapse Snd_cwnd while HTTP/2 keepalive pings still
// succeed, exercising the exact Linux TCP_INFO detection path end to end.
func TestKernelISPDegradationIntegration(t *testing.T) {
	if os.Getenv(ispIntegrationHelperEnv) == "1" {
		runKernelISPIntegrationHelper(t)
		return
	}
	if os.Getenv(ispIntegrationEnv) != "1" {
		t.Skipf("set %s=1 to run the isolated Linux kernel ISP integration test", ispIntegrationEnv)
	}

	for _, name := range []string{"unshare", "ip", "tc", "iptables"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Fatalf("required integration tool %q not found: %v", name, err)
		}
	}

	args := []string{"--net", "--mount", "--mount-proc", "--fork"}
	if os.Geteuid() != 0 {
		args = append([]string{"--user", "--map-root-user"}, args...)
	}
	args = append(args, "--", os.Args[0], "-test.run=^TestKernelISPDegradationIntegration$", "-test.count=1", "-test.v")

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "unshare", args...)
	cmd.Env = append(os.Environ(), ispIntegrationHelperEnv+"=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("isolated kernel ISP test timed out: %v\n%s", ctx.Err(), output)
	}
	if err != nil {
		t.Fatalf("isolated kernel ISP test failed: %v\n%s", err, output)
	}
	t.Logf("isolated kernel ISP test output:\n%s", output)
}

func runISPNetCmd(t *testing.T, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, out)
	}
}

func runKernelISPIntegrationHelper(t *testing.T) {
	// Use standard 1500-byte Ethernet MTU on lo inside the isolated netns so
	// TCP segments match real WAN/ISP packetization (default lo MTU is 64 KiB,
	// which packs 32 KiB writes into a single segment).
	runISPNetCmd(t, "ip", "link", "set", "lo", "mtu", "1500", "up")

	t.Run("Per5TupleKernelPacketDropRotatesViaTCPInfo", func(t *testing.T) {
		routeAllDirect(t)
		echoAddr := startHoldEchoTarget(t)
		srvAddr := startProxyServer(t)

		// Pass-through listener records each client TCP ephemeral source port so
		// iptables can drop packets on ONE exact 5-tuple while leaving the peer
		// connection and fresh ephemeral ports 100% lossless.
		var (
			portsMu sync.Mutex
			ports   []int
		)
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				if tcpAddr, ok := c.RemoteAddr().(*net.TCPAddr); ok {
					portsMu.Lock()
					ports = append(ports, tcpAddr.Port)
					portsMu.Unlock()
				}
				up, err := net.Dial("tcp4", srvAddr)
				if err != nil {
					_ = c.Close()
					continue
				}
				go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
				go func() { _, _ = io.Copy(c, up); _ = c.Close() }()
			}
		}()

		setTestPoolPolicy(t, client.PoolPolicy{
			CheckInterval:        250 * time.Millisecond,
			MinEvalAge:           200 * time.Millisecond,
			RetransRateThreshold: 0.05,
			StrikeLimit:          2,
			SlotCooldown:         2 * time.Second,
		})

		connectClientWithMux(t, ln.Addr().String(), 2)
		waitPool(t, 5*time.Second, "became ready", allReady(2))

		// Warm both connections so each establishes a clean baseline.
		payload := bytes.Repeat([]byte("K"), 4*1024)
		sendConcurrentProbes(t, echoAddr, 2, payload)

		portsMu.Lock()
		if len(ports) < 2 {
			portsMu.Unlock()
			t.Fatalf("expected 2 initial client ports, got %d", len(ports))
		}
		targetSport := strconv.Itoa(ports[0])
		portsMu.Unlock()

		// Inject 20% real in-transit kernel packet drops on the first TCP
		// 5-tuple ONLY. Using INPUT (rather than OUTPUT) drops packets AFTER
		// the sender's TCP stack transmits them — matching a real ISP router —
		// so Linux TCP_INFO genuinely increments Total_retrans instead of
		// short-circuiting with local -EPERM on OUTPUT.
		ruleArgs := []string{
			"INPUT", "-i", "lo", "-p", "tcp", "--sport", targetSport,
			"-m", "statistic", "--mode", "random", "--probability", "0.20",
			"-j", "DROP",
		}
		runISPNetCmd(t, "iptables", append([]string{"-A"}, ruleArgs...)...)
		defer func() { _ = exec.Command("iptables", append([]string{"-D"}, ruleArgs...)...).Run() }()

		deadline := time.Now().Add(15 * time.Second)
		for {
			portsMu.Lock()
			n := len(ports)
			portsMu.Unlock()
			if n >= 3 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("TCP_INFO did not rotate packet-loss 5-tuple (sport=%s); ports=%d, details=%+v",
					targetSport, n, client.GetConnectionDetails())
			}
			// Drive a burst of concurrent 4 KiB round-trips across both pooled
			// connections so >= 10 individual TCP segments flow per check tick
			// even if loopback GSO is active.
			for range 6 {
				sendConcurrentProbes(t, echoAddr, 2, payload)
			}
			time.Sleep(60 * time.Millisecond)
		}
	})

	t.Run("WholeLinkNetemLossEngagesCanaryCooldown", func(t *testing.T) {
		routeAllDirect(t)
		echoAddr := startHoldEchoTarget(t)
		srvAddr := startProxyServer(t)

		var connCount int
		var mu sync.Mutex
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				mu.Lock()
				connCount++
				mu.Unlock()
				up, err := net.Dial("tcp4", srvAddr)
				if err != nil {
					_ = c.Close()
					continue
				}
				go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
				go func() { _, _ = io.Copy(c, up); _ = c.Close() }()
			}
		}()

		setTestPoolPolicy(t, client.PoolPolicy{
			CheckInterval:        200 * time.Millisecond,
			MinEvalAge:           200 * time.Millisecond,
			RetransRateThreshold: 0.05,
			RTTInflationFactor:   3.0,
			RTTInflationMinDelta: 100 * time.Millisecond,
			StrikeLimit:          2,
			SlotCooldown:         300 * time.Millisecond,
			CanaryCooldownBase:   30 * time.Second,
			CanaryCooldownMax:    60 * time.Second,
		})

		connectClientWithMux(t, ln.Addr().String(), 2)
		waitPool(t, 5*time.Second, "became ready", allReady(2))

		// Establish a fast (~1ms) baseline RTT on both connections before
		// applying whole-link netem so the canary deterministically sees RTT
		// inflation even if a short probe window experiences zero random drops.
		for range 2 {
			sendConcurrentProbes(t, echoAddr, 2, []byte("fast-baseline"))
		}

		// Apply 4% loss + 70ms delay across the entire loopback interface
		// (loopback carries client<->relay<->server<->target hops, producing
		// real packet loss and deterministic >= 280ms RTT inflation without
		// multi-hop RTO stalls exceeding probe timeouts).
		runISPNetCmd(t, "tc", "qdisc", "add", "dev", "lo", "root", "netem", "loss", "4%", "delay", "70ms")
		defer func() { _ = exec.Command("tc", "qdisc", "del", "dev", "lo", "root").Run() }()

		payload := bytes.Repeat([]byte("N"), 8*1024)
		deadline := time.Now().Add(15 * time.Second)
		for {
			mu.Lock()
			n := connCount
			mu.Unlock()
			if n >= 3 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("expected canary rotation under netem loss; conns=%d", n)
			}
			sendConcurrentProbes(t, echoAddr, 2, payload)
			time.Sleep(150 * time.Millisecond)
		}

		// Let the canary observe the degraded link and engage the 30s cooldown.
		for range 2 {
			sendConcurrentProbes(t, echoAddr, 2, payload)
			time.Sleep(200 * time.Millisecond)
		}
		mu.Lock()
		countAtCooldown := connCount
		mu.Unlock()
		if countAtCooldown > 4 {
			t.Fatalf("too many rotations before cooldown engaged: conns=%d, want <= 4 (%s)", countAtCooldown, fmt.Sprint(poolStates()))
		}

		// Drive more traffic well inside the 30s cooldown window: cooldown must
		// prevent any further rotations.
		for range 3 {
			sendConcurrentProbes(t, echoAddr, 2, payload)
			time.Sleep(200 * time.Millisecond)
		}
		mu.Lock()
		finalCount := connCount
		mu.Unlock()
		if finalCount != countAtCooldown {
			t.Fatalf("expected canary cooldown to halt rotations at %d, grew to %d (%s)", countAtCooldown, finalCount, fmt.Sprint(poolStates()))
		}
	})
}
