package api

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/config"
)

func TestLauncherReadinessHooksAndRealTunnelRoundTrip(t *testing.T) {
	t.Cleanup(transport.EnableIPv6)

	srvAddr := pickFreeAddr(t)
	srvCfg, err := config.NewFromString(fmt.Sprintf(
		`{"role":"server","log":"skip","listen":%q,"users":[{"uuid":%q}]}`,
		srvAddr, testUserUUID,
	))
	if err != nil {
		t.Fatal(err)
	}

	srvReady := make(chan struct{}, 1)
	srvStopping := make(chan struct{}, 1)
	srv := NewLauncher()
	srv.SkipInternalLogging()
	srv.SetOnReady(func() { srvReady <- struct{}{} })
	srv.SetOnStopping(func() { srvStopping <- struct{}{} })

	if srv.Ready() {
		t.Fatal("server Ready() = true before Launch")
	}

	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.Launch(srvCfg) }()
	var srvStopped atomic.Bool
	stopServer := func() {
		if srvStopped.CompareAndSwap(false, true) {
			srv.Stop()
			select {
			case err := <-srvDone:
				if err != nil {
					t.Errorf("server Launch() = %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Error("server did not stop")
			}
		}
	}
	t.Cleanup(stopServer)

	select {
	case <-srvReady:
	case <-time.After(5 * time.Second):
		t.Fatal("server onReady was not invoked")
	}
	if !srv.Ready() {
		t.Fatal("server Ready() = false after onReady")
	}
	// Listener must already be dialable the instant onReady fires (no polling).
	conn, err := net.DialTimeout("tcp", srvAddr, time.Second)
	if err != nil {
		t.Fatalf("server listener not dialable when onReady fired: %v", err)
	}
	_ = conn.Close()

	// Server-role CheckReady succeeds once listeners are bound.
	if res := srv.CheckReady(context.Background(), ""); !res.Ready {
		t.Fatalf("server CheckReady() = %+v, want ready", res)
	}

	// Launch client pointing to the server.
	socksAddr := pickFreeAddr(t)
	clientCfg, err := config.NewFromString(fmt.Sprintf(
		`{"role":"client","log":"skip","server_addr":%q,"uuid":%q,"tls":false,"mux":1,"listen_socks":%q}`,
		srvAddr, testUserUUID, socksAddr,
	))
	if err != nil {
		t.Fatal(err)
	}

	clientReady := make(chan struct{}, 1)
	clientStopping := make(chan struct{}, 1)
	cl := NewLauncher()
	cl.SkipInternalLogging()
	cl.SetOnReady(func() { clientReady <- struct{}{} })
	cl.SetOnStopping(func() { clientStopping <- struct{}{} })

	clDone := make(chan error, 1)
	go func() { clDone <- cl.Launch(clientCfg) }()
	t.Cleanup(func() {
		cl.Stop()
		select {
		case err := <-clDone:
			if err != nil {
				t.Errorf("client Launch() = %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("client did not stop")
		}
	})

	select {
	case <-clientReady:
	case <-time.After(5 * time.Second):
		t.Fatal("client onReady was not invoked")
	}
	// SOCKS listener must be immediately dialable when onReady fires.
	sconn, err := net.DialTimeout("tcp", socksAddr, time.Second)
	if err != nil {
		t.Fatalf("client socks listener not dialable when onReady fired: %v", err)
	}
	_ = sconn.Close()

	// CheckLiveness must succeed while running.
	if err := cl.CheckLiveness(context.Background()); err != nil {
		t.Fatalf("client CheckLiveness() = %v", err)
	}

	// Client CheckReady performs a real authenticated round trip to the server.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res := cl.CheckReady(ctx, "")
	if !res.Ready || res.Outbound != "proxy" {
		t.Fatalf("client CheckReady() while server up = %+v, want ready on proxy", res)
	}

	// Stopping the server must cause CheckReady to fail on the real round trip,
	// while local CheckLiveness remains healthy.
	stopServer()
	select {
	case <-srvStopping:
	case <-time.After(2 * time.Second):
		t.Fatal("server onStopping was not invoked")
	}

	failCtx, failCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer failCancel()
	resDown := cl.CheckReady(failCtx, "")
	if resDown.Ready {
		t.Fatalf("client CheckReady() after server stopped = %+v, want not_ready", resDown)
	}
	if err := cl.CheckLiveness(context.Background()); err != nil {
		t.Fatalf("client CheckLiveness() failed during remote outage: %v", err)
	}

	// Stopping the client triggers onStopping and flips Ready() to false.
	cl.Stop()
	select {
	case <-clientStopping:
	case <-time.After(2 * time.Second):
		t.Fatal("client onStopping was not invoked")
	}
	if cl.Ready() {
		t.Fatal("client Ready() = true after Stop")
	}
}
