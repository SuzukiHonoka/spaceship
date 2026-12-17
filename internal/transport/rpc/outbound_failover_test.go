package rpc_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/server"
	serverconfig "github.com/SuzukiHonoka/spaceship/v2/pkg/config/server"
)

func TestFailoverSwitchesWhenPrimaryDiesAndRecovers(t *testing.T) {
	routeAllDirect(t)
	echo := startEcho(t)

	primaryAddr := freeLoopbackAddr(t)
	secondaryAddr := freeLoopbackAddr(t)
	stopPrimary := startSpaceshipAt(t, primaryAddr)
	stopSecondary := startSpaceshipAt(t, secondaryAddr)
	t.Cleanup(func() {
		stopPrimary()
		stopSecondary()
		client.Destroy()
		router.SetOutboundGroups(nil)
	})

	if err := client.InitOutbounds(map[string]client.OutboundSpec{
		"primary":   {ServerAddr: primaryAddr, UUID: testUUID, Mux: 0},
		"secondary": {ServerAddr: secondaryAddr, UUID: testUUID, Mux: 0},
	}); err != nil {
		t.Fatal(err)
	}
	// Two seconds keeps a 1.2s window to a single probe, so one success
	// cannot satisfy the two-success recovery hysteresis.
	router.SetOutboundGroups([]router.GroupSpec{{
		Tag:           "auto",
		Kind:          "failover",
		Members:       []string{"primary", "secondary"},
		ProbeInterval: 2 * time.Second,
		FailThreshold: 1,
	}})

	if err := proxyOnce(t, echo); err != nil {
		t.Fatalf("primary: %v", err)
	}
	if got, _ := router.GroupActive("auto"); got != "primary" {
		t.Fatalf("active = %s, want primary", got)
	}

	stopPrimary()
	if err := proxyOnce(t, echo); err != nil {
		t.Fatalf("after primary stop: %v", err)
	}
	if got, _ := router.GroupActive("auto"); got != "secondary" {
		t.Fatalf("active = %s, want secondary", got)
	}

	stopPrimary = startSpaceshipAt(t, primaryAddr)
	time.Sleep(1200 * time.Millisecond)
	if got, _ := router.GroupActive("auto"); got != "secondary" {
		t.Fatalf("recovered after one probe: active = %s, want secondary", got)
	}
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if got, _ := router.GroupActive("auto"); got == "primary" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if got, _ := router.GroupActive("auto"); got != "primary" {
		t.Fatalf("active = %s, want primary after hysteresis", got)
	}
	stopSecondary()
	if err := proxyOnce(t, echo); err != nil {
		t.Fatalf("after recovery, secondary stopped: %v", err)
	}
}

func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 4)
				if _, err := io.ReadFull(conn, buf); err != nil {
					return
				}
				_, _ = conn.Write(buf)
			}()
		}
	}()
	return ln.Addr().String()
}

func startSpaceshipAt(t *testing.T, addr string) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	srv, err := server.NewServer(ctx, serverconfig.Users{{UUID: testUUID}}, nil, nil)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.ListenAndServe(addr)
	}()
	waitForListener(t, addr)
	return func() {
		cancel()
		<-done
	}
}

func proxyOnce(t *testing.T, echo string) error {
	t.Helper()
	tr, err := router.Egress("auto").GetTransport()
	if err != nil {
		return err
	}
	defer func() { _ = tr.Close() }()
	// Proxy treats an immediate EOF as the end of the session, so the source
	// has to stay open until the echo is copied back.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	payload := []byte("ping")
	srcReader, srcWriter := io.Pipe()
	defer func() { _ = srcWriter.Close() }()
	received := make(chan []byte, 1)
	proxyErr := make(chan error, 1)
	writeErr := make(chan error, 1)
	go func() {
		proxyErr <- tr.Proxy(ctx, echo, make(chan string, 1), &signalWriter{want: len(payload), done: received}, srcReader)
	}()
	go func() {
		_, err := srcWriter.Write(payload)
		writeErr <- err
	}()
	for {
		select {
		case got := <-received:
			if !bytes.Equal(got, payload) {
				return fmt.Errorf("echo = %q", got)
			}
			_ = srcWriter.Close()
			select {
			case err := <-proxyErr:
				return err
			case <-ctx.Done():
				return ctx.Err()
			}
		case err := <-proxyErr:
			if err == nil {
				return fmt.Errorf("proxy returned before the echo")
			}
			return err
		case err := <-writeErr:
			if err != nil {
				return err
			}
			writeErr = nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
