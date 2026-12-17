package server

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	proto "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	config "github.com/SuzukiHonoka/spaceship/v2/pkg/config/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestFallbackDecoyAndAuthenticatedGRPC(t *testing.T) {
	const userID = "00000000-0000-0000-0000-000000000001"
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Decoy", "1")
		_, _ = io.WriteString(w, "decoy-page")
	}))
	t.Cleanup(decoy.Close)

	certPath, keyPath := writeSelfSigned(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv, err := NewServer(
		ctx,
		config.Users{&config.User{UUID: userID}},
		&config.SSL{PublicKey: certPath, PrivateKey: keyPath},
		nil,
		WithFallback(&config.Fallback{Addr: decoy.Listener.Addr().String(), MaxConcurrent: 8}),
	)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.serve(ln) }()

	addr := ln.Addr().String()
	h1p := new(http.Protocols)
	h1p.SetHTTP1(true)
	h2p := new(http.Protocols)
	h2p.SetHTTP2(true)
	h1 := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}},
		Protocols:       h1p,
	}}
	h2 := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}},
		Protocols:         h2p,
		ForceAttemptHTTP2: true,
	}}

	assertDecoy := func(resp *http.Response) {
		t.Helper()
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Header.Get("Grpc-Status") != "" || resp.Header.Get("X-Decoy") != "1" || string(body) != "decoy-page" {
			t.Fatalf("response = %d grpc-status=%q x-decoy=%q body=%q", resp.StatusCode, resp.Header.Get("Grpc-Status"), resp.Header.Get("X-Decoy"), body)
		}
	}

	resp, err := h1.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	assertDecoy(resp)

	resp, err = h2.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	assertDecoy(resp)

	req, err := http.NewRequest(http.MethodPost, "https://"+addr+"/proxy.Proxy/Proxy", strings.NewReader("probe"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("x-user-id", "not-a-user")
	resp, err = h2.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	assertDecoy(resp)

	conn, err := grpc.NewClient(addr,
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{InsecureSkipVerify: true})),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	callCtx, callCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer callCancel()
	outgoing := metadata.AppendToOutgoingContext(callCtx, "x-user-id", userID)
	_, err = proto.NewProxyClient(conn).DnsExchange(outgoing, &proto.DnsExchangeRequest{})
	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.InvalidArgument {
		t.Fatalf("authenticated DnsExchange = %v, want InvalidArgument from grpc", err)
	}

	h1.CloseIdleConnections()
	h2.CloseIdleConnections()
	_ = conn.Close()
	cancel()
	select {
	case err := <-serveDone:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("serve returned %v", err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("fallback server did not shut down")
	}
}

func TestNewServerFallbackRequiresCertificate(t *testing.T) {
	_, err := NewServer(
		context.Background(),
		config.Users{&config.User{UUID: "u"}},
		nil,
		nil,
		WithFallback(&config.Fallback{Addr: "127.0.0.1:9"}),
	)
	if err == nil || !strings.Contains(err.Error(), "fallback requires ssl") {
		t.Fatalf("NewServer = %v, want fallback requires ssl", err)
	}
}
