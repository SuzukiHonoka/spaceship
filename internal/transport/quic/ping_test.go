package quic

import (
	"context"
	"testing"
	"time"

	proxy "github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestPoolPingRoundTripAndAuth(t *testing.T) {
	env := startEnv(t, nil, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := env.pool.Ping(ctx, &proxy.PingRequest{}); err != nil {
		t.Fatalf("Ping() error = %v", err)
	}

	// Second ping reuses the live QUIC connection and still performs a real round trip.
	if _, err := env.pool.Ping(ctx, &proxy.PingRequest{}); err != nil {
		t.Fatalf("second Ping() error = %v", err)
	}

	// Unknown user UUID must be rejected with Unauthenticated.
	badPool, err := NewPool(ClientConfig{
		Addr:   env.addr,
		TLS:    env.pool.tls.Clone(),
		UserID: func() string { return "00000000-0000-0000-0000-000000000099" },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = badPool.Close() }()
	if _, err := badPool.Ping(ctx, &proxy.PingRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("Ping() with bad user = %v (code %v), want Unauthenticated", err, status.Code(err))
	}
}
