package client

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// A pool whose server accepts TCP but never answers keeps a probe waiting
// until the ready timeout; ProbeContext must stop when its ctx ends.
func TestProbeContextStopsOnCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		var held []net.Conn
		defer func() {
			for _, c := range held {
				_ = c.Close()
			}
		}()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
		}
	}()
	t.Cleanup(Destroy)
	if err := InitOutbounds(map[string]OutboundSpec{
		"silent": {ServerAddr: ln.Addr().String(), UUID: "user", Mux: 0},
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	defer cancel()
	start := time.Now()
	err = ProbeContext(ctx, "silent")
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("ProbeContext took %v after cancel, err %v", took, err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ProbeContext = %v, want context.Canceled", err)
	}

	done, stop := context.WithCancel(context.Background())
	stop()
	if err := ProbeContext(done, "silent"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ProbeContext with canceled ctx = %v", err)
	}
}
