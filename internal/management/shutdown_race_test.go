package management

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestEventHubAcquireRacesWait(t *testing.T) {
	for range 2000 {
		h := newEventHub(context.Background())
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if h.acquire() {
					h.release()
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			h.wait()
		}()
		close(start)
		wg.Wait()
		if h.acquire() {
			t.Fatal("acquire succeeded after wait closed the hub")
		}
	}
}

// TestEventsRequestsDuringShutdown starts event streams on fresh and
// keep-alive connections while the server stops, so requests are dispatched
// around the moment Serve returns.
func TestEventsRequestsDuringShutdown(t *testing.T) {
	withTracker(t, nil)
	for round := range 40 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- serveWithOptions(ctx, ln, Options{}) }()
		addr := ln.Addr().String()

		var wg sync.WaitGroup
		for i := range 6 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				conn, err := net.DialTimeout("tcp", addr, time.Second)
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				// Keep-alive: a harmless request first, then the stream.
				if i%2 == 0 {
					if _, err := fmt.Fprintf(conn, "GET /api/health HTTP/1.1\r\nHost: %s\r\n\r\n", addr); err != nil {
						return
					}
					br := bufio.NewReader(conn)
					resp, err := http.ReadResponse(br, nil)
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
				if round%3 == i%3 {
					time.Sleep(time.Duration(round%5) * time.Millisecond)
				}
				_, _ = fmt.Fprintf(conn, "GET /api/events HTTP/1.1\r\nHost: %s\r\n\r\n", addr)
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
		time.Sleep(time.Duration(round%7) * time.Millisecond)
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("server did not stop")
		}
		wg.Wait()
	}
}
