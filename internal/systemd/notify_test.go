//go:build unix

package systemd

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func startFakeNotifySocket(t *testing.T) (string, <-chan string) {
	t.Helper()
	// Keep the socket path short to stay well within macOS's 104-byte sun_path limit.
	dir, err := os.MkdirTemp("/tmp", "sdn-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "n.sock")
	pc, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sockPath, Net: "unixgram"})
	if err != nil {
		t.Fatalf("ListenUnixgram(%s): %v", sockPath, err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	msgs := make(chan string, 32)
	go func() {
		buf := make([]byte, 1024)
		for {
			n, _, err := pc.ReadFromUnix(buf)
			if err != nil {
				return
			}
			msgs <- string(buf[:n])
		}
	}()
	return sockPath, msgs
}

func TestNotifierDisabledWhenUnsetOrInvalid(t *testing.T) {
	for _, path := range []string{"", "relative/path", "/", "@"} {
		n := NewNotifierWithSocket(path)
		if n.Enabled() {
			t.Fatalf("NewNotifierWithSocket(%q).Enabled() = true, want false", path)
		}
		sent, err := n.Notify(StateReady)
		if sent || err != nil {
			t.Fatalf("Notify(%q) = (%v, %v), want (false, nil)", path, sent, err)
		}
	}
}

func TestNotifierSendsReadyAndStopping(t *testing.T) {
	sockPath, msgs := startFakeNotifySocket(t)
	n := NewNotifierWithSocket(sockPath)
	if !n.Enabled() {
		t.Fatal("Enabled() = false, want true")
	}

	for _, state := range []string{StateReady, StateStopping} {
		sent, err := n.Notify(state)
		if !sent || err != nil {
			t.Fatalf("Notify(%q) = (%v, %v), want (true, nil)", state, sent, err)
		}
		select {
		case got := <-msgs:
			if got != state {
				t.Fatalf("received %q, want %q", got, state)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %q", state)
		}
	}
}

func TestParseWatchdogEnv(t *testing.T) {
	cases := []struct {
		name    string
		usec    string
		pid     string
		selfPID int
		wantDur time.Duration
		wantOK  bool
	}{
		{"empty", "", "", 100, 0, false},
		{"zero", "0", "", 100, 0, false},
		{"negative", "-1000", "", 100, 0, false},
		{"non-numeric", "abc", "", 100, 0, false},
		{"valid without pid", "30000000", "", 100, 30 * time.Second, true},
		{"matching pid", "5000000", "100", 100, 5 * time.Second, true},
		{"different pid", "5000000", "200", 100, 0, false},
		{"invalid pid", "5000000", "notapid", 100, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseWatchdogEnv(tc.usec, tc.pid, tc.selfPID)
			if ok != tc.wantOK || got != tc.wantDur {
				t.Fatalf("parseWatchdogEnv(%q, %q, %d) = (%v, %v), want (%v, %v)",
					tc.usec, tc.pid, tc.selfPID, got, ok, tc.wantDur, tc.wantOK)
			}
		})
	}
}

func TestWatchdogLoopPingsWhenHealthyAndWithholdsWhenUnhealthy(t *testing.T) {
	sockPath, msgs := startFakeNotifySocket(t)
	n := NewNotifierWithSocket(sockPath)

	var unhealthy atomic.Bool
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runWatchdogLoop(ctx, n, 25*time.Millisecond, 50*time.Millisecond, func(context.Context) error {
			if unhealthy.Load() {
				return errors.New("deadlocked")
			}
			return nil
		})
	}()

	// Healthy state must emit WATCHDOG=1.
	select {
	case got := <-msgs:
		if got != StateWatchdog {
			t.Fatalf("received %q, want %q", got, StateWatchdog)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for WATCHDOG=1")
	}

	// Unhealthy state must withhold WATCHDOG=1.
	unhealthy.Store(true)
	// Drain any ping that was already in flight before unhealthy flipped.
	time.Sleep(40 * time.Millisecond)
	for len(msgs) > 0 {
		<-msgs
	}
	select {
	case got := <-msgs:
		t.Fatalf("unexpected watchdog ping while unhealthy: %q", got)
	case <-time.After(90 * time.Millisecond):
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog loop did not stop on cancel")
	}
}
