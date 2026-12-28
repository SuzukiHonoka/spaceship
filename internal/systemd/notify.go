// Package systemd implements lightweight sd_notify readiness, shutdown, and
// runtime watchdog notifications over systemd's NOTIFY_SOCKET without external
// dependencies.
package systemd

import (
	"context"
	"log"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// StateReady signals to systemd (Type=notify) that startup is complete and
	// all configured listeners are bound.
	StateReady = "READY=1"
	// StateStopping signals to systemd that the process has begun shutting down.
	StateStopping = "STOPPING=1"
	// StateWatchdog resets systemd's WatchdogSec timer.
	StateWatchdog = "WATCHDOG=1"

	// notifyWriteTimeout bounds a single datagram write so an unresponsive
	// supervisor socket can never stall Spaceship.
	notifyWriteTimeout = time.Second

	// minWatchdogPeriod avoids busy-looping when given an abnormally small
	// WATCHDOG_USEC value.
	minWatchdogPeriod = 100 * time.Millisecond
)

// Notifier sends sd_notify state payloads to a systemd notification socket.
// A Notifier with an empty socket path is a silent no-op.
type Notifier struct {
	socketPath string
}

// NewNotifier creates a Notifier from the NOTIFY_SOCKET environment variable.
func NewNotifier() *Notifier {
	return NewNotifierWithSocket(os.Getenv("NOTIFY_SOCKET"))
}

// NewNotifierWithSocket creates a Notifier targeting socketPath. Only absolute
// paths ("/...") and Linux abstract sockets ("@...") are accepted per the
// sd_notify(3) specification.
func NewNotifierWithSocket(socketPath string) *Notifier {
	socketPath = strings.TrimSpace(socketPath)
	if len(socketPath) < 2 || (socketPath[0] != '/' && socketPath[0] != '@') {
		socketPath = ""
	}
	return &Notifier{socketPath: socketPath}
}

// Enabled reports whether a valid notification socket is configured.
func (n *Notifier) Enabled() bool {
	return n != nil && n.socketPath != ""
}

// Notify sends state to systemd. It returns (false, nil) when notification is
// not configured or unsupported on this platform.
func (n *Notifier) Notify(state string) (bool, error) {
	if !n.Enabled() || state == "" {
		return false, nil
	}
	return sendDatagram(n.socketPath, state)
}

// WatchdogInterval parses WATCHDOG_USEC and WATCHDOG_PID according to
// sd_watchdog_enabled(3). It returns (0, false) when the watchdog is disabled,
// malformed, or targeted at another PID.
func WatchdogInterval() (time.Duration, bool) {
	return parseWatchdogEnv(os.Getenv("WATCHDOG_USEC"), os.Getenv("WATCHDOG_PID"), os.Getpid())
}

func parseWatchdogEnv(usecStr, pidStr string, selfPID int) (time.Duration, bool) {
	usecStr = strings.TrimSpace(usecStr)
	if usecStr == "" {
		return 0, false
	}
	usec, err := strconv.ParseInt(usecStr, 10, 64)
	if err != nil || usec <= 0 {
		return 0, false
	}
	pidStr = strings.TrimSpace(pidStr)
	if pidStr != "" {
		pid, err := strconv.Atoi(pidStr)
		if err != nil || pid != selfPID {
			return 0, false
		}
	}
	return time.Duration(usec) * time.Microsecond, true
}

// RunWatchdog sends WATCHDOG=1 at half of interval until ctx is canceled.
// When healthCheck is non-nil, it is invoked with a bounded timeout before
// each ping; if it returns an error, WATCHDOG=1 is withheld so systemd can
// restart a hung process.
func RunWatchdog(ctx context.Context, notifier *Notifier, interval time.Duration, healthCheck func(context.Context) error) {
	if !notifier.Enabled() || interval <= 0 {
		return
	}
	period := max(interval/2, minWatchdogPeriod)
	checkTimeout := min(max(interval/4, minWatchdogPeriod), 2*time.Second)
	runWatchdogLoop(ctx, notifier, period, checkTimeout, healthCheck)
}

func runWatchdogLoop(
	ctx context.Context,
	notifier *Notifier,
	period time.Duration,
	checkTimeout time.Duration,
	healthCheck func(context.Context) error,
) {
	ticker := time.NewTicker(period)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if healthCheck != nil {
				checkCtx, cancel := context.WithTimeout(ctx, checkTimeout)
				err := healthCheck(checkCtx)
				cancel()
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					log.Printf("systemd: watchdog liveness check failed (%v); withholding WATCHDOG=1", err)
					continue
				}
			}
			if _, err := notifier.Notify(StateWatchdog); err != nil {
				log.Printf("systemd: send WATCHDOG=1 failed: %v", err)
			}
		}
	}
}
