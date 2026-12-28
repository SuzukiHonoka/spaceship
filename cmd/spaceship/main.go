package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/api"
	"github.com/SuzukiHonoka/spaceship/v2/internal/indicator"
	"github.com/SuzukiHonoka/spaceship/v2/internal/management"
	"github.com/SuzukiHonoka/spaceship/v2/internal/systemd"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport/rpc/client"
	"github.com/SuzukiHonoka/spaceship/v2/internal/utils"
	"github.com/SuzukiHonoka/spaceship/v2/pkg/config/manifest"
	"golang.org/x/term"
)

var (
	configPath        = flag.String("c", "./config.json", "config path")
	showVersion       = flag.Bool("v", false, "show spaceship version")
	showStats         = flag.Bool("s", false, "show stats")
	showStatsInterval = flag.Duration("interval", 1*time.Second, "show stats interval in seconds")
	managementAddr    = flag.String("mgmt", "", "management HTTP server address (loopback only, e.g. 127.0.0.1:19999); empty = disabled")
	managementToken   = flag.String("mgmt-token-file", "", "file holding a bearer token required on state-changing management requests; overrides the "+managementTokenEnv+" environment variable")
	stopTimeout       = flag.Duration("stop-timeout", api.DefaultForceExitTimeout,
		"hard limit on shutdown after SIGTERM/SIGINT; on expiry the process dumps goroutines and exits. 0 disables")
)

// managementTokenEnv names the environment variable holding the management
// bearer token. A file or the environment keeps the token out of the process
// argument list.
const managementTokenEnv = "SPACESHIP_MANAGEMENT_TOKEN"

func init() {
	flag.Parse()
}

// loadManagementToken reads the token from -mgmt-token-file or the
// environment. Empty means no token.
func loadManagementToken() (string, error) {
	if *managementToken != "" {
		raw, err := os.ReadFile(filepath.Clean(*managementToken)) // #nosec G304 -- operator-supplied CLI flag path for management token
		if err != nil {
			return "", fmt.Errorf("read management token: %w", err)
		}
		token := strings.TrimSpace(string(raw))
		if token == "" {
			return "", errors.New("management token file is empty")
		}
		return token, nil
	}
	return strings.TrimSpace(os.Getenv(managementTokenEnv)), nil
}

func main() {
	if *showVersion {
		fmt.Printf("spaceship v%s\n", manifest.VersionCode)
		return
	}

	// Prepare to launch
	launcher := api.NewLauncher()
	// Shutdown is not graceful, and a supervisor restart must never wait on a
	// stuck teardown path. Bound it.
	launcher.SetForceExitTimeout(*stopTimeout)

	var ir *indicator.Indicator
	var ctx context.Context
	var cancel context.CancelFunc

	if *showStats {
		// os.File.Fd returns the platform descriptor that x/term requires as an
		// int; this is the canonical round trip for a live os.File descriptor.
		if term.IsTerminal(int(os.Stdout.Fd())) { // #nosec G115 -- descriptor originated from the OS int handle
			// Skip internal logging
			launcher.SkipInternalLogging()

			ir = indicator.NewIndicator()
			defer utils.Close(ir)

			// Replace the default logger's output with our writer
			log.SetOutput(ir)

			// Show stats
			ctx, cancel = context.WithCancel(context.Background())
			defer cancel()

			go showStatsFunc(ctx, *showStatsInterval, ir)
		} else {
			log.Printf("Unable to show stats, not a terminal.")
		}
	}

	// Bind and start management HTTP server if requested. Binding synchronously
	// before Launch ensures port conflicts fail immediately and that systemd
	// READY=1 is only sent after both the management server and all proxy
	// listeners are listening.
	var mgmtBoundAddr string
	if *managementAddr != "" {
		token, err := loadManagementToken()
		if err != nil {
			log.Fatalf("management: %v", err)
		}
		mgmtLn, err := management.Listen(*managementAddr)
		if err != nil {
			log.Fatalf("management: %v", err)
		}
		mgmtBoundAddr = mgmtLn.Addr().String()
		mgmtCtx, mgmtCancel := context.WithCancel(context.Background())
		defer mgmtCancel()
		opts := management.Options{Token: token, Controller: launcher}
		go func() {
			if err := management.ServeWithOptions(mgmtCtx, mgmtLn, opts); err != nil {
				log.Printf("management server stopped: %v", err)
			}
		}()
	}

	// Wire systemd readiness and runtime watchdog notifications (no-op when
	// NOTIFY_SOCKET is unset).
	notifier := systemd.NewNotifier()
	watchdogCtx, stopWatchdog := context.WithCancel(context.Background())
	defer stopWatchdog()
	if notifier.Enabled() {
		var mgmtClient *http.Client
		if mgmtBoundAddr != "" {
			mgmtClient = &http.Client{
				Transport: &http.Transport{DisableKeepAlives: true},
			}
		}
		launcher.SetOnReady(func() {
			if _, err := notifier.Notify(systemd.StateReady); err != nil {
				log.Printf("systemd: send READY=1 failed: %v", err)
			}
			if interval, ok := systemd.WatchdogInterval(); ok {
				go systemd.RunWatchdog(watchdogCtx, notifier, interval, func(ctx context.Context) error {
					if err := launcher.CheckLiveness(ctx); err != nil {
						return err
					}
					if mgmtClient != nil {
						if err := checkLocalHealth(ctx, mgmtClient, mgmtBoundAddr); err != nil {
							return err
						}
					}
					return nil
				})
			}
		})
		launcher.SetOnStopping(func() {
			stopWatchdog()
			if _, err := notifier.Notify(systemd.StateStopping); err != nil {
				log.Printf("systemd: send STOPPING=1 failed: %v", err)
			}
		})
	}

	// prompt
	_, _ = fmt.Fprintf(log.Writer(), "spaceship v%s, for personal use only, absolutely without any warranty, "+
		"any kind of illegal intention by using this program are strongly forbidden.\n", manifest.VersionCode)

	// default launch from file
	if err := launcher.LaunchFromFile(*configPath); err != nil {
		// If we have an indicator active, close it before exiting
		if ir != nil {
			if cancel != nil {
				cancel()
			}
			utils.Close(ir)
			// Restore normal log output
			log.SetOutput(os.Stderr)
		}
		log.Fatalf("launch failed: %v", err)
	}
}

func showStatsFunc(ctx context.Context, interval time.Duration, ir *indicator.Indicator) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			tx, rx := transport.GlobalStats.CalculateSpeed()
			totalTx, totalRx := transport.GlobalStats.Total()

			// Get connection status for gRPC client connections
			connStatus := ""
			if total, _, _ := client.GetConnectionSummary(); total > 0 {
				connDetail := client.GetConnectionStatus()
				connStatus = fmt.Sprintf("\n[⬢ %s]", connDetail)
			}

			status := fmt.Sprintf("[↑ %8s/s ↓ %8s/s | Σ↑ %8s Σ↓ %8s]%s",
				utils.PrettyByteSize(tx),
				utils.PrettyByteSize(rx),
				utils.PrettyByteSize(float64(totalTx)),
				utils.PrettyByteSize(float64(totalRx)),
				connStatus)
			ir.UpdateStatus(status)
		case <-ctx.Done():
			return
		}
	}
}

// checkLocalHealth verifies the loopback management server is accepting and
// answering requests for the systemd runtime watchdog.
func checkLocalHealth(ctx context.Context, client *http.Client, addr string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/api/health", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("management /api/health returned HTTP %d", resp.StatusCode)
	}
	return nil
}
