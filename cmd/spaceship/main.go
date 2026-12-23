package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/api"
	"github.com/SuzukiHonoka/spaceship/v2/internal/indicator"
	"github.com/SuzukiHonoka/spaceship/v2/internal/management"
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

	// Start management HTTP server if requested.
	if *managementAddr != "" {
		token, err := loadManagementToken()
		if err != nil {
			log.Fatalf("management: %v", err)
		}
		mgmtCtx, mgmtCancel := context.WithCancel(context.Background())
		defer mgmtCancel()
		opts := management.Options{Token: token, Controller: launcher}
		go func() {
			if err := management.StartWithOptions(mgmtCtx, *managementAddr, opts); err != nil {
				log.Printf("management server stopped: %v", err)
			}
		}()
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
