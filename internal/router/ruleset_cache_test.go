package router

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// TestCachedRuleSetIsRefreshedAfterStartup covers a tunnel-downloaded set with
// a cache file left by an earlier run: the copy is served at once, does not
// hold up startup, and is replaced from the origin whatever the interval.
func TestCachedRuleSetIsRefreshedAfterStartup(t *testing.T) {
	var hits atomic.Int32
	var down atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if down.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("new.example\n"))
	}))
	defer srv.Close()
	t.Cleanup(func() {
		RestoreCatalog(nil)
		_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
	})

	for _, interval := range []time.Duration{0, 24 * time.Hour} {
		t.Run(interval.String(), func(t *testing.T) {
			hits.Store(0)
			down.Store(true)
			cache := filepath.Join(t.TempDir(), "set.txt")
			if err := os.WriteFile(cache, []byte("old.example\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			// The pool does not exist yet, as when a config is applied.
			if err := LoadRuleSets(context.Background(), []RuleSetSpec{{
				Name: "remote", Format: "text", Type: "domain", URL: srv.URL,
				DownloadOutbound: "proxy", CachePath: cache, UpdateInterval: interval,
			}}); err != nil {
				t.Fatal(err)
			}
			prev := newRuleSetClient
			newRuleSetClient = func(RuleSetSpec) (*http.Client, error) { return srv.Client(), nil }
			defer func() { newRuleSetClient = prev }()

			current := func() string { return catalog.Load().sets["remote"].text[0] }
			if err := LoadPendingRuleSets(context.Background()); err != nil || hits.Load() != 0 {
				t.Fatalf("startup fetched a set that has a cached copy: hits=%d err=%v", hits.Load(), err)
			}
			// The origin is down: keep the copy, and do not retry on every tick.
			for range 3 {
				if err := RefreshRuleSets(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			if hits.Load() != 1 || current() != "old.example" {
				t.Fatalf("while down: hits=%d entry=%s, want 1 and old.example", hits.Load(), current())
			}
			down.Store(false)
			catalog.Load().sets["remote"].fetched = time.Now().Add(-cachedRuleSetRetry)
			if err := RefreshRuleSets(context.Background()); err != nil {
				t.Fatal(err)
			}
			if current() != "new.example" {
				t.Fatalf("entry = %s after the origin recovered, want new.example", current())
			}
			// Now current: the configured interval applies again.
			if err := RefreshRuleSets(context.Background()); err != nil || hits.Load() != 2 {
				t.Fatalf("a fresh set was fetched again: hits=%d err=%v", hits.Load(), err)
			}
		})
	}
}
