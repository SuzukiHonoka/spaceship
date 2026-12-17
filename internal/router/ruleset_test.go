package router

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

func TestRuleSetTextBundleAndRejects(t *testing.T) {
	dir := t.TempDir()
	textPath := filepath.Join(dir, "domains.txt")
	body := []byte("# comment\nExample.COM\n\napi.example.com\n")
	if err := os.WriteFile(textPath, body, 0o644); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(bundlePath, []byte(`{"domain":["bundle.test"],"cidr":["203.0.113.0/24"],"exact":["exact.test"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	if err := LoadRuleSets(context.Background(), []RuleSetSpec{
		{Name: "domains", Format: "text", Type: "domain", Path: textPath, SHA256: hex.EncodeToString(sum[:])},
		{Name: "region", Format: "bundle", Path: bundlePath},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		RestoreCatalog(nil)
		_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
	})
	if err := SetRoutes(Routes{
		{Name: "web", RuleSet: "domains", Destination: EgressDirect},
		{RuleSet: "region", Destination: EgressProxy},
		{MatchType: TypeDefault, Destination: EgressBlock},
	}); err != nil {
		t.Fatal(err)
	}
	tr, err := GetRoute("www.example.com")
	if err != nil || tr.String() != "direct" {
		t.Fatalf("domain rule = %v %v", tr, err)
	}
	_ = tr.Close()
	got, err := Explain("www.example.com")
	if err != nil || got.RuleName != "web" || got.RuleSet != "domains" || got.MatchedValue != "example.com" || got.MatchType != TypeDomain {
		t.Fatalf("explain domain = %+v %v", got, err)
	}
	got, err = Explain("exact.test")
	if err != nil || got.MatchType != TypeExact || got.RuleSet != "region" || got.Egress != EgressProxy {
		t.Fatalf("explain exact = %+v %v", got, err)
	}
	got, err = Explain("203.0.113.9")
	if err != nil || got.MatchType != TypeCIDR || got.MatchedValue != "203.0.113.0/24" {
		t.Fatalf("explain cidr = %+v %v", got, err)
	}
	bad := textPath + ".bad"
	if err := os.WriteFile(bad, []byte("not-the-file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = LoadRuleSets(context.Background(), []RuleSetSpec{{
		Name: "domains", Format: "text", Type: "domain", Path: bad, SHA256: hex.EncodeToString(sum[:]),
	}})
	if err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("sha error = %v", err)
	}
	over := filepath.Join(dir, "over.txt")
	if err := os.WriteFile(over, []byte("abcdef\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = LoadRuleSets(context.Background(), []RuleSetSpec{{
		Name: "domains", Format: "text", Type: "domain", Path: over, MaxBytes: 4,
	}})
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversize error = %v", err)
	}
	tr, err = GetRoute("www.example.com")
	if err != nil || tr.String() != "direct" {
		t.Fatalf("failed load replaced the catalog, route = %v %v", tr, err)
	}
	_ = tr.Close()
}

func TestExplainObservedBlockOverride(t *testing.T) {
	t.Cleanup(func() {
		SetOutboundMode(ModeRule)
		_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
	})
	if err := SetRoutes(Routes{
		{Name: "allow", MatchType: TypeDomain, Sources: []string{"direct.example"}, Destination: EgressDirect},
		{Name: "deny", MatchType: TypeCIDR, Sources: []string{"203.0.113.0/24"}, Destination: EgressBlock},
		{MatchType: TypeDefault, Destination: EgressProxy},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := ExplainObserved("203.0.113.8", "www.direct.example")
	if err != nil {
		t.Fatal(err)
	}
	if !got.BlockedOverride || got.Egress != EgressBlock || got.RuleName != "allow" || got.MatchType != TypeDomain {
		t.Fatalf("observed = %+v", got)
	}
	got, err = Explain("other.example")
	if err != nil || got.MatchType != TypeDefault || got.Egress != EgressProxy {
		t.Fatalf("default = %+v %v", got, err)
	}
	regex := &Route{Name: "re", MatchType: TypeRegex, Sources: []string{`^re\.example$`}, Destination: EgressDirect}
	if err := SetRoutes(Routes{regex, {MatchType: TypeDefault, Destination: EgressBlock}}); err != nil {
		t.Fatal(err)
	}
	got, err = Explain("re.example")
	if err != nil || got.MatchType != TypeRegex || got.MatchedValue != `^re\.example$` || got.RuleName != "re" {
		t.Fatalf("regex = %+v %v", got, err)
	}
}

func TestRoutePublishConcurrentWithLookup(t *testing.T) {
	t.Cleanup(func() {
		_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
	})
	if err := SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				tr, err := GetRoute("10.1.2.3")
				if err != nil {
					if !errors.Is(err, transport.ErrBlocked) {
						t.Errorf("GetRoute: %v", err)
					}
					continue
				}
				_ = tr.Close()
			}
		}()
	}
	for i := range 40 {
		dest := EgressDirect
		if i%2 == 1 {
			dest = EgressBlock
		}
		if err := SetRoutes(Routes{
			{MatchType: TypeCIDR, Sources: []string{"10.0.0.0/8"}, Destination: dest},
			{MatchType: TypeDefault, Destination: EgressDirect},
		}); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
}

func TestRuleSetHTTPSAndRefreshKeepsLastGood(t *testing.T) {
	body := []byte("refresh.test\n")
	sum := sha256.Sum256(body)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			http.Error(w, "nope", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	prev := newRuleSetClient
	newRuleSetClient = func(spec RuleSetSpec) (*http.Client, error) {
		client := srv.Client()
		client.Timeout = 5 * time.Second
		return client, nil
	}
	t.Cleanup(func() {
		newRuleSetClient = prev
		RestoreCatalog(nil)
		_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
	})
	cache := filepath.Join(t.TempDir(), "cache.txt")
	spec := RuleSetSpec{
		Name: "remote", Format: "text", Type: "domain", URL: srv.URL + "/list",
		SHA256: hex.EncodeToString(sum[:]), CachePath: cache, UpdateInterval: time.Minute,
		DownloadOutbound: "direct",
	}
	if err := LoadRuleSets(context.Background(), []RuleSetSpec{spec}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cache); err != nil {
		t.Fatal(err)
	}
	if err := SetRoutes(Routes{{RuleSet: "remote", Destination: EgressDirect}, {MatchType: TypeDefault, Destination: EgressBlock}}); err != nil {
		t.Fatal(err)
	}
	// Force the interval to look elapsed and point the origin and cache at
	// nothing usable. The compiled route must still match.
	cat := catalog.Load()
	cat.sets["remote"].fetched = time.Now().Add(-2 * time.Minute)
	cat.sets["remote"].spec.URL = srv.URL + "/bad"
	cat.sets["remote"].spec.CachePath = filepath.Join(t.TempDir(), "missing.txt")
	if err := RefreshRuleSets(context.Background()); err == nil {
		t.Fatal("refresh of a failing origin returned nil")
	}
	tr, err := GetRoute("www.refresh.test")
	if err != nil || tr.String() != "direct" {
		t.Fatalf("last good route = %v %v", tr, err)
	}
	_ = tr.Close()
}

func TestTunnelRuleSetWaitsUntilPoolExists(t *testing.T) {
	t.Cleanup(func() {
		RestoreCatalog(nil)
		_ = SetRoutes(Routes{{MatchType: TypeDefault, Destination: EgressDirect}})
	})
	err := LoadRuleSets(context.Background(), []RuleSetSpec{{
		Name: "remote", Format: "text", Type: "domain",
		URL: "https://example.com/list", DownloadOutbound: "proxy",
		UpdateInterval: time.Minute,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !RuleSetsPending() {
		t.Fatal("tunnel download should wait until the pool exists")
	}
	if err := SetRoutes(Routes{
		{RuleSet: "remote", Destination: EgressDirect},
		{MatchType: TypeDefault, Destination: EgressBlock},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := GetRoute("www.pending.example"); !errors.Is(err, transport.ErrBlocked) {
		t.Fatalf("pending set = %v, want block", err)
	}

	body := []byte("pending.example\n")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	prev := newRuleSetClient
	newRuleSetClient = func(RuleSetSpec) (*http.Client, error) {
		client := srv.Client()
		client.Timeout = 5 * time.Second
		return client, nil
	}
	defer func() { newRuleSetClient = prev }()
	catalog.Load().sets["remote"].spec.URL = srv.URL + "/list"
	if err := RefreshRuleSets(context.Background()); err != nil {
		t.Fatal(err)
	}
	if RuleSetsPending() {
		t.Fatal("refresh left the set pending")
	}
	tr, err := GetRoute("www.pending.example")
	if err != nil || tr.String() != "direct" {
		t.Fatalf("after refresh = %v %v", tr, err)
	}
	_ = tr.Close()
}

func TestMalformedDownloadDoesNotReplaceCache(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "cache.txt")
	good := []byte("good.example\n")
	if err := os.WriteFile(cache, good, 0o644); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not-a-cidr\n"))
	}))
	defer srv.Close()
	prev := newRuleSetClient
	newRuleSetClient = func(RuleSetSpec) (*http.Client, error) {
		client := srv.Client()
		client.Timeout = 5 * time.Second
		return client, nil
	}
	defer func() { newRuleSetClient = prev }()
	_, err := loadRuleSet(context.Background(), RuleSetSpec{
		Name: "cidrs", Format: "text", Type: "cidr",
		URL: srv.URL + "/list", CachePath: cache, DownloadOutbound: "direct",
	})
	if err == nil {
		t.Fatal("malformed cidr was accepted")
	}
	got, err := os.ReadFile(cache)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(good) {
		t.Fatalf("cache = %q, last good copy was replaced", got)
	}
}

func TestRuleSetSHA256MustBeHex(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domains.txt")
	if err := os.WriteFile(path, []byte("example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := LoadRuleSets(context.Background(), []RuleSetSpec{{
		Name: "web", Format: "text", Type: "domain", Path: path,
		SHA256: strings.Repeat("z", 64),
	}})
	if err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("sha error = %v", err)
	}
}
