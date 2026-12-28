package router

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

const (
	defaultRuleSetBytes int64 = 16 << 20
	maxRuleSetBytes     int64 = 64 << 20
	maxRuleSetEntries         = 500_000
	maxRuleSetRegex           = 10_000
	maxRegexPattern           = 1024
	minRuleSetInterval        = 60 * time.Second
	maxRuleSetInterval        = 7 * 24 * time.Hour
	maxRuleSets               = 128
	// cachedRuleSetRetry paces download attempts while a set is still served
	// from its cache file.
	cachedRuleSetRetry = 5 * time.Minute
)

// RuleSetSpec is one named source of match entries. Format is "text" or
// "bundle". A text set has one type. A bundle file holds exact, domain,
// cidr, and regex arrays.
type RuleSetSpec struct {
	Name             string
	Format           string
	Type             string
	Path             string
	URL              string
	DownloadOutbound string
	SHA256           string
	UpdateInterval   time.Duration
	CachePath        string
	MaxBytes         int64
}

type ruleCatalog struct {
	sets map[string]*compiledRuleSet
}

type compiledRuleSet struct {
	spec    RuleSetSpec
	text    []string
	bundle  bundleFile
	format  string
	typ     Type
	fetched time.Time
	// pending is a tunnel download that could not run because its pool was
	// not initialized yet. RefreshRuleSets tries it again once the pool exists.
	pending bool
	// cached is content read from cache_path because the download did not run
	// or failed. Its age is unknown, so RefreshRuleSets keeps trying the
	// origin, whatever the update interval.
	cached bool
}

// due reports whether a refresh should fetch the set now.
func (s *compiledRuleSet) due(now time.Time) bool {
	if s == nil || s.spec.URL == "" {
		return false
	}
	if s.pending {
		// Interval 0 still retries it once the outbound pool exists.
		return true
	}
	age := now.Sub(s.fetched)
	if s.cached && age >= cachedRuleSetRetry {
		return true
	}
	return s.spec.UpdateInterval > 0 && age >= s.spec.UpdateInterval
}

type bundleFile struct {
	Exact  []string `json:"exact"`
	Domain []string `json:"domain"`
	CIDR   []string `json:"cidr"`
	Regex  []string `json:"regex"`
}

var (
	catalog          atomic.Pointer[ruleCatalog]
	newRuleSetClient = defaultRuleSetClient
)

// LoadRuleSets replaces the process catalog. It does not publish routes.
// A failed load leaves the previous catalog in place.
func LoadRuleSets(ctx context.Context, specs []RuleSetSpec) error {
	cat, err := buildCatalog(ctx, specs)
	if err != nil {
		return err
	}
	routesMu.Lock()
	catalog.Store(cat)
	routesMu.Unlock()
	return nil
}

// CatalogSnapshot is the installed catalog, for rollback when route
// installation fails after a successful load.
func CatalogSnapshot() *ruleCatalog {
	return catalog.Load()
}

// RestoreCatalog puts a previous snapshot back.
func RestoreCatalog(c *ruleCatalog) {
	routesMu.Lock()
	catalog.Store(c)
	routesMu.Unlock()
}

// RefreshRuleSets downloads rule sets whose interval has elapsed and
// recompiles the current route program. A failed download keeps the previous
// compiled set. An error from recompilation restores the previous catalog.
func RefreshRuleSets(ctx context.Context) error {
	return refreshRuleSets(ctx, func(set *compiledRuleSet, now time.Time) bool { return set.due(now) })
}

// LoadPendingRuleSets downloads only the sets that have no content yet. Startup
// calls it once the outbound pools exist and waits for it; a set served from
// its cache file is left to RunRuleSetRefresh, so an unreachable server does
// not delay a client that has a usable copy.
func LoadPendingRuleSets(ctx context.Context) error {
	return refreshRuleSets(ctx, func(set *compiledRuleSet, _ time.Time) bool { return set != nil && set.pending })
}

func refreshRuleSets(ctx context.Context, due func(*compiledRuleSet, time.Time) bool) error {
	cur := catalog.Load()
	if cur == nil || len(cur.sets) == 0 {
		return nil
	}
	next := make(map[string]*compiledRuleSet, len(cur.sets))
	for name, set := range cur.sets {
		next[name] = set
	}
	now := time.Now()
	changed, checked := false, false
	var joined error
	for name, set := range cur.sets {
		if !due(set, now) {
			continue
		}
		loaded, err := loadRuleSet(ctx, set.spec)
		if err != nil {
			joined = errors.Join(joined, fmt.Errorf("rule set %q: %w", name, err))
			continue
		}
		if loaded.cached && !set.pending {
			// The origin is still unreachable. Keep the running copy, which is
			// at least as new as the cache file, and try again later.
			kept := *set
			kept.fetched, kept.cached = now, true
			next[name] = &kept
			checked = true
			continue
		}
		loaded.fetched = now
		next[name] = loaded
		changed = true
	}
	if !changed && !checked {
		return joined
	}
	routesMu.Lock()
	defer routesMu.Unlock()
	if catalog.Load() != cur {
		return joined
	}
	catalog.Store(&ruleCatalog{sets: next})
	if routeProgram == nil || !changed {
		return joined
	}
	prepared, err := prepareRoutes(routeProgram)
	if err != nil {
		catalog.Store(cur)
		return err
	}
	publishLocked(prepared)
	return joined
}

// ErrRuleSetsChanged reports that the catalog was replaced while a reload was
// reading, so the reload result was discarded.
var ErrRuleSetsChanged = errors.New("rule sets changed during reload")

// ReloadRuleSets re-reads every rule set now, local files and downloads
// alike, regardless of update_interval, and swaps the whole catalog at once.
// Any failure keeps the previous catalog and routes. It returns the number of
// sets reloaded.
func ReloadRuleSets(ctx context.Context) (int, error) {
	cur := catalog.Load()
	if cur == nil || len(cur.sets) == 0 {
		return 0, nil
	}
	next := make(map[string]*compiledRuleSet, len(cur.sets))
	now := time.Now()
	for name, set := range cur.sets {
		if set == nil {
			continue
		}
		loaded, err := loadRuleSet(ctx, set.spec)
		if err != nil {
			return 0, fmt.Errorf("rule set %q: %w", name, err)
		}
		if loaded.pending {
			return 0, fmt.Errorf("rule set %q: download outbound is not ready", name)
		}
		loaded.fetched = now
		next[name] = loaded
	}
	routesMu.Lock()
	defer routesMu.Unlock()
	if catalog.Load() != cur {
		return 0, ErrRuleSetsChanged
	}
	catalog.Store(&ruleCatalog{sets: next})
	if routeProgram == nil {
		return len(next), nil
	}
	prepared, err := prepareRoutes(routeProgram)
	if err != nil {
		catalog.Store(cur)
		return 0, err
	}
	publishLocked(prepared)
	return len(next), nil
}

// RunRuleSetRefresh reloads remote rule sets until ctx is canceled.
func RunRuleSetRefresh(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = RefreshRuleSets(ctx)
		}
	}
}

func buildCatalog(ctx context.Context, specs []RuleSetSpec) (*ruleCatalog, error) {
	if len(specs) > maxRuleSets {
		return nil, fmt.Errorf("rule sets exceed %d", maxRuleSets)
	}
	sets := make(map[string]*compiledRuleSet, len(specs))
	for _, spec := range specs {
		if _, ok := sets[spec.Name]; ok {
			return nil, fmt.Errorf("rule set %q is duplicated", spec.Name)
		}
		loaded, err := loadRuleSet(ctx, spec)
		if err != nil {
			return nil, fmt.Errorf("rule set %q: %w", spec.Name, err)
		}
		if !loaded.cached {
			// A cached copy keeps the zero time, so the first refresh fetches it.
			loaded.fetched = time.Now()
		}
		sets[spec.Name] = loaded
	}
	return &ruleCatalog{sets: sets}, nil
}

func loadRuleSet(ctx context.Context, spec RuleSetSpec) (*compiledRuleSet, error) {
	if err := validateRuleSetSpec(spec); err != nil {
		return nil, err
	}
	raw, fromCache, err := readRuleSetBytes(ctx, spec)
	if errors.Is(err, errRuleSetOutboundNotReady) {
		// Apply runs before the tunnel pool exists. Keep a placeholder and
		// let the post-init refresh download it. A cache hit does not reach
		// here.
		return &compiledRuleSet{
			spec:    spec,
			format:  ruleSetFormat(spec),
			typ:     Type(spec.Type),
			pending: true,
		}, nil
	}
	if err != nil {
		return nil, err
	}
	if spec.SHA256 != "" {
		if err := checkSHA256(raw, spec.SHA256); err != nil {
			return nil, err
		}
	}
	parsed, err := parseRuleSet(spec, raw)
	if err != nil {
		return nil, err
	}
	if err := validateRuleEntries(parsed); err != nil {
		return nil, err
	}
	// Only a set that parsed is allowed to replace the cache file.
	if spec.URL != "" && spec.CachePath != "" && !fromCache {
		if err := writeAtomic(spec.CachePath, raw); err != nil {
			return nil, err
		}
	}
	parsed.cached = fromCache
	return parsed, nil
}

func ruleSetFormat(spec RuleSetSpec) string {
	if spec.Format == "" {
		return "text"
	}
	return spec.Format
}

func validateRuleSetSpec(spec RuleSetSpec) error {
	if spec.Name == "" || strings.ContainsAny(spec.Name, " \t\r\n") {
		return fmt.Errorf("name is empty or contains whitespace")
	}
	format := spec.Format
	if format == "" {
		format = "text"
	}
	switch format {
	case "text", "bundle":
	default:
		return fmt.Errorf("format %q must be text or bundle", format)
	}
	if format == "text" {
		switch Type(spec.Type) {
		case TypeExact, TypeDomain, TypeCIDR, TypeRegex:
		default:
			return fmt.Errorf("type %q must be exact, domain, cidr, or regex", spec.Type)
		}
	}
	if spec.Path == "" && spec.URL == "" {
		return fmt.Errorf("path or url is required")
	}
	if spec.URL != "" {
		u, err := url.Parse(spec.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("url must be https")
		}
	}
	if spec.MaxBytes < 0 || spec.MaxBytes > maxRuleSetBytes {
		return fmt.Errorf("max_bytes is out of range")
	}
	if spec.UpdateInterval != 0 && (spec.UpdateInterval < minRuleSetInterval || spec.UpdateInterval > maxRuleSetInterval) {
		return fmt.Errorf("update interval must be between %s and %s", minRuleSetInterval, maxRuleSetInterval)
	}
	if spec.SHA256 != "" {
		decoded, err := hex.DecodeString(strings.TrimSpace(spec.SHA256))
		if err != nil || len(decoded) != sha256.Size {
			return fmt.Errorf("sha256 must be 64 hex characters")
		}
	}
	return nil
}

func ruleSetLimit(spec RuleSetSpec) int64 {
	if spec.MaxBytes == 0 {
		return defaultRuleSetBytes
	}
	return spec.MaxBytes
}

func readRuleSetBytes(ctx context.Context, spec RuleSetSpec) ([]byte, bool, error) {
	limit := ruleSetLimit(spec)
	if spec.URL != "" {
		raw, err := fetchRuleSet(ctx, spec, limit)
		if err == nil {
			return raw, false, nil
		}
		if spec.CachePath != "" {
			cached, cerr := readLimitedFile(spec.CachePath, limit)
			if cerr == nil {
				return cached, true, nil
			}
		}
		return nil, false, err
	}
	raw, err := readLimitedFile(spec.Path, limit)
	return raw, false, err
}

func fetchRuleSet(ctx context.Context, spec RuleSetSpec, limit int64) ([]byte, error) {
	client, err := newRuleSetClient(spec)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.URL, nil)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download status %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("download exceeds %d bytes", limit)
	}
	return raw, nil
}

func defaultRuleSetClient(spec RuleSetSpec) (*http.Client, error) {
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dialRuleSet(ctx, spec.DownloadOutbound, addr)
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			if req.URL.Scheme != "https" {
				return fmt.Errorf("rule set redirect must stay on https")
			}
			return nil
		},
		Transport: &http.Transport{
			DialContext:           dial,
			ResponseHeaderTimeout: 15 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ForceAttemptHTTP2:     true,
		},
	}, nil
}

var errRuleSetOutboundNotReady = errors.New("rule set outbound is not initialized")

func dialRuleSet(ctx context.Context, outbound, addr string) (net.Conn, error) {
	if outbound == "" || outbound == string(EgressDirect) {
		return transport.NewOutboundDialer(30*time.Second).DialContext(ctx, "tcp", addr)
	}
	tr, err := Egress(outbound).GetTransport()
	if err != nil {
		if strings.Contains(err.Error(), "not initialized") {
			return nil, fmt.Errorf("%w: %w", errRuleSetOutboundNotReady, err)
		}
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = tr.Close()
		return nil, err
	}
	// The HTTP dial context is canceled when DialContext returns. The tunnel
	// has to live until the connection is closed, so Proxy gets its own
	// context. Dial cancellation is bridged only until this function returns.
	proxyCtx, proxyCancel := context.WithCancel(context.Background())
	stopBridge := context.AfterFunc(ctx, proxyCancel)
	srcR, srcW := io.Pipe()
	dstR, dstW := io.Pipe()
	go func() {
		_ = tr.Proxy(proxyCtx, addr, make(chan string, 1), dstW, srcR)
		_ = dstW.Close()
		_ = srcR.Close()
	}()
	if !stopBridge() || ctx.Err() != nil {
		proxyCancel()
		_ = srcW.Close()
		_ = dstR.Close()
		_ = tr.Close()
		return nil, context.Cause(ctx)
	}
	return &tunnelConn{r: dstR, w: srcW, closer: tr, cancel: proxyCancel}, nil
}

type tunnelConn struct {
	r      *io.PipeReader
	w      *io.PipeWriter
	closer io.Closer
	cancel context.CancelFunc
}

func (c *tunnelConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *tunnelConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *tunnelConn) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	_ = c.w.Close()
	_ = c.r.Close()
	if c.closer != nil {
		return c.closer.Close()
	}
	return nil
}
func (c *tunnelConn) LocalAddr() net.Addr              { return pipeAddr("local") }
func (c *tunnelConn) RemoteAddr() net.Addr             { return pipeAddr("remote") }
func (c *tunnelConn) SetDeadline(time.Time) error      { return nil }
func (c *tunnelConn) SetReadDeadline(time.Time) error  { return nil }
func (c *tunnelConn) SetWriteDeadline(time.Time) error { return nil }

type pipeAddr string

func (a pipeAddr) Network() string { return "tcp" }
func (a pipeAddr) String() string  { return string(a) }

func readLimitedFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 -- operator-configured rule set or cache file path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return raw, nil
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".ruleset-*")
	if err != nil {
		return err
	}
	name := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func checkSHA256(raw []byte, want string) error {
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, strings.TrimSpace(want)) {
		return fmt.Errorf("sha256 mismatch")
	}
	return nil
}

func parseRuleSet(spec RuleSetSpec, raw []byte) (*compiledRuleSet, error) {
	format := spec.Format
	if format == "" {
		format = "text"
	}
	out := &compiledRuleSet{spec: spec, format: format, typ: Type(spec.Type)}
	if format == "text" {
		lines := splitRuleLines(string(raw))
		if err := boundEntries(spec.Name, lines, Type(spec.Type)); err != nil {
			return nil, err
		}
		out.text = lines
		return out, nil
	}
	var bundle bundleFile
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	total := len(bundle.Exact) + len(bundle.Domain) + len(bundle.CIDR) + len(bundle.Regex)
	if total > maxRuleSetEntries {
		return nil, fmt.Errorf("bundle exceeds %d entries", maxRuleSetEntries)
	}
	if err := boundEntries(spec.Name, bundle.Regex, TypeRegex); err != nil {
		return nil, err
	}
	out.bundle = bundle
	return out, nil
}

func boundEntries(name string, lines []string, typ Type) error {
	if len(lines) > maxRuleSetEntries {
		return fmt.Errorf("rule set %q exceeds %d entries", name, maxRuleSetEntries)
	}
	if typ != TypeRegex {
		return nil
	}
	if len(lines) > maxRuleSetRegex {
		return fmt.Errorf("rule set %q exceeds %d regular expressions", name, maxRuleSetRegex)
	}
	for _, line := range lines {
		if len(line) > maxRegexPattern {
			return fmt.Errorf("rule set %q regular expression exceeds %d bytes", name, maxRegexPattern)
		}
	}
	return nil
}

func splitRuleLines(raw string) []string {
	var lines []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

func expandRuleSets(routes Routes) (Routes, error) {
	for _, route := range routes {
		if route != nil && route.RuleSet != "" {
			return expandRuleSetRoutes(routes)
		}
	}
	return routes, nil
}

func expandRuleSetRoutes(routes Routes) (Routes, error) {
	out := make(Routes, 0, len(routes))
	for i, route := range routes {
		if route == nil || route.RuleSet == "" {
			out = append(out, route)
			continue
		}
		set := lookupRuleSet(route.RuleSet)
		if set == nil {
			return nil, fmt.Errorf("route %d rule set %q is not loaded", i, route.RuleSet)
		}
		if set.pending {
			cp := CloneRoute(route)
			if cp.MatchType == "" {
				// Exact with no entries matches nothing, so traffic stays on
				// the following rules until the download completes.
				cp.MatchType = TypeExact
				if set.typ != "" {
					cp.MatchType = set.typ
				}
			}
			out = append(out, cp)
			continue
		}
		if set.format == "text" {
			if route.MatchType == "" {
				route.MatchType = set.typ
			}
			if route.MatchType != set.typ {
				return nil, fmt.Errorf("route %d type %q does not match rule set %q type %q", i, route.MatchType, route.RuleSet, set.typ)
			}
			out = append(out, route)
			continue
		}
		if route.MatchType != "" {
			out = append(out, route)
			continue
		}
		if len(route.Sources) > 0 || route.Ext != "" {
			return nil, fmt.Errorf("route %d bundle rule set %q needs a type when src or path is set", i, route.RuleSet)
		}
		added := false
		for _, sec := range []Type{TypeExact, TypeDomain, TypeCIDR, TypeRegex} {
			if len(set.section(sec)) == 0 {
				continue
			}
			cp := CloneRoute(route)
			cp.MatchType = sec
			out = append(out, cp)
			added = true
		}
		if !added {
			return nil, fmt.Errorf("route %d rule set %q has no entries", i, route.RuleSet)
		}
	}
	return out, nil
}

func ruleSetLines(name string, typ Type) ([]string, error) {
	set := lookupRuleSet(name)
	if set == nil {
		return nil, fmt.Errorf("rule set %q is not loaded", name)
	}
	if set.pending {
		return nil, nil
	}
	if set.format == "text" {
		if typ != set.typ {
			return nil, fmt.Errorf("rule set %q type %q cannot supply %q", name, set.typ, typ)
		}
		return append([]string(nil), set.text...), nil
	}
	return append([]string(nil), set.section(typ)...), nil
}

func lookupRuleSet(name string) *compiledRuleSet {
	cat := catalog.Load()
	if cat == nil {
		return nil
	}
	return cat.sets[name]
}

// RuleSetsPending reports whether a tunnel download is still waiting for its pool.
func RuleSetsPending() bool {
	cat := catalog.Load()
	if cat == nil {
		return false
	}
	for _, set := range cat.sets {
		if set != nil && set.pending {
			return true
		}
	}
	return false
}

func validateRuleEntries(set *compiledRuleSet) error {
	if set == nil {
		return nil
	}
	if set.format == "bundle" {
		if err := validateCIDRs(set.bundle.CIDR); err != nil {
			return err
		}
		return validateRegexps(set.bundle.Regex)
	}
	switch set.typ {
	case TypeCIDR:
		return validateCIDRs(set.text)
	case TypeRegex:
		return validateRegexps(set.text)
	default:
		return nil
	}
}

func validateCIDRs(lines []string) error {
	for _, line := range lines {
		if _, err := netip.ParsePrefix(line); err != nil {
			return fmt.Errorf("cidr %q: %w", line, err)
		}
	}
	return nil
}

func validateRegexps(lines []string) error {
	for _, line := range lines {
		if _, err := regexp.Compile(line); err != nil {
			return fmt.Errorf("regex %q: %w", line, err)
		}
	}
	return nil
}

func (s *compiledRuleSet) section(typ Type) []string {
	if s == nil {
		return nil
	}
	switch typ {
	case TypeExact:
		return s.bundle.Exact
	case TypeDomain:
		return s.bundle.Domain
	case TypeCIDR:
		return s.bundle.CIDR
	case TypeRegex:
		return s.bundle.Regex
	default:
		return nil
	}
}
