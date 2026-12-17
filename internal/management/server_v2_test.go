package management

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/api"
	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

// fakeController wraps a real launcher and overrides the calls whose real
// effect needs a running client.
type fakeController struct {
	*api.Launcher
	flushes   atomic.Int32
	reloadErr error
	reloaded  atomic.Int32
}

func (f *fakeController) FlushDNS() api.DNSFlushResult {
	f.flushes.Add(1)
	return api.DNSFlushResult{SplitCaches: 2, FakeIPPools: 1}
}

func (f *fakeController) ReloadRoutes(context.Context) (int, error) {
	f.reloaded.Add(1)
	if f.reloadErr != nil {
		return 0, f.reloadErr
	}
	return 3, nil
}

func (f *fakeController) ProbeOutbounds(context.Context) []api.OutboundProbe {
	return []api.OutboundProbe{{Tag: "proxy", OK: true, LatencyMs: 1.5}}
}

func newFake() *fakeController { return &fakeController{Launcher: api.NewLauncher()} }

func withTracker(t *testing.T, tr *transport.Tracker) *transport.Tracker {
	t.Helper()
	prev := transport.SetTracker(tr)
	t.Cleanup(func() { transport.SetTracker(prev) })
	return tr
}

// do sends a request through the full handler from a loopback peer.
func do(t *testing.T, h http.Handler, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	req.RemoteAddr = "127.0.0.1:5000"
	req.Host = "127.0.0.1:19999"
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestMutationGuard(t *testing.T) {
	ctrl := newFake()
	h := newHandler(Options{Token: "s3cret", Controller: ctrl}, nil)
	cases := []struct {
		name string
		hdr  map[string]string
		want int
	}{
		{"no token", nil, http.StatusUnauthorized},
		{"wrong token", map[string]string{"Authorization": "Bearer nope"}, http.StatusUnauthorized},
		{"wrong scheme", map[string]string{"Authorization": "Basic s3cret"}, http.StatusUnauthorized},
		{"token", map[string]string{"Authorization": "Bearer s3cret"}, http.StatusOK},
		{"token lower-case scheme", map[string]string{"Authorization": "bearer s3cret"}, http.StatusOK},
		{"cross origin", map[string]string{"Authorization": "Bearer s3cret", "Origin": "https://evil.example"}, http.StatusForbidden},
		{"null origin", map[string]string{"Authorization": "Bearer s3cret", "Origin": "null"}, http.StatusForbidden},
		{"cross-site fetch", map[string]string{"Authorization": "Bearer s3cret", "Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"same-site fetch", map[string]string{"Authorization": "Bearer s3cret", "Sec-Fetch-Site": "same-site"}, http.StatusForbidden},
		{"same origin", map[string]string{"Authorization": "Bearer s3cret", "Origin": "http://127.0.0.1:19999", "Sec-Fetch-Site": "same-origin"}, http.StatusOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := do(t, h, http.MethodPost, "/api/dns/flush", "", c.hdr)
			if rec.Code != c.want {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, c.want, rec.Body.String())
			}
			if c.want == http.StatusUnauthorized && !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer") {
				t.Fatal("401 without a Bearer challenge")
			}
		})
	}
	// Reads do not need the token.
	if rec := do(t, h, http.MethodGet, "/api/mode", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/mode = %d", rec.Code)
	}
	// Every mutating method is guarded, including on v1 routes.
	for _, m := range []string{http.MethodPut, http.MethodDelete, http.MethodPatch} {
		if rec := do(t, h, m, "/api/mode", "", nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s without token = %d", m, rec.Code)
		}
	}
	if rec := do(t, h, http.MethodPost, "/api/routes/test", `{"target":"x"}`, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("v1 POST without token = %d", rec.Code)
	}
	// Non-loopback peers are refused before anything else.
	req := httptest.NewRequest(http.MethodGet, "/api/connections", nil)
	req.RemoteAddr = "10.0.0.2:1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("remote peer = %d", rec.Code)
	}
	if ctrl.flushes.Load() != 3 {
		t.Fatalf("flushes = %d, want 3", ctrl.flushes.Load())
	}
}

func TestNoTokenKeepsV1Compatible(t *testing.T) {
	h := newHandler(Options{}, nil)
	rec := do(t, h, http.MethodPost, "/api/routes/test", `{"target":"example.com"}`, nil)
	if rec.Code != http.StatusOK && rec.Code != http.StatusNotFound {
		t.Fatalf("route test without token = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, http.MethodPost, "/api/routes/test", `{"target":"example.com"}`, map[string]string{"Sec-Fetch-Site": "cross-site"}); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site route test = %d", rec.Code)
	}
	if rec := do(t, h, http.MethodGet, "/api/stats", "", nil); rec.Code != http.StatusOK || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("stats = %d headers %v", rec.Code, rec.Header())
	}
	if rec := do(t, h, http.MethodPost, "/api/stats", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST stats = %d", rec.Code)
	}
	if rec := do(t, h, http.MethodPost, "/api/connections", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST connections = %d", rec.Code)
	}
}

func TestConnectionsEndpoints(t *testing.T) {
	h := newHandler(Options{Controller: newFake()}, nil)

	withTracker(t, nil)
	rec := do(t, h, http.MethodGet, "/api/connections", "", nil)
	var snap transport.FlowSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil || rec.Code != http.StatusOK || snap.Enabled {
		t.Fatalf("disabled list = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, http.MethodDelete, "/api/connections/1", "", nil); rec.Code != http.StatusConflict {
		t.Fatalf("delete with tracking off = %d", rec.Code)
	}

	tr := withTracker(t, transport.NewTracker(16, 16))
	ctxA, a := transport.StartFlow(context.Background(), transport.FlowMeta{Inbound: "socks5", Network: "tcp", Target: "a.example:443"}, nil)
	a.SetRoute("proxy", "default")
	_, b := transport.StartFlow(context.Background(), transport.FlowMeta{Inbound: "tun", Network: "udp", Target: "8.8.8.8:53"}, nil)
	b.SetRoute("direct", "cidr:8.8.8.0/24")
	_, c := transport.StartFlow(context.Background(), transport.FlowMeta{Inbound: "http", Network: "tcp", Target: "c.example:80"}, nil)
	c.Finish()
	defer b.Finish()

	get := func(q string) transport.FlowSnapshot {
		t.Helper()
		rec := do(t, h, http.MethodGet, "/api/connections"+q, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", q, rec.Code, rec.Body.String())
		}
		var s transport.FlowSnapshot
		if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := get(""); !s.Enabled || len(s.Active) != 2 || len(s.Closed) != 1 || s.ActiveCount != 2 {
		t.Fatalf("all = %+v", s)
	}
	if s := get("?egress=direct"); len(s.Active) != 1 || s.Active[0].ID != b.ID() {
		t.Fatalf("egress filter = %+v", s.Active)
	}
	if s := get("?host=a.example&state=active"); len(s.Active) != 1 || s.Active[0].ID != a.ID() || len(s.Closed) != 0 {
		t.Fatalf("host filter = %+v", s)
	}
	if s := get("?state=closed"); len(s.Active) != 0 || len(s.Closed) != 1 || s.Closed[0].ID != c.ID() {
		t.Fatalf("closed = %+v", s)
	}
	if s := get("?limit=1"); len(s.Active) != 1 {
		t.Fatalf("limit = %+v", s.Active)
	}
	for _, q := range []string{"?state=bogus", "?limit=-1", "?limit=x"} {
		if rec := do(t, h, http.MethodGet, "/api/connections"+q, "", nil); rec.Code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d", q, rec.Code)
		}
	}

	if rec := do(t, h, http.MethodDelete, "/api/connections/abc", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad id = %d", rec.Code)
	}
	if rec := do(t, h, http.MethodDelete, fmt.Sprintf("/api/connections/%d", c.ID()), "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("closed id = %d", rec.Code)
	}
	if rec := do(t, h, http.MethodDelete, fmt.Sprintf("/api/connections/%d", a.ID()), "", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body.String())
	}
	select {
	case <-ctxA.Done():
	case <-time.After(time.Second):
		t.Fatal("DELETE did not cancel the proxy context")
	}
	a.Finish()
	if tr.ActiveCount() != 1 {
		t.Fatalf("active = %d", tr.ActiveCount())
	}
}

func TestModeEndpoints(t *testing.T) {
	t.Cleanup(func() { router.SetOutboundMode(router.ModeRule) })
	h := newHandler(Options{Controller: newFake()}, nil)
	rec := do(t, h, http.MethodPut, "/api/mode", `{"mode":"global"}`, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"global"`) || router.OutboundMode() != router.ModeGlobal {
		t.Fatalf("PUT mode = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, http.MethodGet, "/api/mode", "", nil); !strings.Contains(rec.Body.String(), `"global"`) {
		t.Fatalf("GET mode = %s", rec.Body.String())
	}
	for _, body := range []string{`{"mode":"proxy"}`, `{"mode":"rule","x":1}`, `not json`, ""} {
		if rec := do(t, h, http.MethodPut, "/api/mode", body, nil); rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT %q = %d", body, rec.Code)
		}
	}
	if router.OutboundMode() != router.ModeGlobal {
		t.Fatal("rejected PUT changed the mode")
	}
}

func TestDNSRoutesOutboundsEndpoints(t *testing.T) {
	ctrl := newFake()
	h := newHandler(Options{Controller: ctrl}, nil)
	rec := do(t, h, http.MethodPost, "/api/dns/flush", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"split_caches":2`) || ctrl.flushes.Load() != 1 {
		t.Fatalf("flush = %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, http.MethodPost, "/api/routes/reload", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"reloaded":3`) {
		t.Fatalf("reload = %d %s", rec.Code, rec.Body.String())
	}
	ctrl.reloadErr = router.ErrRuleSetsChanged
	if rec := do(t, h, http.MethodPost, "/api/routes/reload", "", nil); rec.Code != http.StatusConflict {
		t.Fatalf("reload conflict = %d", rec.Code)
	}
	ctrl.reloadErr = errors.New("download failed")
	if rec := do(t, h, http.MethodPost, "/api/routes/reload", "", nil); rec.Code != http.StatusBadGateway {
		t.Fatalf("reload failure = %d", rec.Code)
	}

	router.SetOutboundGroups([]router.GroupSpec{{Tag: "pick", Kind: "selector", Members: []string{"a", "b"}}})
	t.Cleanup(func() { router.SetOutboundGroups(nil) })
	rec = do(t, h, http.MethodGet, "/api/outbounds", "", nil)
	var out OutboundsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Groups) != 1 || out.Groups[0].Active != "a" || out.Pools == nil {
		t.Fatalf("outbounds = %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, http.MethodPut, "/api/outbounds/pick", `{"member":"b"}`, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"active":"b"`) {
		t.Fatalf("select = %d %s", rec.Code, rec.Body.String())
	}
	if active, _ := router.GroupActive("pick"); active != "b" {
		t.Fatalf("active = %s", active)
	}
	if rec := do(t, h, http.MethodPut, "/api/outbounds/pick", `{"member":"zzz"}`, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown member = %d", rec.Code)
	}
	if rec := do(t, h, http.MethodPut, "/api/outbounds/nope", `{"member":"a"}`, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown group = %d", rec.Code)
	}
	if rec := do(t, h, http.MethodPut, "/api/outbounds/pick", `{}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty member = %d", rec.Code)
	}
	rec = do(t, h, http.MethodPost, "/api/outbounds/probe", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"tag":"proxy"`) {
		t.Fatalf("probe = %d %s", rec.Code, rec.Body.String())
	}
}

// sseClient reads events from a live management server.
type sseClient struct {
	resp *http.Response
	br   *bufio.Reader
}

func openEvents(t *testing.T, base string) *sseClient {
	t.Helper()
	resp, err := http.Get(base + "/api/events")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		_ = resp.Body.Close()
		t.Fatalf("events = %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	return &sseClient{resp: resp, br: bufio.NewReader(resp.Body)}
}

// next returns the next event of the given name, skipping others.
func (c *sseClient) next(t *testing.T, name string, timeout time.Duration) string {
	t.Helper()
	deadline := time.After(timeout)
	type ev struct{ name, data string }
	ch := make(chan ev, 1)
	errc := make(chan error, 1)
	go func() {
		var cur ev
		for {
			line, err := c.br.ReadString('\n')
			if err != nil {
				errc <- err
				return
			}
			line = strings.TrimRight(line, "\n")
			switch {
			case strings.HasPrefix(line, "event: "):
				cur.name = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				cur.data = strings.TrimPrefix(line, "data: ")
			case line == "":
				if cur.name == name {
					ch <- cur
					return
				}
				cur = ev{}
			}
		}
	}()
	select {
	case e := <-ch:
		return e.data
	case err := <-errc:
		t.Fatalf("event stream ended: %v", err)
	case <-deadline:
		t.Fatalf("no %q event within %v", name, timeout)
	}
	return ""
}

func startServer(t *testing.T, opts Options) (base string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveWithOptions(ctx, ln, opts) }()
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("server did not stop with an open event stream")
		}
	}
	t.Cleanup(stop)
	return "http://" + ln.Addr().String(), stop
}

func TestEventsStreamStatsAndActivity(t *testing.T) {
	tr := withTracker(t, transport.NewTracker(16, 16))
	before := runtime.NumGoroutine()
	base, stop := startServer(t, Options{Controller: newFake()})
	c := openEvents(t, base)

	var st StatsEvent
	if err := json.Unmarshal([]byte(c.next(t, "stats", 2*time.Second)), &st); err != nil || st.Mode == "" || st.ActiveFlows == nil {
		t.Fatalf("stats event = %+v %v", st, err)
	}

	_, f := tr.Start(context.Background(), transport.FlowMeta{Inbound: "socks5", Network: "tcp", Target: "sse.example:443"}, nil)
	var act ActivityEvent
	if err := json.Unmarshal([]byte(c.next(t, "activity", 2*time.Second)), &act); err != nil {
		t.Fatal(err)
	}
	if len(act.Opened) != 1 || act.Opened[0].ID != f.ID() || act.ActiveCount != 1 {
		t.Fatalf("opened event = %+v", act)
	}
	f.Finish()
	act = ActivityEvent{}
	if err := json.Unmarshal([]byte(c.next(t, "activity", 2*time.Second)), &act); err != nil {
		t.Fatal(err)
	}
	if len(act.Closed) != 1 || act.Closed[0].ID != f.ID() || act.Closed[0].EndTime == nil {
		t.Fatalf("closed event = %+v", act)
	}
	_ = c.resp.Body.Close()
	stop()
	waitGoroutines(t, before)
}

func TestEventsClientDisconnectReleasesSlot(t *testing.T) {
	withTracker(t, nil)
	base, _ := startServer(t, Options{})
	var clients []*sseClient
	for range maxEventStreams {
		clients = append(clients, openEvents(t, base))
	}
	resp, err := http.Get(base + "/api/events")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("stream over the cap = %d", resp.StatusCode)
	}
	// Dropping one client frees its slot once the server notices.
	_ = clients[0].resp.Body.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get(base + "/api/events")
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode == http.StatusOK {
			clients[0] = &sseClient{resp: resp, br: bufio.NewReader(resp.Body)}
			break
		}
		_ = resp.Body.Close()
		if time.Now().After(deadline) {
			t.Fatal("disconnected client kept its slot")
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, c := range clients {
		_ = c.resp.Body.Close()
	}
}

func TestEventsEndOnShutdown(t *testing.T) {
	withTracker(t, nil)
	base, stop := startServer(t, Options{})
	c := openEvents(t, base)
	defer func() { _ = c.resp.Body.Close() }()
	c.next(t, "stats", 2*time.Second)
	start := time.Now()
	stop()
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("shutdown took %v with an open stream", d)
	}
}

// waitGoroutines fails if the goroutine count does not return to its
// baseline, allowing for runtime and HTTP keep-alive stragglers to exit.
func waitGoroutines(t *testing.T, baseline int) {
	t.Helper()
	http.DefaultClient.CloseIdleConnections()
	deadline := time.Now().Add(5 * time.Second)
	for {
		n := runtime.NumGoroutine()
		if n <= baseline+1 {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<16)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("goroutines = %d, baseline %d\n%s", n, baseline, buf)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestEventsStreamOutlivesReadTimeout(t *testing.T) {
	withTracker(t, nil)
	old := readTimeout
	readTimeout = 300 * time.Millisecond
	t.Cleanup(func() { readTimeout = old })
	base, _ := startServer(t, Options{})
	c := openEvents(t, base)
	defer func() { _ = c.resp.Body.Close() }()
	c.next(t, "stats", 2*time.Second)
	// Several stats ticks after the read timeout has passed.
	for range 3 {
		c.next(t, "stats", 2*time.Second)
	}
}
