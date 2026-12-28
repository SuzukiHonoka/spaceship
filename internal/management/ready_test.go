package management

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/SuzukiHonoka/spaceship/v2/api"
)

type readyTestController struct {
	*fakeController
	readyRes      api.ReadinessResult
	gotOutbound   string
}

func (c *readyTestController) CheckReady(_ context.Context, outbound string) api.ReadinessResult {
	c.gotOutbound = outbound
	return c.readyRes
}

func TestReadyEndpointStatusesAndAuth(t *testing.T) {
	// Default detached launcher is not ready -> 503.
	hDetached := newHandler(Options{Token: "secret"}, nil)
	rec := do(t, hDetached, http.MethodGet, "/api/ready", "", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /api/ready (not ready) status = %d, want 503 (%s)", rec.Code, rec.Body.String())
	}
	var notReady api.ReadinessResult
	if err := json.Unmarshal(rec.Body.Bytes(), &notReady); err != nil {
		t.Fatalf("unmarshal not ready body: %v", err)
	}
	if notReady.Ready || notReady.Status != "not_ready" || notReady.Error == "" {
		t.Fatalf("unexpected not_ready payload: %+v", notReady)
	}

	// Ready controller -> 200 without needing bearer token (read-only endpoint).
	ctrl := &readyTestController{
		fakeController: newFake(),
		readyRes: api.ReadinessResult{
			Status:    "ready",
			Ready:     true,
			Outbound:  "tokyo",
			LatencyMs: 12.5,
		},
	}
	h := newHandler(Options{Token: "secret", Controller: ctrl}, nil)
	rec = do(t, h, http.MethodGet, "/api/ready?outbound=tokyo", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/ready (ready) status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if ctrl.gotOutbound != "tokyo" {
		t.Fatalf("CheckReady outbound = %q, want tokyo", ctrl.gotOutbound)
	}
	var ready api.ReadinessResult
	if err := json.Unmarshal(rec.Body.Bytes(), &ready); err != nil {
		t.Fatalf("unmarshal ready body: %v", err)
	}
	if !ready.Ready || ready.Status != "ready" || ready.Outbound != "tokyo" || ready.LatencyMs != 12.5 {
		t.Fatalf("unexpected ready payload: %+v", ready)
	}

	// Failing tunnel probe -> 503.
	ctrl.readyRes = api.ReadinessResult{
		Status:   "not_ready",
		Ready:    false,
		Outbound: "proxy",
		Error:    "rpc error: code = Unavailable",
	}
	rec = do(t, h, http.MethodGet, "/api/ready", "", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /api/ready (tunnel down) status = %d, want 503 (%s)", rec.Code, rec.Body.String())
	}

	// Non-GET rejected.
	rec = do(t, h, http.MethodPost, "/api/ready", "", map[string]string{"Authorization": "Bearer secret"})
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/ready status = %d, want 405", rec.Code)
	}
}
