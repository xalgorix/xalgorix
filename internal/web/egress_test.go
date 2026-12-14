package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/proxy"
)

func TestHandleEgress_ReturnsReport(t *testing.T) {
	orig := egressStatusFunc
	t.Cleanup(func() { egressStatusFunc = orig })
	var gotMaxAge time.Duration
	egressStatusFunc = func(_ context.Context, _ string, maxAge time.Duration) proxy.EgressReport {
		gotMaxAge = maxAge
		return proxy.EgressReport{Mode: proxy.EgressModeProxy, IPs: []proxy.EgressIP{
			{IP: "203.0.113.10", Active: true},
			{IP: "198.51.100.20"},
		}}
	}

	rr := httptest.NewRecorder()
	(&Server{}).handleEgress(rr, httptest.NewRequest(http.MethodGet, "/api/egress", nil))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if gotMaxAge != egressReportMaxAge {
		t.Errorf("maxAge = %v, want %v", gotMaxAge, egressReportMaxAge)
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	var rep proxy.EgressReport
	if err := json.Unmarshal(rr.Body.Bytes(), &rep); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rep.Mode != proxy.EgressModeProxy || len(rep.IPs) != 2 || !rep.IPs[0].Active || rep.IPs[0].IP != "203.0.113.10" {
		t.Errorf("report = %+v", rep)
	}
}

func TestHandleEgress_RejectsNonGET(t *testing.T) {
	rr := httptest.NewRecorder()
	(&Server{}).handleEgress(rr, httptest.NewRequest(http.MethodPost, "/api/egress", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rr.Code)
	}
}

func TestEgressRoute_RegisteredAndOpenToMachineTokens(t *testing.T) {
	if !slices.Contains(dashboardRoutes, "/api/egress") {
		t.Error("/api/egress missing from dashboardRoutes")
	}
	if !isMachineAPIPath("/api/egress") || !machineTokenPathAllowed("/api/egress") {
		t.Error("machine API tokens must be able to read /api/egress")
	}
}
