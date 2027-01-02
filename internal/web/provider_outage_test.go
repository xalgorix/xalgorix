package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

// hangingProvider is a model provider that takes requests and never answers.
func hangingProvider(t *testing.T) (cfg *config.Config, asked <-chan struct{}) {
	t.Helper()
	requests := make(chan struct{}, 64)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		requests <- struct{}{}
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	return &config.Config{
		LLM: "custom/test-model", APIBase: srv.URL + "/v1", APIKey: "test-key",
		LLMTimeoutSeconds: 1, MaxRateLimitWaitSec: 1,
	}, requests
}

// A scan whose provider is down pauses and keeps its queue, and a resume goes
// on with it. It used to end for good.
func TestProviderOutageLeavesAResumableScan(t *testing.T) {
	cfg, asked := hangingProvider(t)
	s := newTestServer(t, cfg)
	rr := httptest.NewRecorder()
	s.handleScan(rr, httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(`{"targets":["outage.invalid"],"scan_mode":"quick"}`)))
	var ack struct {
		ID string `json:"instance_id"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &ack); err != nil || rr.Code != http.StatusOK || ack.ID == "" {
		t.Fatalf("start scan: code=%d body=%s err=%v", rr.Code, rr.Body.String(), err)
	}
	for _, when := range []string{"first run", "after a resume"} {
		select {
		case <-asked:
		case <-time.After(60 * time.Second):
			t.Fatalf("%s: the scan sent no model request", when)
		}
		waitForRunExit(t, s, ack.ID)
		if status, reason := s.instanceRunStatus(ack.ID); status != "paused" || reason != "provider_overloaded" {
			t.Fatalf("%s: the scan is %q (%s), want paused", when, status, reason)
		}
		if !hasQueueState(s, ack.ID) {
			t.Fatalf("%s: the queue needed to resume is gone", when)
		}
		if when == "first run" {
			if rr := postInstanceAction(t, s, ack.ID, "resume", false); rr.Code != http.StatusOK {
				t.Fatalf("resume: code=%d body=%s", rr.Code, rr.Body.String())
			}
		}
	}
}

// A host whose scan hit an outage is not done: the wildcard scan pauses on it.
func TestProviderOutageKeepsTheWildcardHost(t *testing.T) {
	cfg, _ := hangingProvider(t)
	s := newTestServer(t, cfg)
	s.hostAnswers = func(context.Context, string) bool { return true }
	inst := &ScanInstance{ID: "550e8400-e29b-41d4-a716-446655442001", ScanMode: "wildcard", Status: "running"}
	s.instances[inst.ID] = inst
	dir := s.makeScanDir("example.invalid")
	s.saveScanRecordTo(&ScanRecord{
		ID: "wildcard-outage-parent", InstanceID: inst.ID, Target: "example.invalid", ScanMode: "wildcard", Status: "running",
		SubScans: []SubScanSummary{{ID: "done", Target: "a.example.invalid", Status: "finished", Completion: "full"}, {Target: "b.example.invalid", Status: "pending"}, {Target: "c.example.invalid", Status: "pending"}},
	}, dir)
	s.runWildcardTarget(context.Background(), cfg, ScanRequest{
		InstanceID: inst.ID, ScanMode: "wildcard", IsResume: true, ResumeScanDir: dir, ResumeDiscoveryDone: true,
		ResumeSubdomains: []string{"a.example.invalid", "b.example.invalid", "c.example.invalid"}, ResumeSubIndex: 1,
	}, "example.invalid", 0, 1)

	if status, reason := s.instanceRunStatus(inst.ID); status != "paused" || reason != "provider_overloaded" {
		t.Fatalf("the scan is %q (%s), want paused", status, reason)
	}
	entry, err := s.loadQueueStateEntry(s.queueStatePathForInstance(inst.ID))
	if err != nil || entry.state == nil || entry.state.WildcardSubIndex != 1 {
		t.Fatalf("the saved queue is not on the host that hit the outage: %+v, %v", entry.state, err)
	}
	parent, ok := loadScanRecordFromDir(dir)
	if !ok || parent.Status != "paused" {
		t.Fatalf("parent record: %+v", parent)
	}
	for _, child := range parent.SubScans[1:] {
		if child.Status == "finished" || child.Status == "failed" {
			t.Errorf("%s counts as scanned: %+v", child.Target, child)
		}
	}
}
