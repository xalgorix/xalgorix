package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

// Regression tests for the machine-token scan boundary: a machine API token
// must not reach operator-only material through the routes it may use.

func TestAuthMiddlewareMarksMachineTokenRequests(t *testing.T) {
	cfg := apiTokenCfg("tok-a")
	var sawMachine bool
	h := authMiddleware(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawMachine = isMachineCaller(r.Context())
	}))
	w := doReq(h, http.MethodGet, "/api/scans", "Bearer tok-a")
	if w.Code != http.StatusOK {
		t.Fatalf("valid token must reach the API, got %d", w.Code)
	}
	if !sawMachine {
		t.Fatal("a request admitted on a machine API token must be marked as a machine caller")
	}
	if isMachineCaller(context.Background()) {
		t.Fatal("an unmarked context must not be a machine caller")
	}
}

func TestMachineScanContextMustBeAContextUpload(t *testing.T) {
	s := newTestServer(t, nil)
	upload := filepath.Join(s.dataDir, "context", "1700000000000_123")
	if err := os.MkdirAll(upload, 0o700); err != nil {
		t.Fatal(err)
	}
	uploadFile := filepath.Join(upload, "notes.txt")
	if err := os.WriteFile(uploadFile, []byte("context"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("operator secret note"), 0o600); err != nil {
		t.Fatal(err)
	}
	escape := filepath.Join(s.dataDir, "context", "escape")
	if err := os.Symlink(filepath.Dir(outside), escape); err != nil {
		t.Fatal(err)
	}

	refused := map[string]string{
		"host file (reported PoC)":   outside,
		"context root (all uploads)": filepath.Join(s.dataDir, "context"),
		"symlink out of the uploads": filepath.Join(escape, "secret.txt"),
		"dot-dot out of the uploads": filepath.Join(s.dataDir, "context", "..", "..", filepath.Base(filepath.Dir(outside)), "secret.txt"),
		"relative path":              "context/1700000000000_123/notes.txt",
		"missing upload":             filepath.Join(s.dataDir, "context", "nope"),
	}
	for name, p := range refused {
		req := ScanRequest{Targets: []string{"https://example.com"}, ScanContext: p, MachineOrigin: true}
		if err := s.checkScanRequestDestinations(t.Context(), req); !errors.Is(err, errMachineScanContextPath) {
			t.Errorf("%s: machine scan_context %q must be refused, got %v", name, p, err)
		}
	}

	for _, p := range []string{upload, uploadFile} {
		req := ScanRequest{Targets: []string{"https://example.com"}, ScanContext: p, MachineOrigin: true}
		if err := s.checkScanRequestDestinations(t.Context(), req); err != nil {
			t.Errorf("machine scan_context inside a context upload %q must be accepted, got %v", p, err)
		}
	}

	// Operator sessions keep full path access.
	req := ScanRequest{Targets: []string{"https://example.com"}, ScanContext: outside}
	if err := s.checkScanRequestDestinations(t.Context(), req); err != nil {
		t.Fatalf("operator scan_context must stay unrestricted, got %v", err)
	}
}

func TestMachineSourceRepoMustBeRemote(t *testing.T) {
	s := newTestServer(t, nil)
	// Source uploads stay operator-only: their names are predictable and show
	// up in code-scan events, and nothing records who uploaded them, so a
	// token must not be able to name the operator's uploaded code.
	upload := filepath.Join(s.dataDir, "sources", "1700000000000_app")
	if err := os.MkdirAll(upload, 0o700); err != nil {
		t.Fatal(err)
	}
	refused := []string{
		upload,
		"/",
		"/root",
		s.dataDir,
		"./source",
		"/srv/app.git",
		"file:///srv/app.git",
		"git@:path",
		"git@/etc:repo",
		"https://",
		"HTTPS://github.com/org/app", // the clone path matches schemes case-sensitively
		"ssh://-oProxyCommand=id/repo",
		"ssh://git@-oProxyCommand=id/repo",
		"git@-oProxyCommand=id:repo",
		// ssh remotes authenticate with the operator's SSH keys.
		"ssh://git@github.com/org/app.git",
		"git@github.com:org/app.git",
		filepath.Join(s.dataDir, "sources"),
		filepath.Join(s.dataDir, "context"),
	}
	for _, repo := range refused {
		req := ScanRequest{Targets: []string{"https://example.com"}, SourceRepo: repo, MachineOrigin: true}
		if err := s.checkScanRequestDestinations(t.Context(), req); !errors.Is(err, errMachineSourceRepoPath) {
			t.Errorf("machine source_repo %q must be refused, got %v", repo, err)
		}
	}
	accepted := []string{
		"https://github.com/org/app.git",
		"http://git.example.com/app.git",
		"https://x-access-token:tok@github.com/org/app.git",
	}
	for _, repo := range accepted {
		req := ScanRequest{Targets: []string{"https://example.com"}, SourceRepo: repo, MachineOrigin: true}
		if err := s.checkScanRequestDestinations(t.Context(), req); err != nil {
			t.Errorf("machine source_repo %q must be accepted, got %v", repo, err)
		}
	}
	for _, repo := range []string{"/srv/app", "git@github.com:org/app.git"} {
		req := ScanRequest{Targets: []string{"https://example.com"}, SourceRepo: repo}
		if err := s.checkScanRequestDestinations(t.Context(), req); err != nil {
			t.Fatalf("operator source_repo %q must stay unrestricted, got %v", repo, err)
		}
	}
}

func TestMachineScansDoNotInheritOperatorScanDefaults(t *testing.T) {
	op := &config.Config{
		LLM:                 "custom/test-model",
		TargetAuth:          "Cookie: session=operator-canary",
		TargetAuthSecondary: "Cookie: session=operator-b-canary",
		ScanContext:         "/srv/operator/context",
		SourceRepo:          "/srv/operator/source",
	}

	got := scanConfigForRun(ScanRequest{MachineOrigin: true}, op)
	if got == op {
		t.Fatal("a machine scan must get its own config copy")
	}
	if got.TargetAuth != "" || got.TargetAuthSecondary != "" || got.ScanContext != "" || got.SourceRepo != "" {
		t.Fatalf("machine scan inherited operator defaults: auth=%q authB=%q context=%q source=%q",
			got.TargetAuth, got.TargetAuthSecondary, got.ScanContext, got.SourceRepo)
	}
	if got.LLM != op.LLM {
		t.Fatalf("unrelated settings must be kept, LLM = %q", got.LLM)
	}
	if op.TargetAuth == "" || op.ScanContext == "" {
		t.Fatal("the operator config itself must not be modified")
	}

	if scanConfigForRun(ScanRequest{}, op) != op {
		t.Fatal("operator scans keep the operator config")
	}
}

func TestMachineOriginSurvivesQueueStateAndPausedResume(t *testing.T) {
	data, err := json.Marshal(QueueState{Targets: []string{"https://example.com"}, MachineOrigin: true})
	if err != nil {
		t.Fatal(err)
	}
	var state QueueState
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	if !scanRequestFromQueueState(&state, "queue.json").MachineOrigin {
		t.Fatal("a resumed machine-started queue must stay machine-origin")
	}

	// The instance's mark wins even when the queue state lacks it.
	req := ScanRequest{}
	fillResumeRequestDefaults(&req, ScanRequest{MachineOrigin: true})
	if !req.MachineOrigin {
		t.Fatal("a paused machine-started scan must resume as machine-origin")
	}

	// The wire cannot set it.
	var wire ScanRequest
	if err := json.Unmarshal([]byte(`{"targets":["https://example.com"],"MachineOrigin":true,"machine_origin":true}`), &wire); err != nil {
		t.Fatal(err)
	}
	if wire.MachineOrigin {
		t.Fatal("a scan request body must not be able to set MachineOrigin")
	}
	wire.MachineOrigin = true
	out, _ := json.Marshal(wire)
	if strings.Contains(strings.ToLower(string(out)), "machine") {
		t.Fatalf("MachineOrigin must not be part of the scan request wire format: %s", out)
	}
}

// A token re-running an instance (start/restart) must not get the operator's
// defaults back once the in-memory machine-origin mark is gone, e.g. for an
// instance rebuilt from disk after a process restart.
func TestMachineRerunOfRebuiltInstanceDropsOperatorDefaults(t *testing.T) {
	op := &config.Config{TargetAuth: "Cookie: session=operator-canary", ScanContext: "/srv/operator/context"}
	rebuilt := &ScanInstance{Targets: "https://token-chosen.example, https://second.example", Status: "finished", Name: "token scan"}

	req := rerunRequestFromInstance(rebuilt, true)
	if !req.MachineOrigin {
		t.Fatal("a re-run requested by a machine token must be machine-origin")
	}
	if got := scanConfigForRun(req, op); got.TargetAuth != "" || got.ScanContext != "" {
		t.Fatalf("token re-run inherited operator defaults: auth=%q context=%q", got.TargetAuth, got.ScanContext)
	}
	if want := []string{"https://token-chosen.example", "https://second.example"}; strings.Join(req.Targets, "|") != strings.Join(want, "|") || req.Name != "token scan" {
		t.Fatalf("stored config not carried over: targets=%q name=%q", req.Targets, req.Name)
	}

	if rerunRequestFromInstance(rebuilt, false).MachineOrigin {
		t.Fatal("an operator re-run of an unmarked instance stays operator-origin")
	}
	marked := &ScanInstance{Targets: "https://token-chosen.example", machineOrigin: true}
	if !rerunRequestFromInstance(marked, false).MachineOrigin {
		t.Fatal("a machine-started instance stays machine-origin when the operator re-runs it")
	}
}

// The mark is persisted on the scan record, so an instance rebuilt from disk
// (e.g. a token-saved scan after a restart) stays machine-origin even when the
// operator starts it.
func TestMachineOriginSurvivesRebuildFromDisk(t *testing.T) {
	s := newTestServer(t, nil)
	for id, machine := range map[string]bool{"tokensaved": true, "opsaved": false} {
		dir := filepath.Join(s.dataDir, "_saved", id)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		rec := &ScanRecord{ID: id, Name: id, Target: "https://token-chosen.example", Status: "saved", MachineOrigin: machine}
		s.saveScanRecordTo(rec, dir)
	}
	s.rebuildInstancesFromDisk()

	tok := s.instances["tokensaved"]
	if tok == nil {
		t.Fatal("token-saved scan was not rebuilt from disk")
	}
	if !rerunRequestFromInstance(tok, false).MachineOrigin {
		t.Fatal("a token-saved scan rebuilt from disk must stay machine-origin when the operator starts it")
	}
	if op := s.instances["opsaved"]; op == nil || rerunRequestFromInstance(op, false).MachineOrigin {
		t.Fatal("an operator-saved scan rebuilt from disk must stay operator-origin")
	}
	if rec := s.scanRecordFromInstance(tok); rec == nil || !rec.MachineOrigin {
		t.Fatal("records built from a machine-origin instance must keep the mark")
	}

	// Session records: a fresh run writes the mark, and a resumed run never
	// clears one that is already on disk.
	if !s.freshScanRecordForSession(&scanSession{id: "s1", machineOrigin: true}, "now").MachineOrigin {
		t.Fatal("a machine-origin session must write the mark on its scan record")
	}
	onDisk := &ScanRecord{ID: "s1", MachineOrigin: true}
	s.refreshResumedScanRecord(onDisk, &scanSession{id: "s1"}, "now")
	if !onDisk.MachineOrigin {
		t.Fatal("resuming must not clear the machine-origin mark")
	}
}

func TestScanRecordResponseOmitsWebhookURL(t *testing.T) {
	const hook = "https://discord.com/api/webhooks/123456789/abcdefTOKEN"
	rec := &ScanRecord{ID: "scan-1", DiscordWebhook: hook}
	finalizeScanRecordForResponse(rec)
	if rec.DiscordWebhook != "" {
		t.Fatalf("scan responses must not carry the webhook URL, got %q", rec.DiscordWebhook)
	}
	if !rec.DiscordWebhookConfigured {
		t.Fatal("scan responses must still report that a webhook is configured")
	}
	body, _ := json.Marshal(rec)
	if strings.Contains(string(body), "abcdefTOKEN") {
		t.Fatalf("webhook token leaked in response JSON: %s", body)
	}
}

func TestSchedulesHideWebhookURLFromMachineTokens(t *testing.T) {
	const hook = "https://discord.com/api/webhooks/123456789/abcdefTOKEN"
	s := newTestServer(t, nil)
	s.schedules["sched1"] = &ScanSchedule{ID: "sched1", Name: "nightly", Targets: []string{"https://example.com"}, DiscordWebhook: hook}

	get := func(path string, machine bool) string {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if machine {
			r = r.WithContext(withMachineCaller(r.Context()))
		}
		rr := httptest.NewRecorder()
		if path == "/api/schedules" {
			s.handleSchedules(rr, r)
		} else {
			s.handleScheduleDetail(rr, r)
		}
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s: status %d", path, rr.Code)
		}
		return rr.Body.String()
	}
	for _, path := range []string{"/api/schedules", "/api/schedules/sched1"} {
		if body := get(path, true); strings.Contains(body, "abcdefTOKEN") {
			t.Errorf("GET %s leaked the webhook URL to a machine token: %s", path, body)
		}
		if body := get(path, false); !strings.Contains(body, "abcdefTOKEN") {
			t.Errorf("GET %s must keep the webhook URL for the operator dashboard: %s", path, body)
		}
	}
	if s.schedules["sched1"].DiscordWebhook != hook {
		t.Fatal("redaction must not modify the stored schedule")
	}

	// A machine edit that cannot see the URL keeps it, and marks the schedule.
	put := httptest.NewRequest(http.MethodPut, "/api/schedules/sched1", strings.NewReader(`{"name":"nightly","interval":"daily","targets":["https://example.com"],"enabled":true}`))
	put = put.WithContext(withMachineCaller(put.Context()))
	rr := httptest.NewRecorder()
	s.handleScheduleDetail(rr, put)
	if rr.Code != http.StatusOK {
		t.Fatalf("machine PUT: status %d: %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "abcdefTOKEN") {
		t.Fatalf("machine PUT response leaked the webhook URL: %s", rr.Body.String())
	}
	if got := s.schedules["sched1"]; got.DiscordWebhook != hook || !got.MachineOrigin {
		t.Fatalf("machine PUT: webhook kept %v, machine origin %v", got.DiscordWebhook == hook, got.MachineOrigin)
	}
}

func TestScheduleMachineOriginIsSetServerSide(t *testing.T) {
	s := newTestServer(t, nil)
	post := func(machine bool, body string) *ScanSchedule {
		r := httptest.NewRequest(http.MethodPost, "/api/schedules", strings.NewReader(body))
		if machine {
			r = r.WithContext(withMachineCaller(r.Context()))
		}
		rr := httptest.NewRecorder()
		s.handleSchedules(rr, r)
		if rr.Code != http.StatusOK {
			t.Fatalf("POST: status %d: %s", rr.Code, rr.Body.String())
		}
		var out ScanSchedule
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return s.schedules[out.ID]
	}
	if sch := post(true, `{"targets":["https://example.com"],"machine_origin":false}`); !sch.MachineOrigin {
		t.Fatal("a schedule created by a machine token must be machine-origin whatever the body says")
	}
	if sch := post(false, `{"targets":["https://example.com"],"machine_origin":true}`); sch.MachineOrigin {
		t.Fatal("machine_origin in an operator's request body must be ignored")
	}
}

func TestKeyPoolRejectsShellSyntax(t *testing.T) {
	for _, k := range []string{
		"$(touch /tmp/ENV_POC)", // the reported PoC
		"`id`",
		"sk-abc;id",
		"sk-abc|id",
		"sk abc",
		"sk-\"abc\"",
		"sk-'abc'",
		"sk-abc\\",
		"sk-\x00abc",
	} {
		if _, err := cleanKeyPoolInput([]string{k}); err == nil {
			t.Errorf("key %q must be rejected", k)
		}
	}
	for _, k := range []string{"sk-proj-AbC_123.xyz", "key:with/slash+plus=", "AIzaSyD-abc_DEF"} {
		if _, err := cleanKeyPoolInput([]string{k}); err != nil {
			t.Errorf("provider-style key %q must be accepted, got %v", k, err)
		}
	}
}

// The agent a scan session builds must carry the machine-token mark on its
// source, or a token's source_repo is cloned with the operator's git setup and
// without the scan's dial guard. The session's instance is not registered, so
// admission refuses it after the agent is built and before Run.
func TestScanSessionAgentMarksMachineTokenSourceUntrusted(t *testing.T) {
	s := newTestServer(t, nil)
	for _, tc := range []struct {
		name    string
		machine bool
	}{{"operator", false}, {"machine-token", true}} {
		t.Run(tc.name, func(t *testing.T) {
			sess := &scanSession{
				id:            "source-mark-" + tc.name,
				instanceID:    "550e8400-e29b-41d4-a716-4466554409f0",
				target:        "https://target.example",
				scanDir:       t.TempDir(),
				cfg:           s.cfg,
				server:        s,
				parentCtx:     context.Background(),
				resetState:    true,
				sourceRepo:    "https://git.example/org/app.git",
				machineOrigin: tc.machine,
			}
			s.executeScanSession(sess)
			if sess.agent == nil {
				t.Fatal("the session built no agent")
			}
			if got := sess.agent.SourceUntrusted(); got != tc.machine {
				t.Fatalf("agent SourceUntrusted() = %v for a session with machineOrigin %v", got, tc.machine)
			}
		})
	}
}

func TestScheduleTriggerByMachineTokenIsMachineOrigin(t *testing.T) {
	sch := &ScanSchedule{ID: "sched1", Name: "nightly", Targets: []string{"https://example.com"}}
	if req := scanRequestForSchedule(sch, false); req.MachineOrigin {
		t.Fatal("an operator-triggered operator schedule must not be machine-origin")
	}
	// A machine token triggering an operator-created schedule starts a new
	// scan, so the run must carry the machine-origin limits: it must not
	// inherit the operator's global target credentials, context or source.
	if req := scanRequestForSchedule(sch, true); !req.MachineOrigin {
		t.Fatal("a machine-token trigger of an operator schedule must be machine-origin")
	}
	sch.MachineOrigin = true
	if req := scanRequestForSchedule(sch, false); !req.MachineOrigin {
		t.Fatal("a machine-created schedule stays machine-origin when the scheduler fires it")
	}
	// The request must not alias the schedule's slices.
	req := scanRequestForSchedule(sch, false)
	req.Targets[0] = "https://mutated.example"
	if sch.Targets[0] != "https://example.com" {
		t.Fatal("scanRequestForSchedule must copy the schedule's slices")
	}
}
