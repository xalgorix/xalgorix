package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/tools/codesearch"
)

// modelRequest is what a scan sent to its model provider.
type modelRequest struct{ key, model, body string }

// newModelStub is a model provider that records each request and then leaves
// it open until the scan gives up on it, so a scan stays at its first step.
func newModelStub(t *testing.T) (baseURL string, requests <-chan modelRequest) {
	t.Helper()
	seen := make(chan modelRequest, 64)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var parsed struct {
			Model string `json:"model"`
		}
		_ = json.Unmarshal(body, &parsed)
		seen <- modelRequest{key: strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), model: parsed.Model, body: string(body)}
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1", seen
}

func nextModelRequest(t *testing.T, requests <-chan modelRequest) modelRequest {
	t.Helper()
	select {
	case req := <-requests:
		return req
	case <-time.After(60 * time.Second):
		t.Fatal("the scan sent no model request")
		return modelRequest{}
	}
}

// A scan that is paused and resumed must go on with the login, source, context
// and model it was started with. After a restart the secrets are gone, because
// they are never written to disk; the scan then says so in its log and to the
// agent, and goes on with the rest. Before the fix every resume dropped all of
// them without a word.
func TestResumeKeepsWhatTheScanWasStartedWith(t *testing.T) {
	for _, mode := range []string{"quick", "wildcard"} {
		t.Run(mode, func(t *testing.T) {
			base, requests := newModelStub(t)
			cfg := config.Config{LLM: "custom/operator-model", APIBase: base, APIKey: "operator-key", TargetAuth: "Cookie: session=operator-login"}
			firstCfg := cfg
			s := newTestServer(t, &firstCfg)

			inputs := t.TempDir()
			source := filepath.Join(inputs, "shop-source")
			spec := filepath.Join(inputs, "openapi.json")
			if err := os.MkdirAll(source, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(source, "app.py"), []byte("print('shop')\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(spec, []byte(`{"openapi":"3.0.0","paths":{"/context-canary":{"get":{}}}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			body, _ := json.Marshal(map[string]any{
				"targets": []string{"keep-inputs.invalid"}, "scan_mode": mode,
				"target_auth": "Cookie: session=scan-login", "target_auth_b": "Cookie: session=other-login",
				"source_repo": source, "scan_context": spec,
				"model": "scan-model", "api_key": "scan-key",
			})
			rr := httptest.NewRecorder()
			s.handleScan(rr, httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(string(body))))
			var ack struct {
				ID string `json:"instance_id"`
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &ack); err != nil || rr.Code != http.StatusOK || ack.ID == "" {
				t.Fatalf("start scan: code=%d body=%s err=%v", rr.Code, rr.Body.String(), err)
			}

			assertOwnInputs := func(when string, got modelRequest) {
				t.Helper()
				if got.key != "scan-key" || !strings.HasSuffix(got.model, "scan-model") {
					t.Errorf("%s: model request with key %q and model %q, want the scan's own", when, got.key, got.model)
				}
				for _, want := range []string{"scan-login", "other-login", source, "/context-canary"} {
					if !strings.Contains(got.body, want) {
						t.Errorf("%s: the agent was not given %q", when, want)
					}
				}
			}
			act := func(s *Server, action string) {
				t.Helper()
				if rr := postInstanceAction(t, s, ack.ID, action, false); rr.Code != http.StatusOK {
					t.Fatalf("%s: code=%d body=%s", action, rr.Code, rr.Body.String())
				}
			}

			assertOwnInputs("at the start", nextModelRequest(t, requests))
			act(s, "pause")
			waitForRunExit(t, s, ack.ID)
			if !hasQueueState(s, ack.ID) {
				t.Fatal("the paused scan has no saved queue")
			}
			_ = filepath.WalkDir(s.dataDir, func(path string, entry os.DirEntry, err error) error {
				if err != nil || entry.IsDir() {
					return err
				}
				saved, _ := os.ReadFile(path)
				for _, secret := range []string{"scan-login", "other-login", "scan-key"} {
					if strings.Contains(string(saved), secret) {
						t.Errorf("%s contains the secret %q", path, secret)
					}
				}
				return nil
			})

			act(s, "resume")
			assertOwnInputs("after pause and resume", nextModelRequest(t, requests))
			act(s, "pause")
			waitForRunExit(t, s, ack.ID)

			secondCfg := cfg
			restarted := newTestServer(t, &secondCfg)
			restarted.dataDir = s.dataDir
			restarted.rebuildInstancesFromDisk()
			for _, when := range []string{"after a restart", "on the next resume"} {
				act(restarted, "resume")
				got := nextModelRequest(t, requests)
				if got.key != "operator-key" || !strings.HasSuffix(got.model, "operator-model") {
					t.Errorf("%s: model request with key %q and model %q, want the configured ones", when, got.key, got.model)
				}
				for _, want := range []string{"LOGIN NO LONGER AVAILABLE", source, "/context-canary"} {
					if !strings.Contains(got.body, want) {
						t.Errorf("%s: the agent was not told %q", when, want)
					}
				}
				for _, secret := range []string{"scan-login", "operator-login"} {
					if strings.Contains(got.body, secret) {
						t.Errorf("%s: the agent got %q, want no login", when, secret)
					}
				}
				act(restarted, "pause")
				waitForRunExit(t, restarted, ack.ID)
			}

			_, rec := restarted.findScanByID(ack.ID)
			if rec == nil {
				t.Fatal("no scan record")
			}
			rec, ok := loadScanRecordFromDir(restarted.instances[ack.ID].scanDir)
			if !ok {
				t.Fatal("unreadable scan record")
			}
			counts := map[string]int{}
			for _, event := range rec.Events {
				for _, notice := range []string{"The login of this scan is gone", "The login of the second account is gone", "The model key entered for this scan is gone"} {
					if event.Type == "error" && strings.Contains(event.Content, notice) {
						counts[notice]++
					}
				}
			}
			if len(counts) != 3 || counts["The login of this scan is gone"] != 2 {
				t.Errorf("notices in the scan's log = %v, want each once per resume after the restart", counts)
			}
		})
	}
}

// A machine-started scan keeps its own login over a pause, and never gets the
// operator's instead of a lost one. An operator's scan does not either.
func TestLostLoginIsNotReplacedByTheGlobalOne(t *testing.T) {
	global := &config.Config{TargetAuth: "Cookie: session=global", TargetAuthSecondary: "Cookie: session=global-b", SourceRepo: "/srv/global"}
	lost := ScanRequest{hadSecrets: scanSecretMarks{Login: true}}
	for _, machine := range []bool{false, true} {
		lost.MachineOrigin = machine
		if got := scanConfigForRun(lost, global); got.TargetAuth != "" || got.TargetAuthSecondary != "" {
			t.Errorf("machine=%v: a scan that lost its login got the global one: %q, %q", machine, got.TargetAuth, got.TargetAuthSecondary)
		}
	}
	kept := ScanRequest{TargetAuth: "Cookie: session=own", hadSecrets: scanSecretMarks{Login: true}}
	if scanConfigForRun(kept, global) != global {
		t.Error("a scan that still has its login needs no other config")
	}
	if global.TargetAuth == "" {
		t.Error("the global config was changed")
	}
}

// The saved queue restores everything that is not a secret, and marks the
// rest. Each resume saves the queue again, which must keep the marks.
func TestQueueStateSavesInputsWithoutSecrets(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  ScanRequest
		want ScanRequest
	}{
		{"nothing secret",
			ScanRequest{Model: "m", APIBase: "http://127.0.0.1:1/v1", ProviderProfile: "p:one", SourceRepo: "https://git.example/app.git", ScanContext: "/tmp/spec.json", codeScanMode: agent.CodeScanProvision, allowLoopbackPorts: []int{43210}},
			ScanRequest{Model: "m", APIBase: "http://127.0.0.1:1/v1", ProviderProfile: "p:one", SourceRepo: "https://git.example/app.git", ScanContext: "/tmp/spec.json", codeScanMode: agent.CodeScanProvision, allowLoopbackPorts: []int{43210}},
		},
		{"everything secret",
			ScanRequest{TargetAuth: "Cookie: s3cret", TargetAuthSecondary: "Cookie: s3cret", Model: "m", APIKey: "s3cret", APIBase: "https://model.example/v1", SourceRepo: "https://x:s3cret@git.example/app.git?token=s3cret", codeScanMode: agent.CodeScanReview},
			ScanRequest{SourceRepo: "https://git.example/app.git", codeScanMode: agent.CodeScanReview, hadSecrets: scanSecretMarks{Login: true, SecondLogin: true, SourceURL: true, ModelKey: true}},
		},
		{"key in the model address",
			ScanRequest{Model: "m", APIBase: "https://model.example/v1?key=s3cret"},
			ScanRequest{hadSecrets: scanSecretMarks{ModelKey: true}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t, nil)
			req := tc.req
			req.InstanceID, req.Targets = "inputs-1", []string{"https://inputs.test"}
			for round := 1; round <= 2; round++ {
				if err := s.saveQueueStateDurable(0, req); err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(s.queueStatePathForInstance(req.InstanceID))
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(data), "s3cret") {
					t.Fatalf("round %d wrote a secret to disk: %s", round, data)
				}
				entry, err := s.loadQueueStateEntry(s.queueStatePathForInstance(req.InstanceID))
				if err != nil {
					t.Fatal(err)
				}
				got := scanRequestFromQueueState(entry.state, entry.path)
				want := tc.want
				if got.modelChoice() != want.modelChoice() || got.SourceRepo != want.SourceRepo || got.ScanContext != want.ScanContext ||
					got.codeScanMode != want.codeScanMode || !reflect.DeepEqual(got.allowLoopbackPorts, want.allowLoopbackPorts) ||
					got.hadSecrets != want.hadSecrets || got.lostSecrets() != want.hadSecrets {
					t.Fatalf("round %d restored %+v, want %+v", round, got, want)
				}
				req = got
				req.InstanceID = "inputs-1"
			}
		})
	}
}

func TestWithoutURLSecrets(t *testing.T) {
	for raw, want := range map[string]string{
		"":                                   "",
		"/srv/app":                           "/srv/app",
		"git@git.example:org/app.git":        "git@git.example:org/app.git",
		"https://git.example/org/app.git":    "https://git.example/org/app.git",
		"https://token@git.example/app.git":  "https://git.example/app.git",
		"https://u:p@git.example/app.git":    "https://git.example/app.git",
		"https://git.example/a.git?token=t":  "https://git.example/a.git",
		"https://git.example/a.git#t":        "https://git.example/a.git",
		"ssh://git@git.example/org/app.git":  "ssh://git@git.example/org/app.git",
		"ssh://git:pw@git.example/app.git":   "ssh://git@git.example/app.git",
		"https://u:bad%zz@git.example/a.git": "",
	} {
		if got := withoutURLSecrets(raw); got != want {
			t.Errorf("withoutURLSecrets(%q) = %q, want %q", raw, got, want)
		}
	}
}

// A private repository cannot be cloned again once the credentials from its
// address are gone, but the clone is still in the scan's folder.
func TestLostSourceCredentialsReuseTheClone(t *testing.T) {
	sess := &scanSession{id: "reuse-clone", scanDir: t.TempDir()}
	sess.sctx = scanctx.New(sess.id, sess.scanDir)
	t.Cleanup(func() { codesearch.SetSourceRoot(sess.sctx.ID, ""); sess.sctx.Close() })
	if reuseClonedSource(sess) {
		t.Fatal("there is no clone to reuse yet")
	}
	clone := filepath.Join(sess.scanDir, "source")
	if err := os.MkdirAll(filepath.Join(clone, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !reuseClonedSource(sess) || codesearch.GetSourceRoot(sess.sctx.ID) != clone {
		t.Fatalf("source root = %q, want the existing clone", codesearch.GetSourceRoot(sess.sctx.ID))
	}
}

// writeProvisionQueue leaves an interrupted scan of a locally started
// application on disk, with or without the saved code-scan settings.
func writeProvisionQueue(t *testing.T, s *Server, id, status string, withPort bool) (target string) {
	t.Helper()
	target = "http://127.0.0.1:43210"
	rel := filepath.Join("local", "2026-11-20", "local_"+id[len(id)-4:])
	writeScanRecord(t, s.dataDir, rel, ScanRecord{
		ID: filepath.Base(rel), InstanceID: id, Target: target, ScanMode: "single",
		StartedAt: "2026-11-20T10:00:00Z", Status: status, StopReason: map[string]string{"paused": "user_paused", "stopped": "signal_terminated"}[status], WorkStarted: true,
	})
	req := ScanRequest{InstanceID: id, Targets: []string{target}, ScanMode: "single", SourceRepo: "/srv/app", Model: "scan-model"}
	if withPort {
		req.codeScanMode, req.allowLoopbackPorts = agent.CodeScanProvision, []int{43210}
	}
	s.saveQueueState(0, req, queueProgress{ActiveTarget: target, ActiveScanDir: filepath.Join(s.dataDir, rel), ActiveScanID: filepath.Base(rel)})
	if status == "paused" {
		s.markQueueStatePaused(id)
	}
	return target
}

// A code scan that started the application itself may test one local port. It
// lost that port in a restart: its only target was filtered out and the scan
// ended as "finished" with nothing tested.
func TestProvisionScanKeepsItsPortAfterRestart(t *testing.T) {
	s := newTestServer(t, nil)
	const id = "550e8400-e29b-41d4-a716-446655441200"
	target := writeProvisionQueue(t, s, id, "stopped", true)
	restarted := restartedServer(t, s)
	runs, models := make(chan *multiScanRun, 1), make(chan string, 1)
	restarted.runResumedQueueFn = func(run *multiScanRun, cfg *config.Config) {
		models <- cfg.LLM
		runs <- run
	}
	restarted.autoResumeInterruptedQueues()
	waitResumeLaunched(t, restarted)
	if len(runs) != 1 {
		t.Fatal("the interrupted scan was not resumed")
	}
	run := <-runs
	t.Cleanup(run.ownership.release)
	if model := <-models; model != "scan-model" {
		t.Errorf("resumed with model %q, want the scan's own", model)
	}
	if len(run.req.Targets) != 1 || run.req.Targets[0] != target {
		t.Fatalf("resumed targets = %v, want the local application", run.req.Targets)
	}
	if run.req.codeScanMode != agent.CodeScanProvision || run.req.SourceRepo != "/srv/app" {
		t.Fatalf("resumed as code scan mode %v with source %q", run.req.codeScanMode, run.req.SourceRepo)
	}
}

// A queue saved by an older version has no port. Its scan cannot go on, and
// must say so instead of reading as finished.
func TestResumeWithoutAllowedTargetIsNotFinished(t *testing.T) {
	t.Run("automatic resume", func(t *testing.T) {
		s := newTestServer(t, nil)
		const id = "550e8400-e29b-41d4-a716-446655441210"
		writeProvisionQueue(t, s, id, "stopped", false)
		restarted := restartedServer(t, s)
		restarted.runResumedQueueFn = func(*multiScanRun, *config.Config) { t.Error("a scan without targets must not run") }
		restarted.autoResumeInterruptedQueues()
		waitResumeLaunched(t, restarted)
		inst := restarted.instance(id)
		inst.mu.RLock()
		defer inst.mu.RUnlock()
		if inst.Status != "failed" || inst.StopReason != stopReasonRestartResumeFailed {
			t.Fatalf("instance = %s/%s, want failed/%s", inst.Status, inst.StopReason, stopReasonRestartResumeFailed)
		}
		if n := len(inst.events); n == 0 || !strings.Contains(inst.events[n-1].Content, errNoAllowedTargets.Error()) {
			t.Errorf("the scan's log does not say why: %+v", inst.events)
		}
	})
	t.Run("paused scan", func(t *testing.T) {
		s := newTestServer(t, nil)
		const id = "550e8400-e29b-41d4-a716-446655441220"
		writeProvisionQueue(t, s, id, "paused", false)
		restarted := restartedServer(t, s)
		rr := postInstanceAction(t, restarted, id, "resume", false)
		if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), errNoAllowedTargets.Error()) {
			t.Fatalf("resume: code=%d body=%s", rr.Code, rr.Body.String())
		}
		if inst := restarted.instance(id); inst == nil || inst.Status != "paused" || !hasQueueState(restarted, id) {
			t.Fatalf("the refused resume changed the paused scan: %#v", inst)
		}
	})
	t.Run("new scan", func(t *testing.T) {
		s := newTestServer(t, nil)
		const id = "550e8400-e29b-41d4-a716-446655441230"
		run, err := s.registerMultiScan(ScanRequest{Targets: []string{"http://127.0.0.1:43210"}, ScanMode: "single"}, id)
		if err != nil {
			t.Fatal(err)
		}
		cfg := *s.cfg
		s.runRegisteredMultiScan(run, &cfg)
		inst := s.instance(id)
		if inst.Status != "failed" || inst.StopReason != stopReasonNoAllowedTargets || inst.Targets != "http://127.0.0.1:43210" {
			t.Fatalf("instance = %s/%s for %q, want failed/%s", inst.Status, inst.StopReason, inst.Targets, stopReasonNoAllowedTargets)
		}
	})
}

// A saved or finished scan that is started again runs with its own model and
// its local application too.
func TestRerunKeepsModelAndCodeScan(t *testing.T) {
	want := scanModelChoice{Model: "m", APIKey: "k", APIBase: "https://model.example/v1", ProviderProfile: "p:one"}
	inst := &ScanInstance{Targets: "http://127.0.0.1:43210", modelChoice: want, codeScanMode: agent.CodeScanProvision, allowLoopbackPorts: []int{43210}}
	req := rerunRequestFromInstance(inst, false)
	if req.modelChoice() != want || req.codeScanMode != agent.CodeScanProvision || !reflect.DeepEqual(req.allowLoopbackPorts, []int{43210}) {
		t.Fatalf("re-run request = %+v", req)
	}
}
