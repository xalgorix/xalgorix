package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
	"github.com/xalgord/xalgorix/v4/internal/config"
)

func stopAll(s *Server) {
	s.handleStop(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/stop", nil))
}

// refusingLLMServer is a test server whose scans get an LLM endpoint that
// refuses every request, so a session ends by itself soon after it starts.
func refusingLLMServer(t *testing.T) *Server {
	t.Helper()
	llmStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"test stub accepts no key"}}`))
	}))
	t.Cleanup(llmStub.Close)
	return newTestServer(t, &config.Config{LLM: "custom/test-model", APIBase: llmStub.URL + "/v1", APIKey: "test-key"})
}

// A scan started after "Stop all" ends like any other. Every one was recorded
// as stopped by a server shutdown, without a report, until the process
// restarted.
func TestScanStartedAfterStopAllFinishes(t *testing.T) {
	s := newTestServer(t, nil)
	stopAll(s)

	const id = "after-stop-all-0001"
	target := "https://after.invalid/"
	run, err := s.registerMultiScan(ScanRequest{Targets: []string{target}, ScanMode: "single", stopAll: s.stopAllSignal()}, id)
	if err != nil {
		t.Fatal(err)
	}
	defer run.ownership.release()
	if run.instance.Status != "pending" {
		t.Fatalf("registered as %q/%q, want pending", run.instance.Status, run.instance.StopReason)
	}
	run.instance.Status = "running"
	dir := s.makeScanDir(target)
	sess := &scanSession{scanDir: dir, instanceID: id, parentCtx: context.Background(), record: &ScanRecord{ID: filepath.Base(dir), InstanceID: id, Target: target, Status: "running"}}
	if !s.finalizeScanSessionRecord(sess) {
		t.Errorf("the session gets no report: %q/%q", sess.record.Status, sess.record.StopReason)
	}
	if sess.record.Status != "finished" || sess.record.Completion != "full" {
		t.Errorf("scan.json = %q/%q completion=%q, want finished and full", sess.record.Status, sess.record.StopReason, sess.record.Completion)
	}
	s.closeQueueRun(run, true, false)
	if run.instance.Status != "finished" || run.instance.StopReason != "" {
		t.Errorf("instance = %q/%q, want finished", run.instance.Status, run.instance.StopReason)
	}
}

// A wildcard scan started after "Stop all" goes on past its first host.
func TestWildcardScanStartedAfterStopAllReachesItsEnd(t *testing.T) {
	s := newTestServer(t, nil)
	stopAll(s)

	const id = "after-stop-all-0002"
	s.instances[id] = &ScanInstance{ID: id, ScanMode: "wildcard", Status: "running"}
	dir := s.makeScanDir("after.invalid")
	s.saveScanRecordTo(&ScanRecord{
		ID: id + "-parent", InstanceID: id, Target: "after.invalid", ScanMode: "wildcard", Status: "running",
		Discovery: &SubScanSummary{ID: "discovery", Status: "finished", Completion: "full"},
		SubScans:  []SubScanSummary{{Target: "after.invalid", Status: "pending"}},
	}, dir)
	// A checkpoint that cannot be read ends the host's session at once,
	// before it contacts anything.
	hostDir := s.makeScanDir("after.invalid")
	if err := os.WriteFile(filepath.Join(hostDir, "execution.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	req := ScanRequest{InstanceID: id, Targets: []string{"after.invalid"}, ScanMode: "wildcard", IsResume: true,
		ResumeScanDir: dir, ResumeDiscoveryDone: true, ResumeSubdomains: []string{"after.invalid"}, ResumeSubScanDir: hostDir}
	s.runWildcardTarget(context.Background(), s.cfg, req, "after.invalid", 0, 1)

	parent, ok := loadScanRecordFromDir(dir)
	if !ok {
		t.Fatal("parent record missing")
	}
	if parent.Status != "finished" || parent.SubScanCompleted != 1 || parent.SubScans[0].Status != "finished" {
		t.Errorf("parent = %q/%q, hosts %+v, want the host assessed and the scan finished", parent.Status, parent.StopReason, parent.SubScans)
	}
}

// A session that returns the moment "Stop all" cancels it must already find
// its instance stopped, or it records a normal finish with a report.
func TestStopAllMarksScansBeforeItCancelsThem(t *testing.T) {
	s := newTestServer(t, nil)
	const id = "stop-all-order-0001"
	s.instances[id] = &ScanInstance{ID: id, Status: "running"}
	dir := s.makeScanDir("https://order.invalid/")
	sess := &scanSession{scanDir: dir, instanceID: id, record: &ScanRecord{ID: filepath.Base(dir), InstanceID: id, Status: "running"}}
	canceled := false
	s.cancelScan = func() {
		canceled = true
		if s.finalizeScanSessionRecord(sess) {
			t.Error("the stopped session would write a report")
		}
	}
	stopAll(s)
	if !canceled {
		t.Fatal("the running session was not canceled")
	}
	if status, why := readScanStatus(t, dir); status != "stopped" || why != "user_stopped" {
		t.Errorf("scan.json = %q/%q, want stopped/user_stopped", status, why)
	}
}

// A shutdown still keeps a scan resumable, also one started after "Stop all".
func TestShutdownAfterStopAllKeepsScanResumable(t *testing.T) {
	s := newTestServer(t, nil)
	stopAll(s)
	const id = "stop-all-shutdown-0001"
	run, err := s.registerMultiScan(ScanRequest{Targets: []string{"https://after.invalid/"}, ScanMode: "single", stopAll: s.stopAllSignal()}, id)
	if err != nil {
		t.Fatal(err)
	}
	defer run.ownership.release()
	run.req.InstanceID = id
	s.saveQueueState(0, run.req)
	run.instance.Status = "running"
	close(s.shutdownChan)
	s.closeQueueRun(run, true, false)
	if run.instance.Status != "stopped" || run.instance.StopReason != "server_shutdown" {
		t.Errorf("instance = %q/%q, want stopped/server_shutdown", run.instance.Status, run.instance.StopReason)
	}
	if entries := s.validQueueStateEntries(false); len(entries) != 1 || entries[0].state.InstanceID != id {
		t.Errorf("the scan cannot resume: %d queue files", len(entries))
	}
}

// "Stop all" reaches a scan that was asked for and has not registered yet, on
// every path that starts one.
func TestStopAllReachesScansBeingStarted(t *testing.T) {
	const old = "stop-all-start-0001"
	finished := func(s *Server) {
		s.instances[old] = &ScanInstance{ID: old, Status: "finished", Targets: "https://start.invalid/", ScanMode: "single"}
	}
	queued := func(s *Server) {
		s.saveQueueState(0, ScanRequest{InstanceID: "stop-all-queue-0001", Targets: []string{"https://start.invalid/"}, ScanMode: "single"})
	}
	for name, tc := range map[string]struct {
		prepare func(*Server)
		start   func(*Server)
	}{
		"scan": {start: func(s *Server) {
			s.handleScan(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(`{"targets":["https://start.invalid/"]}`)))
		}},
		"websocket": {start: func(s *Server) {
			srv := httptest.NewServer(http.HandlerFunc(s.handleWebSocket))
			t.Cleanup(srv.Close)
			conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
			if err != nil {
				t.Errorf("dial: %v", err)
				return
			}
			t.Cleanup(func() { conn.Close() })
			if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"targets":["https://start.invalid/"]}`)); err != nil {
				t.Errorf("write: %v", err)
			}
		}},
		"restart": {prepare: finished, start: func(s *Server) {
			s.handleInstanceAction(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/instances/"+old+"/restart", nil))
		}},
		"start": {prepare: finished, start: func(s *Server) {
			s.handleInstanceAction(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/instances/"+old+"/start", nil))
		}},
		"schedule": {start: func(s *Server) {
			s.startScheduledScan(ScanRequest{Targets: []string{"https://start.invalid/"}, ScanMode: "single"})
		}},
		"queue resume": {prepare: queued, start: func(s *Server) {
			s.handleQueueResume(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/queue/resume", nil))
		}},
		"auto-resume": {prepare: queued, start: func(s *Server) { s.autoResumeInterruptedQueues() }},
	} {
		t.Run(name, func(t *testing.T) {
			s := refusingLLMServer(t)
			bestEffortDataDir(t, s)
			if tc.prepare != nil {
				tc.prepare(s)
			}
			// Registration waits for dispatchMu, which holds the scan in the
			// state between the request and its registration.
			s.dispatchMu.Lock()
			go tc.start(s)
			waitUntil(t, "the scan request", func() bool {
				s.instancesMu.RLock()
				defer s.instancesMu.RUnlock()
				return s.stopAllChan != nil
			})
			stopAll(s)
			s.dispatchMu.Unlock()

			var inst *ScanInstance
			waitUntil(t, "the scan to register", func() bool {
				s.instancesMu.RLock()
				defer s.instancesMu.RUnlock()
				for id, candidate := range s.instances {
					if id != old {
						inst = candidate
					}
				}
				return inst != nil
			})
			if status, why := s.instanceRunStatus(inst.ID); status != "stopped" || why != "user_stopped" {
				t.Errorf("the scan registered as %q/%q, want it stopped", status, why)
				stopAll(s)
			}
			waitForRunExit(t, s, inst.ID)
			if inst.WorkStarted {
				t.Error("the scan started work")
			}
			if left := s.validQueueStateEntries(false); len(left) != 0 {
				t.Errorf("%d queue file(s) left: a restart would resume the stopped scan", len(left))
			}
		})
	}
}
