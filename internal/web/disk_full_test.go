package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

func setDiskRetryWaits(t *testing.T, waits ...time.Duration) {
	t.Helper()
	before := diskRetryWaits
	diskRetryWaits = waits
	t.Cleanup(func() { diskRetryWaits = before })
}

// blockWrites puts a folder in the place of a file, so that writing the file
// fails for every user. The returned function puts the file back.
func blockWrites(t *testing.T, path string) (repair func()) {
	t.Helper()
	kept := path + ".kept"
	if err := os.Rename(path, kept); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "blocked"), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(kept, path); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
}

// steppedProvider is a model provider that answers a request only when the test
// closes the channel it received for it.
func steppedProvider(t *testing.T) (*config.Config, <-chan chan struct{}) {
	t.Helper()
	asked := make(chan chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		answer := make(chan struct{})
		select {
		case asked <- answer:
		case <-r.Context().Done():
			return
		}
		select {
		case <-answer:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"Mapping the target first."}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
	}))
	t.Cleanup(srv.Close)
	return &config.Config{LLM: "custom/test-model", APIBase: srv.URL + "/v1", APIKey: "test-key"}, asked
}

func nextRequest(t *testing.T, asked <-chan chan struct{}) chan struct{} {
	t.Helper()
	select {
	case answer := <-asked:
		return answer
	case <-time.After(60 * time.Second):
		t.Fatal("the scan sent no model request")
		return nil
	}
}

// wantDiskPause checks that the scan is paused, keeps its queue, and told the
// operator why.
func wantDiskPause(t *testing.T, s *Server, id string) {
	t.Helper()
	if status, reason := s.instanceRunStatus(id); status != "paused" || reason != "checkpoint_write_failed" {
		t.Fatalf("the scan is %q (%s), want paused", status, reason)
	}
	if !hasQueueState(s, id) {
		t.Fatal("the queue needed to resume is gone")
	}
	inst := s.instance(id)
	inst.mu.RLock()
	defer inst.mu.RUnlock()
	for _, event := range inst.events {
		if event.Type == "paused" && event.Content == agent.NotSavedMessage {
			return
		}
	}
	t.Fatal("nothing tells the operator why the scan paused")
}

// A scan whose event log cannot be written pauses and keeps its queue, also when
// it is resumed too early, and goes on once the disk is fine. It used to end for
// good.
func TestFailedEventWriteLeavesAResumableScan(t *testing.T) {
	setDiskRetryWaits(t, time.Millisecond)
	cfg, asked := steppedProvider(t)
	s := newTestServer(t, cfg)
	rr := httptest.NewRecorder()
	s.handleScan(rr, httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(`{"targets":["disk.invalid"],"scan_mode":"quick"}`)))
	var ack struct {
		ID string `json:"instance_id"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &ack); err != nil || rr.Code != http.StatusOK || ack.ID == "" {
		t.Fatalf("start scan: code=%d body=%s err=%v", rr.Code, rr.Body.String(), err)
	}
	resume := func() {
		t.Helper()
		if rr := postInstanceAction(t, s, ack.ID, "resume", false); rr.Code != http.StatusOK {
			t.Fatalf("resume: code=%d body=%s", rr.Code, rr.Body.String())
		}
	}

	answer := nextRequest(t, asked)
	inst := s.instance(ack.ID)
	inst.mu.RLock()
	dir := inst.scanDir
	inst.mu.RUnlock()
	repair := blockWrites(t, filepath.Join(dir, scanEventJournalFile))
	close(answer)
	waitForRunExit(t, s, ack.ID)
	wantDiskPause(t, s, ack.ID)
	if status, reason := readScanStatus(t, dir); status != "paused" || reason != "checkpoint_write_failed" {
		t.Fatalf("the saved record is %q (%s), want paused", status, reason)
	}

	resume()
	waitForRunExit(t, s, ack.ID)
	wantDiskPause(t, s, ack.ID)

	repair()
	resume()
	nextRequest(t, asked)
	if status, _ := s.instanceRunStatus(ack.ID); status != "running" {
		t.Fatalf("the resumed scan is %q", status)
	}
	if rr := postInstanceAction(t, s, ack.ID, "stop", false); rr.Code != http.StatusOK {
		t.Fatalf("stop: code=%d body=%s", rr.Code, rr.Body.String())
	}
	waitForRunExit(t, s, ack.ID)
	if _, _, err := walkEventJournal(dir, nil); err != nil {
		t.Fatalf("the event log cannot be read any more: %v", err)
	}
}

// A wildcard scan that cannot save the start of a host's scan pauses on that
// host. It used to drop the rest of its hosts as if the user had stopped it.
func TestFailedAdmissionWriteKeepsTheWildcardHost(t *testing.T) {
	setDiskRetryWaits(t, time.Millisecond)
	s := newTestServer(t, &config.Config{LLM: "custom/test-model", APIBase: "http://127.0.0.1:1/v1", APIKey: "test-key"})
	s.hostAnswers = func(context.Context, string) bool { return true }
	inst := &ScanInstance{ID: "550e8400-e29b-41d4-a716-446655442002", ScanMode: "wildcard", Status: "running"}
	s.instances[inst.ID] = inst
	blockWrites(t, s.dispatchSnapshotPath(inst.ID))
	dir := s.makeScanDir("example.invalid")
	s.saveScanRecordTo(&ScanRecord{
		ID: "wildcard-disk-parent", InstanceID: inst.ID, Target: "example.invalid", ScanMode: "wildcard", Status: "running",
		SubScans: []SubScanSummary{{ID: "done", Target: "a.example.invalid", Status: "finished", Completion: "full"}, {Target: "b.example.invalid", Status: "pending"}, {Target: "c.example.invalid", Status: "pending"}},
	}, dir)
	s.runWildcardTarget(context.Background(), s.cfg, ScanRequest{
		InstanceID: inst.ID, Targets: []string{"example.invalid"}, ScanMode: "wildcard", IsResume: true, ResumeScanDir: dir, ResumeDiscoveryDone: true,
		ResumeSubdomains: []string{"a.example.invalid", "b.example.invalid", "c.example.invalid"}, ResumeSubIndex: 1,
	}, "example.invalid", 0, 1)

	wantDiskPause(t, s, inst.ID)
	entry, err := s.loadQueueStateEntry(s.queueStatePathForInstance(inst.ID))
	if err != nil || entry.state == nil || entry.state.WildcardSubIndex != 1 {
		t.Fatalf("the saved queue is not on the host that could not start: %+v, %v", entry.state, err)
	}
	if parent, ok := loadScanRecordFromDir(dir); !ok || parent.Status != "paused" {
		t.Fatalf("parent record: %+v", parent)
	}
	if inst.WorkStarted {
		t.Error("work that never started counts as started")
	}
}

func TestRetryWriteGoesOnAfterAShortFailure(t *testing.T) {
	setDiskRetryWaits(t, time.Millisecond, time.Millisecond)
	s := newTestServer(t, nil)
	attempts := 0
	err := s.retryWrite(&scanSession{}, func() error {
		if attempts++; attempts < 3 {
			return syscall.ENOSPC
		}
		return nil
	})
	if err != nil || attempts != 3 {
		t.Fatalf("attempts=%d err=%v", attempts, err)
	}
}

// Stopping a scan, or the server, does not wait for the disk, and the scan keeps
// that reason instead of being paused.
func TestStopEndsTheWaitForTheDisk(t *testing.T) {
	setDiskRetryWaits(t, time.Hour)
	for _, by := range []string{"user", "shutdown"} {
		t.Run(by, func(t *testing.T) {
			s := newTestServer(t, nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			sess := &scanSession{parentCtx: ctx}
			failed := make(chan struct{}, 1)
			done := make(chan error, 1)
			go func() {
				done <- s.retryWrite(sess, func() error { failed <- struct{}{}; return syscall.ENOSPC })
			}()
			<-failed
			if by == "user" {
				cancel()
			} else {
				close(s.shutdownChan)
			}
			select {
			case err := <-done:
				if !errors.Is(err, syscall.ENOSPC) {
					t.Fatalf("err = %v", err)
				}
				s.pauseNotSaved(sess, "test", err)
			case <-time.After(10 * time.Second):
				t.Fatal("still waiting for the disk")
			}
			if sess.abortReason != "" {
				t.Fatalf("the stopped scan is paused: %s", sess.abortReason)
			}
		})
	}
}

// The agent stops after it reported the pause. What it reports on the way out
// must not turn the pause into a failure.
func TestDiskPauseIsNotOverwrittenByALaterAbort(t *testing.T) {
	sess := &scanSession{}
	recordAbort(agent.Event{Type: "paused", Aborted: true, AbortReason: "checkpoint_write_failed", AgentID: "sub_1"}, sess)
	recordAbort(agent.Event{Type: "finished", Aborted: true, AbortReason: "stuck_loop_limit"}, sess)
	if sess.abortReason != "checkpoint_write_failed" {
		t.Fatalf("abort reason = %q", sess.abortReason)
	}
}

// The agent's own pause message reaches the operator even if it cannot be saved.
func TestUnsavedPauseIsStillShown(t *testing.T) {
	setDiskRetryWaits(t)
	s := newTestServer(t, nil)
	inst := &ScanInstance{ID: "shown", Status: "running"}
	s.instances[inst.ID] = inst
	s.saveQueueState(0, ScanRequest{InstanceID: inst.ID, Targets: []string{"disk.invalid"}})
	dir := t.TempDir()
	blockWrites(t, filepath.Join(dir, scanEventJournalFile))
	sctx := scanctx.New("shown", dir)
	t.Cleanup(sctx.Close)
	sess := &scanSession{id: "shown", instanceID: inst.ID, scanDir: dir, sctx: sctx, record: &ScanRecord{ID: "shown", EventsJournal: true}}
	s.processEvent(agent.Event{Type: "paused", Content: agent.NotSavedMessage, Aborted: true, AbortReason: "checkpoint_write_failed"}, sess)
	if !isPauseReason(sess.abortReason) {
		t.Fatalf("abort reason = %q", sess.abortReason)
	}
	s.pauseSession(sess)
	wantDiskPause(t, s, inst.ID)
}

// fullDiskFile takes half of a line and then reports a full disk, or fails to
// bring the line to disk.
type fullDiskFile struct {
	*os.File
	writeErr, syncErr error
}

func (f fullDiskFile) Write(p []byte) (int, error) {
	if f.writeErr == nil {
		return f.File.Write(p)
	}
	n, _ := f.File.Write(p[:len(p)/2])
	return n, f.writeErr
}

func (f fullDiskFile) Sync() error { return errors.Join(f.syncErr, f.File.Sync()) }

// A failed append leaves the event log as it was. Half a line used to stay and
// was joined with the next event, after which the log could not be read.
func TestFailedAppendLeavesTheJournalAsItWas(t *testing.T) {
	for name, broken := range map[string]fullDiskFile{"write": {writeErr: syscall.ENOSPC}, "sync": {syncErr: syscall.EIO}} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, scanEventJournalFile)
			before := []byte(`{"type":"message","content":"first"}` + "\n")
			if err := os.WriteFile(path, before, 0o600); err != nil {
				t.Fatal(err)
			}
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			broken.File = f
			if err := appendJournalLine(broken, []byte(`{"type":"message","content":"lost"}`+"\n")); err == nil {
				t.Fatal("the failed append was not reported")
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, before) {
				t.Fatalf("journal = %q, %v", after, err)
			}
			if err := appendScanEventJournal(dir, WSEvent{Type: "message", Content: "second"}); err != nil {
				t.Fatal(err)
			}
			if total, _, err := walkEventJournal(dir, nil); err != nil || total != 2 {
				t.Fatalf("events = %d, %v", total, err)
			}
		})
	}
}

// Marking a queue as paused replaces its file. Writing into it would leave half
// a file behind on a full disk, and the scan could not be resumed.
func TestPausedMarkReplacesTheQueueFile(t *testing.T) {
	s := newTestServer(t, nil)
	s.saveQueueState(0, ScanRequest{InstanceID: "paused-mark", Targets: []string{"disk.invalid"}})
	path := s.queueStatePathForInstance("paused-mark")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(t.TempDir(), "old")
	if err := os.Link(path, old); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	s.markQueueStatePaused("paused-mark")
	if entry, err := s.loadQueueStateEntry(path); err != nil || entry.state == nil || !entry.state.Paused {
		t.Fatalf("queue state: %+v, %v", entry.state, err)
	}
	if after, err := os.ReadFile(old); err != nil || !bytes.Equal(after, before) {
		t.Fatalf("the saved file was changed in place: %q, %v", after, err)
	}
}

// The file a scan was resumed from stays until its new queue file is saved.
func TestResumedQueueFileStaysUntilTheNewOneIsSaved(t *testing.T) {
	s := newTestServer(t, nil)
	s.saveQueueState(0, ScanRequest{InstanceID: "before", Targets: []string{"disk.invalid"}})
	req := ScanRequest{InstanceID: "after", Targets: []string{"disk.invalid"}, IsResume: true, ResumeQueueStatePath: s.queueStatePathForInstance("before")}
	repair := blockWrites(t, s.queueStatePathForInstance("after"))
	s.announceQueueStart(req, "")
	if !hasQueueState(s, "before") {
		t.Fatal("the only saved queue was removed")
	}
	repair()
	s.saveStartedQueueState(0, req)
	if hasQueueState(s, "before") || !hasQueueState(s, "after") {
		t.Fatal("the new queue file did not replace the old one")
	}
}
