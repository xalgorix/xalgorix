package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/storage"
)

func setCheckpointRetryWaits(t *testing.T, waits ...time.Duration) {
	t.Helper()
	before := checkpointRetryWaits
	checkpointRetryWaits = waits
	t.Cleanup(func() { checkpointRetryWaits = before })
}

// blockCheckpoint puts a folder in the place of a checkpoint file, so that
// writing it fails for every user.
func blockCheckpoint(t *testing.T, dir, name string) (repair func()) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Join(path, "blocked"), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.RemoveAll(path); err != nil {
			t.Error(err)
		}
	}
}

func checkpointTestAgent(t *testing.T, dir string, events chan Event) *Agent {
	t.Helper()
	sctx := scanctx.New("checkpoint-retry", dir)
	t.Cleanup(sctx.Close)
	// The address is never reached: each of these scans ends before its first request.
	cfg := &config.Config{LLM: "custom/test-model", APIBase: "http://127.0.0.1:1/v1", APIKey: "test-key", SkillsDir: t.TempDir()}
	a := NewAgent(cfg, "root", events, scopeguard.Config{BindAddr: "127.0.0.1"}, sctx)
	t.Cleanup(a.Stop)
	return a
}

func saveBudget(b *scanBudget, dir, scanID string) error {
	write, err := b.saveCheckpoint(dir, scanID)
	if err == nil {
		_, err = storage.Settle(storage.UntilWritten, write)
	}
	return err
}

func lastEvent(t *testing.T, events chan Event) Event {
	t.Helper()
	var last Event
	for {
		select {
		case last = <-events:
		default:
			return last
		}
	}
}

func TestCheckpointIsSavedAfterAShortDiskFailure(t *testing.T) {
	setCheckpointRetryWaits(t, 20*time.Millisecond, 20*time.Millisecond, 30*time.Second)
	dir := t.TempDir()
	events := make(chan Event, 64)
	a := checkpointTestAgent(t, dir, events)
	a.state = NewScanState()
	repair := blockCheckpoint(t, dir, "execution.json")
	time.AfterFunc(30*time.Millisecond, repair)
	if !a.checkpointOrStop() {
		t.Fatalf("a short failure stopped the scan: %+v", lastEvent(t, events))
	}
	if info, err := os.Stat(filepath.Join(dir, "execution.json")); err != nil || info.IsDir() {
		t.Fatalf("the checkpoint was not saved: %v", err)
	}
}

// A checkpoint that cannot be written pauses the scan. Ending it was saved as
// the outcome of the scan, which a resumed scan could only repeat.
func TestUnsavedCheckpointPausesTheScan(t *testing.T) {
	setCheckpointRetryWaits(t, time.Millisecond)
	dir := t.TempDir()
	events := make(chan Event, 64)
	a := checkpointTestAgent(t, dir, events)
	if _, err := a.RestoreExecutionCheckpoint(); err != nil {
		t.Fatal(err)
	}
	repair := blockCheckpoint(t, dir, "execution.json")
	a.Run([]string{"https://disk.invalid"}, "test")
	if last := lastEvent(t, events); last.Type != "paused" || !last.Aborted || last.AbortReason != "checkpoint_write_failed" || last.Content != NotSavedMessage {
		t.Fatalf("last event = %+v", last)
	}
	if a.terminalOutcome.Load() != nil {
		t.Fatal("the pause was kept as the final outcome of the scan")
	}

	repair()
	resumed := checkpointTestAgent(t, dir, make(chan Event, 64))
	if _, err := resumed.RestoreExecutionCheckpoint(); err != nil || resumed.terminalOutcome.Load() != nil {
		t.Fatalf("the scan cannot go on: %v", err)
	}
}

// The findings are saved when a scan starts or resumes. A failure there used to
// end the scan as one whose checkpoint is damaged.
func TestUnsavedFindingsPauseTheScan(t *testing.T) {
	// The name of a temporary file does not fit this folder's path any more, so
	// existing files can be read and new ones cannot be written.
	dir := t.TempDir()
	for len(dir) < 4070 {
		dir = filepath.Join(dir, strings.Repeat("d", min(200, 4074-len(dir))))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Skipf("no long paths here: %v", err)
	}
	events := make(chan Event, 64)
	a := checkpointTestAgent(t, dir, events)
	a.Run([]string{"https://disk.invalid"}, "test")
	if last := lastEvent(t, events); last.Type != "paused" || last.AbortReason != "checkpoint_write_failed" {
		t.Fatalf("last event = %+v", last)
	}
}

func TestStopEndsTheWaitForACheckpoint(t *testing.T) {
	setCheckpointRetryWaits(t, time.Hour)
	dir := t.TempDir()
	events := make(chan Event, 64)
	a := checkpointTestAgent(t, dir, events)
	a.state = NewScanState()
	blockCheckpoint(t, dir, "execution.json")
	done := make(chan bool, 1)
	go func() { done <- a.checkpointOrStop() }()
	time.AfterFunc(50*time.Millisecond, a.Stop)
	select {
	case ok := <-done:
		if ok {
			t.Fatal("the scan goes on without a saved checkpoint")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting for the disk")
	}
	if last := lastEvent(t, events); last.Type != "finished" || !last.Resumable {
		t.Fatalf("last event = %+v", last)
	}
}

// A specialist agent that could not save its progress has not finished its task:
// the resumed scan runs it again.
func TestUnsavedCheckpointLeavesDelegatedWorkToTheResumedScan(t *testing.T) {
	setCheckpointRetryWaits(t, time.Millisecond)
	dir := t.TempDir()
	a := checkpointTestAgent(t, dir, make(chan Event, 256))
	if _, err := a.RestoreExecutionCheckpoint(); err != nil {
		t.Fatal(err)
	}
	blockCheckpoint(t, dir, "execution-budget.json")
	if result, err := a.registry.Execute("spawn_agent", map[string]string{"name": "specialist", "task": "test account boundaries"}); err != nil || result.Error != "" {
		t.Fatalf("spawn: %+v, %v", result, err)
	}
	if !a.WaitForDelegatedAgents(30 * time.Second) {
		t.Fatal("the specialist is still running")
	}
	saved, err := os.ReadFile(filepath.Join(dir, "execution-graph.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(saved), `"status":"failed"`) || !strings.Contains(string(saved), `"error":"parent scan stopped"`) {
		t.Fatalf("saved specialist: %s", saved)
	}
}

// The pause is the only thing that tells the server not to end the scan, so it
// waits for room in a full event channel.
func TestPauseEventIsNotDropped(t *testing.T) {
	events := make(chan Event, 1)
	a := &Agent{events: events}
	a.emit(Event{Type: "message"})
	go a.emit(Event{Type: "paused"})
	time.Sleep(50 * time.Millisecond)
	<-events
	select {
	case evt := <-events:
		if evt.Type != "paused" {
			t.Fatalf("event = %+v", evt)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pause was dropped")
	}
}
