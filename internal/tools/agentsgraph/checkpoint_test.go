package agentsgraph

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/storage"
)

func TestGraphCheckpointResumesUnfinishedIdentitiesOnce(t *testing.T) {
	dir := t.TempDir()
	saved := graphCheckpoint{Version: 1, Counter: 2, Delegated: 2, Agents: []savedAgent{
		{ID: "done", Name: "completed-lane", Task: "assigned task", Status: "completed", Result: "saved evidence"},
		{ID: "interrupted", Name: "remaining-lane", Task: "remaining task", Status: "running", Targets: []string{"https://example.invalid"}},
	}}
	data, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteAtomic(filepath.Join(dir, "execution-graph.json"), data); err != nil {
		t.Fatal(err)
	}
	runs := make(chan string, 3)
	g := NewWithConfig(context.Background(), 2, 1, func(_ context.Context, id, _ string, _ []string, _ string) (string, error) {
		runs <- id
		return "continued evidence", nil
	})
	t.Cleanup(g.Stop)
	if err := g.RestoreCheckpoint(dir); err != nil {
		t.Fatal(err)
	}
	if len(runs) != 0 {
		t.Fatal("restoration launched work before the root was ready")
	}
	g.ResumeCheckpointedWork()
	g.ResumeCheckpointedWork()
	if !g.WaitStopped(time.Second) {
		t.Fatal("restored lane did not complete")
	}
	if len(runs) != 1 || <-runs != "interrupted" || g.DelegationCount() != 2 {
		t.Fatal("completed work reran or restart reset lifetime admission")
	}
	done, ok := g.snapshot("done", false)
	if !ok || done.Result != "saved evidence" || done.Observed {
		t.Fatalf("completed uncollected result was lost: %+v", done)
	}
}

func TestAsyncCheckpointFailureRemainsVisibleAtRootSafePoint(t *testing.T) {
	dir := t.TempDir()
	g := NewWithConfig(context.Background(), 1, 1, nil)
	t.Cleanup(g.Stop)
	if err := g.RestoreCheckpoint(dir); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	g.persistPath = filepath.Join(dir, "unavailable", "execution-graph.json")
	if err := g.persistLocked(); err == nil {
		t.Fatal("expected unavailable checkpoint directory")
	}
	if err := os.Mkdir(filepath.Join(dir, "unavailable"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := g.persistLocked(); err != nil {
		t.Fatal(err)
	}
	g.mu.Unlock()
	if err := g.SaveCheckpoint(); err == nil {
		t.Fatal("a later write hid the earlier asynchronous durability failure")
	}
}

// blockGraphWrites makes every write of the graph fail until it is repaired.
func blockGraphWrites(t *testing.T, g *Graph) (repair func()) {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	path := g.persistPath
	g.persistPath = filepath.Join(filepath.Dir(path), "unavailable", "execution-graph.json")
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.persistPath = path
	}
}

// A failure is reported once. It used to be reported forever, so trying again
// was useless and one failed write ended the scan.
func TestCheckpointCanBeSavedAfterAFailure(t *testing.T) {
	g := NewWithConfig(context.Background(), 1, 1, nil)
	t.Cleanup(g.Stop)
	if err := g.RestoreCheckpoint(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	repair := blockGraphWrites(t, g)
	for range 2 {
		if err := g.SaveCheckpoint(); err == nil {
			t.Fatal("the failed write was not reported")
		}
	}
	repair()
	if err := g.SaveCheckpoint(); err != nil {
		t.Fatalf("the checkpoint cannot be saved any more: %v", err)
	}
}

// The scan waits for its specialist agents before it finishes, so a failed write
// must not leave one behind that never runs.
func TestFailedWriteLeavesNoAgentBehind(t *testing.T) {
	release := make(chan struct{})
	g := NewWithConfig(context.Background(), 3, 1, func(context.Context, string, string, []string, string) (string, error) {
		<-release
		return "evidence", nil
	})
	t.Cleanup(g.Stop)
	if err := g.RestoreCheckpoint(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	spawn := func(name string) string {
		t.Helper()
		result, err := g.spawnAgent(map[string]string{"name": name, "task": "test account boundaries"})
		if err != nil {
			t.Fatal(err)
		}
		id, _ := result.Metadata["agent_id"].(string)
		return id
	}
	running, queued := spawn("running"), spawn("queued")
	if running == "" || queued == "" {
		t.Fatal("the agents were not accepted")
	}
	repair := blockGraphWrites(t, g)
	if id := spawn("refused"); id != "" {
		t.Fatal("an agent that could not be saved was accepted")
	}
	close(release)
	if !g.WaitStopped(5*time.Second) || g.RunningCount() != 0 {
		t.Fatal("an agent never ran")
	}
	repair()
	for _, id := range []string{running, queued} {
		if state, ok := g.snapshot(id, false); !ok || state.Status != "completed" {
			t.Errorf("agent = %+v", state)
		}
	}
	if g.DelegationCount() != 2 {
		t.Errorf("a refused agent used up the allowance: %d", g.DelegationCount())
	}
}

// The same holds for the agents a resumed scan starts again.
func TestFailedWriteDoesNotKeepAResumedAgentWaiting(t *testing.T) {
	dir := t.TempDir()
	data, err := json.Marshal(graphCheckpoint{Version: 1, Counter: 1, Delegated: 1, Agents: []savedAgent{
		{ID: "interrupted", Name: "remaining-lane", Task: "remaining task", Status: "running"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.WriteAtomic(filepath.Join(dir, "execution-graph.json"), data); err != nil {
		t.Fatal(err)
	}
	g := NewWithConfig(context.Background(), 1, 1, func(context.Context, string, string, []string, string) (string, error) {
		return "evidence", nil
	})
	t.Cleanup(g.Stop)
	if err := g.RestoreCheckpoint(dir); err != nil {
		t.Fatal(err)
	}
	blockGraphWrites(t, g)
	g.ResumeCheckpointedWork()
	if !g.WaitStopped(5 * time.Second) {
		t.Fatal("the agent is still running")
	}
	if state, ok := g.snapshot("interrupted", false); !ok || state.Status != "completed" {
		t.Fatalf("agent = %+v", state)
	}
}
