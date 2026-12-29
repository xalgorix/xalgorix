package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

func TestIdleClock(t *testing.T) {
	start := time.Now()
	at := func(minutes float64) time.Time { return start.Add(time.Duration(minutes * float64(time.Minute))) }
	for name, c := range map[string]struct {
		run  func(*idleClock)
		now  float64
		want float64
	}{
		"plain":                {func(*idleClock) {}, 20, 20},
		"provider wait":        {func(c *idleClock) { c.pause(at(5), 3*time.Minute) }, 20, 17},
		"still waiting":        {func(c *idleClock) { c.pause(at(0), 3*time.Minute) }, 1, 0},
		"agents wait together": {func(c *idleClock) { c.pause(at(5), 3*time.Minute); c.pause(at(5), 3*time.Minute) }, 20, 17},
		"waits overlap":        {func(c *idleClock) { c.pause(at(5), 3*time.Minute); c.pause(at(6), 3*time.Minute) }, 20, 16},
		"command":              {func(c *idleClock) { c.commandStarted(at(5)); c.commandEnded(at(12)) }, 20, 13},
		"command runs":         {func(c *idleClock) { c.commandStarted(at(5)) }, 20, 5},
		"commands overlap": {func(c *idleClock) {
			c.commandStarted(at(5))
			c.commandStarted(at(6))
			c.commandEnded(at(8))
			c.commandEnded(at(10))
		}, 20, 15},
		"commands use up the credit": {func(c *idleClock) {
			for m := 0.0; m < 60; m += 10 {
				c.commandStarted(at(m))
				c.commandEnded(at(m + 9))
			}
		}, 60, 30},
		"evidence starts again":         {func(c *idleClock) { c.commandStarted(at(1)); c.commandEnded(at(9)); c.restart(at(10)) }, 20, 10},
		"evidence while a command runs": {func(c *idleClock) { c.commandStarted(at(1)); c.restart(at(10)) }, 20, 0},
	} {
		t.Run(name, func(t *testing.T) {
			var clock idleClock
			clock.restart(start)
			c.run(&clock)
			if got := clock.idle(at(c.now)).Minutes(); got < c.want-0.01 || got > c.want+0.01 {
				t.Fatalf("idle for %.1f min, want %.1f", got, c.want)
			}
		})
	}
}

// A scan of a large target can spend more than the whole idle limit in one
// command. The watchdog waits for it, and lets the agent act on the result.
func TestWatchdogWaitsForARunningCommand(t *testing.T) {
	const limit = 10 * time.Minute
	start := time.Now()
	var c idleClock
	c.restart(start)
	c.commandStarted(start)
	late := start.Add(maxCommandCredit + limit + time.Minute)
	if got := c.untilStop(late, limit); got != idleRecheck {
		t.Fatalf("running command: look again in %s, want %s", got, idleRecheck)
	}
	c.commandEnded(late)
	if got := c.untilStop(late, limit); got != idleStopGrace {
		t.Fatalf("just ended: look again in %s, want %s", got, idleStopGrace)
	}
	if got := c.untilStop(late.Add(idleStopGrace), limit); got != 0 {
		t.Fatalf("nothing left to wait for, but the scan goes on for %s", got)
	}
}

func idleScan(t *testing.T, limitSec int) *Agent {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg := &config.Config{MaxNonProgressSec: limitSec, AdvancePastStuckTasks: true}
	return &Agent{ctx: ctx, cancel: cancel, cfg: cfg, client: llm.NewClient(cfg), state: NewScanState(), scanBudget: newScanBudget(), events: make(chan Event, 4)}
}

func TestIdleScanIsNotStoppedInsideACommand(t *testing.T) {
	a := idleScan(t, 60)
	a.scanBudget.idle.progressAt = time.Now().Add(-3 * time.Hour)
	done := a.trackCommand("terminal_execute")
	defer a.startSemanticWatchdog()()
	select {
	case <-a.ctx.Done():
		t.Fatal("the scan was stopped while a command was running")
	case <-time.After(100 * time.Millisecond):
	}
	done()
	if a.idleExpired() {
		t.Fatal("a running scan is marked as stopped")
	}
}

// Waiting for a delegated agent that does nothing must not keep a scan alive.
func TestIdleScanStopsWhileWaitingForAnAgent(t *testing.T) {
	a := idleScan(t, 60)
	a.scanBudget.idle.progressAt = time.Now().Add(-3 * time.Hour)
	defer a.trackCommand("wait_agent")()
	defer a.startSemanticWatchdog()()
	select {
	case <-a.ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the scan was not stopped")
	}
	a.emitContextStop()
	if event := <-a.events; event.AbortReason != "stuck_loop_limit" || event.Resumable {
		t.Fatalf("an idle scan ended as %+v", event)
	}
}

func TestShutdownOfAnIdleScanStaysResumable(t *testing.T) {
	a := idleScan(t, 60)
	a.scanBudget.idle.progressAt = time.Now().Add(-3 * time.Hour)
	a.cancel()
	a.emitContextStop()
	if event := <-a.events; !event.Resumable || event.Aborted {
		t.Fatalf("a shutdown ended the scan for good: %+v", event)
	}
}

// While several agents wait for the model provider the clock used to run ahead
// of the real time, and the scan could not be resumed from what it then saved.
func TestScanResumesAfterAgentsWaitedForTheProvider(t *testing.T) {
	budget := newScanBudget()
	budget.idle.restart(time.Now().Add(-5 * time.Second))
	for i := 0; i < 4; i++ {
		a := &Agent{state: NewScanState(), scanBudget: budget}
		a.pauseIdleClock(time.Minute)
	}
	dir := t.TempDir()
	if err := budget.saveCheckpoint(dir, "waited"); err != nil {
		t.Fatal(err)
	}
	resumed := newScanBudget()
	if err := resumed.loadCheckpoint(dir, "waited"); err != nil {
		t.Fatalf("resume refused: %v", err)
	}
	if idle := resumed.idle.idle(time.Now()); idle > time.Minute {
		t.Fatalf("resumed with %s idle time", idle)
	}
}

func TestResumeAcceptsAClockSavedAheadOfTime(t *testing.T) {
	dir := t.TempDir()
	savedAt := time.Now().Add(-time.Hour)
	data, err := json.Marshal(budgetCheckpoint{Version: executionCheckpointVersion, ScanID: "ahead", Iterations: 7, UpdatedAt: savedAt, ProgressAt: savedAt.Add(50 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "execution-budget.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	b := newScanBudget()
	if err := b.loadCheckpoint(dir, "ahead"); err != nil {
		t.Fatalf("resume refused: %v", err)
	}
	if idle := b.idle.idle(time.Now()); idle > time.Minute || b.iterationCount() != 7 {
		t.Fatalf("resumed with %s idle time and %d turns", idle, b.iterationCount())
	}
}

func TestCommandTimeIsStillLeftOutAfterAResume(t *testing.T) {
	budget := newScanBudget()
	now := time.Now()
	budget.idle.restart(now.Add(-30 * time.Minute))
	budget.idle.commandStarted(now.Add(-25 * time.Minute))
	budget.idle.commandEnded(now.Add(-5 * time.Minute))
	dir := t.TempDir()
	if err := budget.saveCheckpoint(dir, "commands"); err != nil {
		t.Fatal(err)
	}
	resumed := newScanBudget()
	if err := resumed.loadCheckpoint(dir, "commands"); err != nil {
		t.Fatal(err)
	}
	if idle := resumed.idle.idle(time.Now()); idle < 9*time.Minute || idle > 11*time.Minute {
		t.Fatalf("resumed with %s idle time, want about 10m", idle)
	}
}

// Skipping a stalled task is not evidence. It was counted as such, so the limit
// on skips in a row never applied and a blocked scan could skip its whole plan.
func TestSkippingAStalledTaskIsNotProgress(t *testing.T) {
	a := idleScan(t, 0)
	sctx := scanctx.New("skip-is-not-progress", t.TempDir())
	t.Cleanup(sctx.Close)
	a.scanCtx = sctx
	a.cfg.MaxStuckAdvances = 3
	a.state.Plan = NewPlan()
	for i := 0; i < 12; i++ {
		a.state.Plan.add(&Task{ID: fmt.Sprintf("t%d", i), Phase: 8, VulnClass: "sqli", Endpoint: fmt.Sprintf("/p%d", i), Status: TaskPending})
	}
	skipped := func() (n int) {
		for _, task := range a.state.Plan.Tasks {
			if task.Disposition == DispositionBlockedNoProgress {
				n++
			}
		}
		return n
	}
	for turn := 0; turn < 12*semanticNonProgressLimit; turn++ {
		active := false
		for _, task := range a.state.Plan.Tasks {
			active = active || task.Status == TaskActive
		}
		for _, task := range a.state.Plan.Tasks {
			if !active && task.Status == TaskPending {
				task.Status, active = TaskActive, true
			}
		}
		a.updateAssessmentProgress()
		if a.semanticLivenessCheck().StopReason != "" {
			if got := skipped(); got != 3 {
				t.Fatalf("stopped after skipping %d tasks, want 3", got)
			}
			return
		}
	}
	t.Fatalf("a scan that never finds anything went through its whole plan (%d skipped)", skipped())
}
