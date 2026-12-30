package agent

import (
	"testing"
	"time"
)

// firstStop steps through a day of a clock in 5-second steps, as the watchdog
// would look at it, and returns when it would stop the scan.
func firstStop(c *idleClock, start time.Time, limit time.Duration, commandAt func(time.Duration) bool) (time.Duration, bool) {
	running := false
	for t := time.Duration(0); t < 24*time.Hour; t += 5 * time.Second {
		now := start.Add(t)
		switch want := commandAt(t); {
		case want && !running:
			c.commandStarted(now)
		case !want && running:
			c.commandEnded(now)
		}
		running = commandAt(t)
		if c.untilStop(now, limit) == 0 {
			return t, true
		}
	}
	return 0, false
}

// One model turn can hold many long commands. With the command allowance used
// up, back-to-back commands kept the watchdog waiting for hours without any
// evidence.
func TestWatchdogStopsAfterBackToBackCommands(t *testing.T) {
	const limit = time.Hour
	start := time.Now()
	var c idleClock
	c.restart(start)
	commandAt := func(t time.Duration) bool {
		if t < maxCommandCredit {
			return true // uses up the allowance
		}
		if t < 85*time.Minute {
			return false
		}
		// 29-minute commands with 5-second gaps from minute 85 on.
		return (t-85*time.Minute)%(29*time.Minute+5*time.Second) < 29*time.Minute
	}
	got, stopped := firstStop(&c, start, limit, commandAt)
	// The idle time reaches the limit at minute 90 (30 of the 90 were command
	// time). The commands then running get maxIdleOverrun, not more.
	if !stopped || got > limit+maxCommandCredit+maxIdleOverrun+5*time.Second {
		t.Fatalf("stopped=%v after %s, want a stop by %s", stopped, got, limit+maxCommandCredit+maxIdleOverrun)
	}
}

// A command that runs when the idle time runs out still gets to finish, and the
// agent gets the grace after it.
func TestWatchdogStillLetsOneCommandFinish(t *testing.T) {
	const limit = time.Hour
	start := time.Now()
	var c idleClock
	c.restart(start)
	commandAt := func(t time.Duration) bool {
		return t < maxCommandCredit || (t >= 85*time.Minute && t < 114*time.Minute)
	}
	got, stopped := firstStop(&c, start, limit, commandAt)
	if !stopped || got < 114*time.Minute+idleStopGrace || got > 114*time.Minute+idleStopGrace+5*time.Second {
		t.Fatalf("stopped=%v after %s, want just after %s", stopped, got, 114*time.Minute+idleStopGrace)
	}
}

// A command that starts just before the limit runs its full time, plus the
// 30-second tick on which it is killed, and still leaves the grace after it.
func TestCommandCrossingTheLimitKeepsItsGrace(t *testing.T) {
	const limit = time.Hour
	for _, startsBefore := range []time.Duration{5 * time.Second, time.Minute} {
		start := time.Now()
		var c idleClock
		c.restart(start)
		commandStart := maxCommandCredit + limit - startsBefore
		commandEnd := commandStart + watchdogProcessMaxDuration + 20*time.Second
		commandAt := func(t time.Duration) bool {
			return t < maxCommandCredit || (t >= commandStart && t < commandEnd)
		}
		got, stopped := firstStop(&c, start, limit, commandAt)
		if !stopped || got < commandEnd+idleStopGrace {
			t.Fatalf("command started %s before the limit, ended at %s: stopped=%v at %s, want after %s",
				startsBefore, commandEnd, stopped, got, commandEnd+idleStopGrace)
		}
	}
}

// The grace after a command does not reach past the end of the overrun.
func TestGraceEndsWithTheOverrun(t *testing.T) {
	const limit = time.Hour
	start := time.Now()
	var c idleClock
	c.restart(start)
	overdue := start.Add(2 * time.Hour)
	c.commandStarted(overdue)
	if got := c.untilStop(overdue, limit); got != idleRecheck {
		t.Fatalf("overdue with a command running: look again in %s, want %s", got, idleRecheck)
	}
	ended := overdue.Add(maxIdleOverrun - 30*time.Second)
	c.commandEnded(ended)
	if got := c.untilStop(ended, limit); got != 30*time.Second {
		t.Fatalf("command ended 30 s before the overrun ends: look again in %s, want 30s", got)
	}
}

// A skip given back after new evidence must not give back another agent's
// skip counted since.
func TestGivingBackASkipAfterEvidenceKeepsOtherSkips(t *testing.T) {
	b := newScanBudget()
	firstUnder, ok := b.reserveStuckAdvance(3)
	if !ok {
		t.Fatal("first skip refused")
	}
	b.progress.Add(1)
	if _, ok := b.reserveStuckAdvance(3); !ok {
		t.Fatal("skip after evidence refused")
	}
	b.releaseStuckAdvance(firstUnder)
	if b.stuckAdvances != 1 {
		t.Fatalf("%d skips counted, want the one made after the evidence", b.stuckAdvances)
	}
}

func TestEvidenceEndsTheOverrun(t *testing.T) {
	const limit = time.Hour
	start := time.Now()
	var c idleClock
	c.restart(start)
	c.commandStarted(start.Add(2 * time.Hour))
	if got := c.untilStop(start.Add(2*time.Hour), limit); got != idleRecheck {
		t.Fatalf("overdue with a command running: look again in %s, want %s", got, idleRecheck)
	}
	// Evidence just before the overrun ends; the command runs on after it.
	c.restart(start.Add(2*time.Hour + maxIdleOverrun - time.Minute))
	c.commandEnded(start.Add(2*time.Hour + maxIdleOverrun + time.Minute))
	c.commandStarted(start.Add(2*time.Hour + maxIdleOverrun + time.Minute))
	if got := c.untilStop(start.Add(2*time.Hour+maxIdleOverrun+time.Minute), limit); got != limit {
		t.Fatalf("after new evidence: look again in %s, want %s", got, limit)
	}
	if !c.overdueAt.IsZero() {
		t.Fatal("new evidence left the overrun running")
	}
}

func TestIdleLimitSkipsOnlyLaterLongCommands(t *testing.T) {
	a := idleScan(t, 60)
	if a.idleLimitSkips(1, "terminal_execute") {
		t.Fatal("a command was skipped while idle time was left")
	}
	a.scanBudget.idle.progressAt = time.Now().Add(-2 * time.Hour)
	for _, c := range []struct {
		i    int
		tool string
		want bool
	}{
		{0, "terminal_execute", false}, // the first call of a turn always runs
		{1, "terminal_execute", true},
		{2, "batch_exec", true},
		{1, "report_vulnerability", false}, // short, and may record evidence
		{1, "update_plan", false},
		{1, "http_request", false},
	} {
		if got := a.idleLimitSkips(c.i, c.tool); got != c.want {
			t.Errorf("call %d (%s): skip=%v, want %v", c.i, c.tool, got, c.want)
		}
	}
}

// Every skip restarts the one idle clock that all agents share, so the limit on
// skips in a row is for the whole scan. Counted per agent, four agents with
// their own plans skipped twelve tasks without any evidence.
func TestStuckAdvanceLimitIsScanWide(t *testing.T) {
	shared := newScanBudget()
	var agents []*Agent
	for i := 0; i < 4; i++ {
		a, _ := stuckAgent(t, true, 3, 5)
		a.scanBudget = shared
		agents = append(agents, a)
	}
	advances := 0
	for round := 0; round < 5; round++ {
		for _, a := range agents {
			a.state.ProgressIdleIterations = semanticNonProgressLimit
			if a.semanticLivenessCheck().StopReason == "" {
				advances++
			}
			for _, task := range a.state.Plan.Tasks {
				if task.Status == TaskPending {
					task.Status = TaskActive
					break
				}
			}
		}
	}
	if advances != 3 {
		t.Fatalf("%d skips in a row without evidence, want 3", advances)
	}
	// New evidence from any agent allows skips again.
	shared.progress.Add(1)
	if !agents[0].tryAdvancePastStuck() {
		t.Fatal("no skip after new evidence")
	}
}

func TestStuckAdvanceIsGivenBackWhenNothingIsLeft(t *testing.T) {
	shared := newScanBudget()
	empty, _ := stuckAgent(t, true, 3, 0) // only the stalled task, nothing to move on to
	empty.scanBudget = shared
	if empty.tryAdvancePastStuck() {
		t.Fatal("advanced with nothing left to move on to")
	}
	if shared.stuckAdvances != 0 {
		t.Fatalf("a skip that did not happen was counted (%d)", shared.stuckAdvances)
	}
}

func TestSkipCountAndCommandAllowanceSurviveAResume(t *testing.T) {
	budget := newScanBudget()
	now := time.Now()
	budget.progress.Store(5)
	budget.idle.restart(now.Add(-30 * time.Minute))
	budget.idle.commandStarted(now.Add(-25 * time.Minute))
	budget.idle.commandEnded(now.Add(-5 * time.Minute))
	for i := 0; i < 2; i++ {
		if _, ok := budget.reserveStuckAdvance(3); !ok {
			t.Fatal("setup: skip refused")
		}
	}
	dir := t.TempDir()
	if err := budget.saveCheckpoint(dir, "resume-limits"); err != nil {
		t.Fatal(err)
	}
	resumed := newScanBudget()
	if err := resumed.loadCheckpoint(dir, "resume-limits"); err != nil {
		t.Fatal(err)
	}
	_, third := resumed.reserveStuckAdvance(3)
	_, fourth := resumed.reserveStuckAdvance(3)
	if !third || fourth {
		t.Fatalf("after a resume: third skip allowed=%v, fourth allowed=%v; want true, false", third, fourth)
	}
	if idle := resumed.idle.idle(time.Now()); idle < 9*time.Minute || idle > 11*time.Minute {
		t.Fatalf("resumed with %s idle time, want about 10m", idle)
	}
	// 20 of the 30 minutes of command allowance were used before the resume.
	resumed.idle.commandStarted(time.Now())
	if idle := resumed.idle.idle(time.Now().Add(30 * time.Minute)); idle < 29*time.Minute || idle > 31*time.Minute {
		t.Fatalf("after a 30-minute command the scan is idle for %s, want about 30m", idle)
	}
}
