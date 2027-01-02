package agent

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/storage"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

const executionCheckpointVersion = 1

type executionCheckpoint struct {
	Version   int                 `json:"version"`
	ScanID    string              `json:"scan_id"`
	AgentID   string              `json:"agent_id"`
	UpdatedAt time.Time           `json:"updated_at"`
	State     *ScanState          `json:"state"`
	Terminal  *terminalCheckpoint `json:"terminal,omitempty"`
}

type terminalCheckpoint struct {
	Content string `json:"content"`
	Aborted bool   `json:"aborted"`
	Reason  string `json:"reason,omitempty"`
}

type budgetCheckpoint struct {
	Version       int             `json:"version"`
	ScanID        string          `json:"scan_id"`
	StartedAt     time.Time       `json:"started_at"`
	Iterations    int             `json:"iterations"`
	ToolCalls     int             `json:"tool_calls"`
	Tokens        int             `json:"tokens"`
	Progress      int             `json:"progress"`
	ProgressFacts map[string]bool `json:"progress_facts,omitempty"`
	ProgressAt    time.Time       `json:"progress_at,omitempty"`
	UpdatedAt     time.Time       `json:"updated_at,omitempty"`
	// CommandCredit is the running-command time already left out of the idle
	// period, so a resume does not grant the allowance again.
	CommandCredit time.Duration `json:"command_credit,omitempty"`
	// StuckAdvances and StuckAdvancesProgress carry the scan-wide count of
	// stalled tasks skipped in a row.
	StuckAdvances         int   `json:"stuck_advances,omitempty"`
	StuckAdvancesProgress int64 `json:"stuck_advances_progress,omitempty"`
}

// UnmarshalJSON rebuilds the executable index; serialized task data alone
// cannot answer update_plan lookups after a restart.
func (p *Plan) UnmarshalJSON(data []byte) error {
	type wire Plan
	var saved wire
	if err := json.Unmarshal(data, &saved); err != nil {
		return err
	}
	restored := NewPlan()
	for _, task := range saved.Tasks {
		if task == nil || !restored.add(task) {
			return fmt.Errorf("invalid or duplicate checkpoint task")
		}
		switch task.Status {
		case TaskPending, TaskActive, TaskCompleted, TaskSkipped:
		default:
			return fmt.Errorf("invalid checkpoint task status %q", task.Status)
		}
	}
	*p = *restored
	return nil
}

func (a *Agent) executionCheckpointPath() string {
	if a.scanCtx == nil || a.scanCtx.ScanDir == "" {
		return ""
	}
	if a.delegatedAgentID == "" {
		return filepath.Join(a.scanCtx.ScanDir, "execution.json")
	}
	name := fmt.Sprintf("execution-agent-%x.json", sha256.Sum256([]byte(a.delegatedAgentID)))
	return filepath.Join(a.scanCtx.ScanDir, name)
}

// SetResumeBudget conservatively seeds legacy scans whose executable state
// was never checkpointed. It does not invent completed work from narrative.
func (a *Agent) SetResumeBudget(iterations, toolCalls, tokens int, startedAt string) {
	a.SetInitialIteration(iterations)
	if a.scanBudget == nil {
		return
	}
	if toolCalls > a.scanBudget.toolCallCount() {
		a.scanBudget.toolCalls.Store(int64(toolCalls))
	}
	if tokens > a.scanBudget.tokenCount() {
		a.scanBudget.tokens.Store(int64(tokens))
	}
	if started, err := time.Parse(time.RFC3339Nano, startedAt); err == nil {
		a.scanBudget.restoreStart(started)
	}
}

func (b *scanBudget) restoreStart(started time.Time) {
	if started.IsZero() {
		return
	}
	b.startOnce.Do(func() {})
	b.startedMu.Lock()
	if b.startedAt.IsZero() || started.Before(b.startedAt) {
		b.startedAt = started
	}
	b.startedMu.Unlock()
}

// saveCheckpoint queues the budget's state; see storage.WriteLater.
func (b *scanBudget) saveCheckpoint(dir, scanID string) (*storage.Write, error) {
	if b == nil {
		return nil, nil
	}
	b.persistMu.Lock()
	defer b.persistMu.Unlock()
	b.startedMu.RLock()
	started := b.startedAt
	b.startedMu.RUnlock()
	now := time.Now().UTC()
	progressAt := b.idle.progressAt
	var credit time.Duration
	if !progressAt.IsZero() {
		// The live clock runs ahead of now during a provider wait. Save the idle
		// time spent so far, which is what a resumed scan starts from.
		progressAt = now.Add(-b.idle.idle(now))
		credit = b.idle.credit(now)
	}
	data, err := json.Marshal(budgetCheckpoint{Version: executionCheckpointVersion, ScanID: scanID, StartedAt: started,
		Iterations: b.iterationCount(), ToolCalls: b.toolCallCount(), Tokens: b.tokenCount(),
		Progress: int(b.progress.Load()), ProgressFacts: b.progressFacts,
		ProgressAt: progressAt, UpdatedAt: now, CommandCredit: credit,
		StuckAdvances: b.stuckAdvances, StuckAdvancesProgress: b.stuckAdvancesProgress})
	if err != nil {
		return nil, err
	}
	return storage.WriteLater(filepath.Join(dir, "execution-budget.json"), data), nil
}

func (b *scanBudget) loadCheckpoint(dir, scanID string) error {
	if b == nil {
		return nil
	}
	b.persistMu.Lock()
	defer b.persistMu.Unlock()
	data, err := os.ReadFile(filepath.Join(dir, "execution-budget.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var saved budgetCheckpoint
	if err := json.Unmarshal(data, &saved); err != nil {
		return err
	}
	if saved.Version != executionCheckpointVersion || saved.ScanID != scanID || saved.Iterations < 0 || saved.ToolCalls < 0 || saved.Tokens < 0 || saved.Progress < 0 {
		return fmt.Errorf("invalid or incompatible budget checkpoint")
	}
	// A record may have captured an event newer than this ledger. Preserve the
	// larger spent allowance rather than granting it again after a crash.
	b.restoreStart(saved.StartedAt)
	b.iterations.Store(int64(max(saved.Iterations, b.iterationCount())))
	b.toolCalls.Store(int64(max(saved.ToolCalls, b.toolCallCount())))
	b.tokens.Store(int64(max(saved.Tokens, b.tokenCount())))
	b.progress.Store(int64(saved.Progress))
	b.progressFacts = saved.ProgressFacts
	if !saved.ProgressAt.IsZero() && !saved.UpdatedAt.IsZero() {
		// Retain spent active idle time without charging a paused server's downtime.
		// Earlier versions could save a clock that ran ahead during a provider
		// wait; that means no idle time was spent, not that the record is damaged.
		// The command allowance already used stays used.
		now := time.Now()
		credit := shorterOf(max(0, saved.CommandCredit), maxCommandCredit)
		b.idle.restart(now.Add(-max(0, saved.UpdatedAt.Sub(saved.ProgressAt))).Add(-credit))
		b.idle.commandsCredit = credit
	}
	if saved.StuckAdvances > 0 {
		b.stuckAdvances, b.stuckAdvancesProgress = saved.StuckAdvances, saved.StuckAdvancesProgress
	}
	return nil
}

// RestoreExecutionCheckpoint must run before source preparation or target
// activity. Missing legacy state is distinct from corrupt modern state.
func (a *Agent) RestoreExecutionCheckpoint() (bool, error) {
	if a.checkpointLoaded {
		return a.executionRestored, nil
	}
	path := a.executionCheckpointPath()
	if path == "" {
		a.checkpointLoaded = true
		return false, nil
	}
	if a.delegatedAgentID == "" {
		if err := reporting.RestoreContext(a.scanCtx.ID, a.scanCtx.ScanDir, a.resumeFindings); err != nil {
			return false, fmt.Errorf("restore reporting context: %w", err)
		}
		if err := a.scanBudget.loadCheckpoint(a.scanCtx.ScanDir, a.scanCtx.ID); err != nil {
			return false, fmt.Errorf("restore budget checkpoint: %w", err)
		}
		if err := a.scanCtx.Coverage.LoadCheckpoint(a.scanCtx.ScanDir); err != nil {
			return false, fmt.Errorf("restore coverage checkpoint: %w", err)
		}
		if a.ownsAgentGraph && a.agentGraph != nil {
			if err := a.agentGraph.RestoreCheckpoint(a.scanCtx.ScanDir); err != nil {
				return false, fmt.Errorf("restore agent-graph checkpoint: %w", err)
			}
		}
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		a.checkpointLoaded = true
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read execution checkpoint: %w", err)
	}
	state := NewScanState()
	saved := executionCheckpoint{State: state}
	if err := json.Unmarshal(data, &saved); err != nil {
		return false, fmt.Errorf("parse execution checkpoint: %w", err)
	}
	if saved.Version != executionCheckpointVersion || saved.ScanID != a.scanCtx.ID || saved.AgentID != a.delegatedAgentID || saved.State == nil {
		return false, fmt.Errorf("invalid or incompatible execution checkpoint")
	}
	state = saved.State
	state.ScanContextID = a.scanCtx.ID
	if saved.Terminal == nil {
		state.CompletionStatus = ""
		state.CompletionStopReason = ""
		state.FinishGateStallReleased = false
	}
	state.TargetUnresponsiveSince = time.Time{}
	state.ConsecutiveTargetErrors = 0
	// The provider-wait budget measures one continuous outage within a run.
	// A scan that paused because it ran out of that budget saves it spent;
	// restoring it would pause the resumed run on its very first rate-limited
	// request, before backing off or failing over to another pooled key.
	state.CumulativeRateLimitWait = 0
	state.ConsecutiveRateLimits = 0
	state.BrowserAuthContext = false
	state.ReconCoverage.Attempted = make(map[string]bool)
	state.ReconCoverage.ContentDiscoveryAttempts = make(map[string]bool)
	state.LastPlanBrief = "" // the fresh conversation still needs the restored plan
	a.state = state
	a.terminalOutcome.Store(saved.Terminal)
	a.initialIter = state.Iteration + 1
	a.executionRestored = true
	a.checkpointLoaded = true
	return true, nil
}

// Safe points run on the owning agent loop after a tool result's evidence has
// been validated. No event-consumer goroutine reads mutable plan data here.
// saveExecutionCheckpoint returns when everything is on the disk.
func (a *Agent) saveExecutionCheckpoint() error {
	return a.saveProgress(storage.UntilWritten)
}

// saveProgress waits up to limit for the disk. What is not written by then is
// waited for, and its failure reported, by the next save.
func (a *Agent) saveProgress(limit time.Duration) error {
	a.saveMu.Lock()
	defer a.saveMu.Unlock()
	a.updateAssessmentProgress()
	a.publishAssessmentSnapshot()
	path := a.executionCheckpointPath()
	if path == "" || a.state == nil {
		return nil
	}
	if err := storage.EnsureSecureDir(a.scanCtx.ScanDir); err != nil {
		return err
	}
	a.syncBudgetTokens()
	budget, err := a.scanBudget.saveCheckpoint(a.scanCtx.ScanDir, a.scanCtx.ID)
	if err != nil {
		return err
	}
	coverage, err := a.scanCtx.Coverage.SaveCheckpoint(a.scanCtx.ScanDir)
	if err != nil {
		return err
	}
	if a.ownsAgentGraph {
		if err := a.agentGraph.SaveCheckpoint(); err != nil {
			return err
		}
	}
	data, err := json.Marshal(executionCheckpoint{executionCheckpointVersion, a.scanCtx.ID, a.delegatedAgentID, time.Now().UTC(), a.state, a.terminalOutcome.Load()})
	if err != nil {
		return err
	}
	// The state goes last: it must not be newer than what it refers to.
	a.unsaved, err = storage.Settle(limit, append(a.unsaved, budget, coverage, storage.WriteLater(path, data))...)
	return err
}

// NotSavedMessage tells the operator why a scan paused that could not write its
// progress to disk.
const NotSavedMessage = "Scan paused: its progress could not be saved to disk. Free up disk space and resume the scan; saved findings are preserved."

// checkpointRetryWaits are the waits before the next attempts to save a
// checkpoint. A full disk is often cleared within a minute.
var checkpointRetryWaits = []time.Duration{time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second}

// checkpointOrStop saves the checkpoint and reports whether the scan goes on. A
// failed write is tried again a few times. If it keeps failing the scan pauses:
// the last saved checkpoint is still valid, so the scan can go on from there.
func (a *Agent) checkpointOrStop() bool {
	err := a.saveProgress(storage.Briefly)
	for _, wait := range checkpointRetryWaits {
		if err == nil {
			return true
		}
		log.Printf("[checkpoint] agent=%s save failed, next attempt in %s: %v", a.ID, wait, err)
		a.pauseIdleClock(wait)
		if a.waitOrStop(wait) {
			return false
		}
		err = a.saveExecutionCheckpoint()
	}
	if err != nil {
		a.pauseNotSaved(err)
		return false
	}
	return true
}

// pauseNotSaved pauses the scan because of a failed write. It does not report
// the scan as finished: that would be saved as the scan's outcome, and a resumed
// scan would only repeat it.
func (a *Agent) pauseNotSaved(err error) {
	log.Printf("[checkpoint] agent=%s pausing, progress could not be saved: %v", a.ID, err)
	a.emit(Event{Type: "paused", Content: NotSavedMessage, TotalTokens: a.syncBudgetTokens(), Aborted: true, AbortReason: "checkpoint_write_failed"})
	if a.cancel != nil {
		a.cancel()
	}
}

func (a *Agent) resumePlanContext() {
	if a.state.Plan != nil {
		var tasks strings.Builder
		for _, task := range a.state.Plan.Tasks {
			fmt.Fprintf(&tasks, "  %s: %s [phase %d, %s] %s\n", task.ID, task.Status, task.Phase, task.VulnClass, task.Title)
		}
		a.appendUserNudge("Execution checkpoint restored. Continue unfinished tasks using these exact IDs; completed tasks and validated recon/coverage remain authoritative. Re-establish live authentication before unfinished authenticated work. Use read_plan for stored notes and evidence requirements.\n" + tasks.String() + FormatPlan(a.state.Plan, nil))
	}
}

// SetResumeFindings supplies the legacy record fallback while the private
// finding checkpoint retains newer accepted reports and their identities.
func (a *Agent) SetResumeFindings(findings []reporting.Vulnerability) {
	a.resumeFindings = append([]reporting.Vulnerability(nil), findings...)
}
