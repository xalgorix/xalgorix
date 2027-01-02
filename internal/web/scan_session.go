package web

import (
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/methodology"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/tools/notes"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

// vulnNotificationDetails renders the Markdown body pushed to Telegram/Discord
// for a reported vulnerability. It includes the concrete exploitation evidence
// (proof + verification method + verified/manual-review status) that
// report_vulnerability's gates guarantee for actionable findings — without it
// every alert reads like an unsubstantiated claim and gets treated as a false
// positive (issue #429). Fields are written only when present, mirroring the
// PDF report's evidence section.
func vulnNotificationDetails(vs VulnSummary) string {
	var details strings.Builder
	details.WriteString(fmt.Sprintf("**%s**\n\n", vs.Title))
	if vs.Description != "" {
		details.WriteString(fmt.Sprintf("📝 **Description:**\n%s\n\n", vs.Description))
	}
	if vs.Endpoint != "" {
		details.WriteString(fmt.Sprintf("🔗 **Endpoint:** `%s`\n", vs.Endpoint))
	}
	if vs.Method != "" {
		details.WriteString(fmt.Sprintf("📡 **Method:** `%s`\n", vs.Method))
	}
	if vs.CVE != "" {
		details.WriteString(fmt.Sprintf("🏷️ **CVE:** `%s`\n", vs.CVE))
	}
	details.WriteString(fmt.Sprintf("📊 **CVSS:** `%.1f` | **Severity:** `%s`\n\n", vs.CVSS, strings.ToUpper(vs.Severity)))
	if vs.Impact != "" {
		details.WriteString(fmt.Sprintf("💥 **Impact:**\n%s\n\n", vs.Impact))
	}
	if vs.TechnicalAnalysis != "" {
		details.WriteString(fmt.Sprintf("🔬 **Technical Analysis:**\n%s\n\n", vs.TechnicalAnalysis))
	}
	if vs.PoCDescription != "" {
		details.WriteString(fmt.Sprintf("🧪 **PoC:**\n%s\n", vs.PoCDescription))
	}
	if vs.PoCScript != "" {
		details.WriteString(fmt.Sprintf("```\n%s\n```\n\n", truncateForNotification(vs.PoCScript, 800)))
	}
	// Exploitation evidence — the concrete proof (extracted data, command
	// output like `uid=0(root)`, reflected payload) that distinguishes a real
	// finding from an unsubstantiated claim. This is the fix for issue #429.
	if vs.ExploitationProof != "" {
		details.WriteString(fmt.Sprintf("🔓 **Exploitation Proof:**\n```\n%s\n```\n\n", truncateForNotification(vs.ExploitationProof, 800)))
	}
	if vs.VerificationMethod != "" {
		status := "unverified — needs manual review"
		if vs.Verified {
			status = "verified — independently reproduced"
		}
		details.WriteString(fmt.Sprintf("✅ **Verified via:** `%s` (%s)\n\n", vs.VerificationMethod, status))
	}
	if vs.Remediation != "" {
		details.WriteString(fmt.Sprintf("🛡️ **Remediation:**\n%s", vs.Remediation))
	}
	return details.String()
}

// truncateForNotification caps a code/proof block at maxBytes without splitting
// a multi-byte UTF-8 rune (so the notification never carries invalid bytes),
// appending a truncation marker when it trims.
func truncateForNotification(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	// Back up to a rune boundary.
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "\n... (truncated)"
}

// shouldFailInstanceOnAbort reports whether an LLM-abort (no-tool / empty /
// repeated-error / rate-limit) in THIS session may mark the whole scan
// instance failed.
//
// Only a top-level single/DAST scan qualifies. A wildcard scan runs a discovery
// session plus one session per subdomain, and every one of them shares the
// parent instance ID: Phase 1 discovery normally ends with a no-tool abort
// after it has already enumerated the subdomains, and a single subdomain
// session can abort while hundreds more are still queued. Failing the instance
// from any wildcard sub-session marks a scan that is still actively running as
// "failed" (and wrongly refunds it). Wildcard parent status is decided by the
// orchestrator, so those sessions must fall through to the normal finalize.
func shouldFailInstanceOnAbort(scanMode, parentTarget string, discoveryMode bool) bool {
	if strings.EqualFold(strings.TrimSpace(scanMode), "wildcard") {
		return false
	}
	if discoveryMode {
		return false
	}
	if strings.TrimSpace(parentTarget) != "" {
		return false
	}
	return true
}

// registerSessionAgent is the single admission transition shared with exact
// stop. If registration wins, stop sees and stops this agent. If stop wins,
// status is already terminal and no session can be published or run afterward.
func (s *Server) registerSessionAgent(sess *scanSession, sctx *scanctx.ScanContext, agnt *agent.Agent) bool {
	if sess.instanceID != "" {
		admitted := false
		err := s.retryWrite(sess, func() (err error) {
			admitted, err = s.admitSession(sess, sctx, agnt)
			return err
		})
		if err != nil {
			s.pauseNotSaved(sess, "work admission", err)
			if sess.abortReason != "" {
				s.setInstanceEnd(sess.instanceID, "paused", sess.abortReason, time.Now().Format(time.RFC3339))
			}
		}
		if !admitted {
			return false
		}
	}

	s.mu.Lock()
	s.currentScanID = sess.id
	s.currentAgents[sess.id] = agnt
	s.mu.Unlock()
	return true
}

// admitSession publishes the session on its running instance and saves that its
// work starts. It returns false if the scan was stopped before, and an error if
// the write failed.
func (s *Server) admitSession(sess *scanSession, sctx *scanctx.ScanContext, agnt *agent.Agent) (bool, error) {
	// Exact stop and work admission share dispatchMu. If admission wins, its
	// positive evidence is durable before any target work starts. If stop
	// wins, the terminal status is visible before this session can publish.
	s.dispatchMu.Lock()
	defer s.dispatchMu.Unlock()
	s.instancesMu.RLock()
	inst := s.instances[sess.instanceID]
	if inst == nil {
		s.instancesMu.RUnlock()
		return false, nil
	}
	inst.mu.Lock()
	if inst.Status != "running" || sess.canceled() {
		inst.mu.Unlock()
		s.instancesMu.RUnlock()
		return false, nil
	}
	inst.sctx = sctx
	inst.agent = agnt
	inst.scanDir = sess.scanDir
	startedBefore := inst.WorkStarted
	inst.WorkStarted = true
	inst.mu.Unlock()
	s.instancesMu.RUnlock()

	// Positive work admission must survive a process restart before any
	// source preparation or target activity begins. dispatchMu remains held,
	// so exact stop cannot be overwritten by this running snapshot.
	if err := s.persistExactInstanceSnapshotLocked(inst); err != nil {
		inst.mu.Lock()
		inst.WorkStarted = startedBefore
		inst.mu.Unlock()
		return false, err
	}
	return true, nil
}

// canceled reports whether the scan this session belongs to was stopped or paused.
func (sess *scanSession) canceled() bool {
	return sess.parentCtx != nil && sess.parentCtx.Err() != nil
}

// diskRetryWaits are the waits before the next attempts to write scan data.
// Together they stay below the 10 seconds an agent waits to hand over an
// important event.
var diskRetryWaits = []time.Duration{time.Second, 2 * time.Second, 5 * time.Second}

// retryWrite tries a failed write again a few times: a full disk is often
// cleared shortly. It gives up at once when the scan or the server is stopping,
// or the scan is about to pause anyway.
func (s *Server) retryWrite(sess *scanSession, write func() error) error {
	var stopped <-chan struct{}
	if sess.parentCtx != nil {
		stopped = sess.parentCtx.Done()
	}
	err := write()
	for _, wait := range diskRetryWaits {
		if err == nil || isPauseReason(sess.abortReason) {
			break
		}
		log.Printf("[checkpoint] session %s: write failed, next attempt in %s: %v", sess.id, wait, err)
		select {
		case <-stopped:
			return err
		case <-s.shutdownChan:
			return err
		case <-time.After(wait):
		}
		err = write()
	}
	return err
}

// pauseNotSaved stops the session's agent after a failed write, has the scan
// paused, and tells the operator why. A scan that is being stopped keeps the
// reason for that. So does one interrupted by a shutdown: it resumes by itself
// after the restart, and a paused scan would not.
func (s *Server) pauseNotSaved(sess *scanSession, what string, err error) {
	log.Printf("[checkpoint] session %s: %s failed: %v", sess.id, what, err)
	if sess.agent != nil {
		sess.agent.Stop()
	}
	if isPauseReason(sess.abortReason) || sess.canceled() || s.serverShuttingDown() {
		return
	}
	sess.abortReason = "checkpoint_write_failed"
	s.broadcastSession(sess, WSEvent{Type: "paused", Content: agent.NotSavedMessage, Aborted: true, AbortReason: sess.abortReason})
}

// executeScanSession runs a single scan in complete isolation.
// It NEVER panics upward — all panics are caught and logged.
func (s *Server) executeScanSession(sess *scanSession) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[CRITICAL] scanSession %s panicked: %v\n%s", sess.id, r, debug.Stack())
			s.broadcastSession(sess, WSEvent{Type: "error", Content: fmt.Sprintf("⛔ Scan %s crashed: %v — continuing", sess.target, r)})
		}
		// ALWAYS clean up, whether normal exit or panic
		sess.cleanup()
	}()

	openSessionState(sess)
	s.createSessionAgent(sess)
	if !s.registerSessionAgent(sess, sess.sctx, sess.agent) {
		// Exact stop, deletion, or parent cancellation won before admission.
		// Stop-before-Run is safe because Agent.Run checks the stopped flag before
		// preparing source or touching the target.
		sess.agent.Stop()
		return
	}
	if !s.openSessionRecord(sess) {
		if isPauseReason(sess.abortReason) {
			s.pauseSession(sess)
		}
		sess.agent.Stop()
		return
	}
	s.reportLostSecrets(sess)
	s.runSessionAgent(sess)

	if status, stopReason := s.instanceRunStatus(sess.instanceID); isInterruptedInstanceStatus(status) {
		// NOTE: in-memory→record merge and child→parent reporting merge
		// are deferred to sess.cleanup() (Wave C 4.2) so they survive an
		// agent panic. The deferred path is idempotent: merge dedups by
		// vuln summary key and MergeVulnsToContext skips ID/semantic
		// duplicates, so the success path merges exactly once.
		sess.record.end(status, stopReason)
		settleReportPhase(sess.record)
		s.saveScanRecordTo(sess.record, sess.scanDir)
		return
	}
	if isPauseReason(sess.abortReason) {
		s.pauseSession(sess)
		return
	}
	if s.failAbortedSession(sess) {
		return
	}

	completed := s.finalizeScanSessionRecord(sess)
	// Token diagnostics: persist the aggregate summary and log the
	// [token-analysis] completion line (observability only; no sensitive
	// content). They finalize for an interrupted session too, so the summary
	// reflects the aborted run.
	s.finalizeTokenUsage(sess)
	if completed && sess.genReport {
		s.deliverReport(sess) // always, even for clean scans
	}
}

// openSessionState creates the session's ScanContext and points notes, ledger,
// terminal and browser at the scan directory. It must run BEFORE any tool state
// is touched. A resumed session gets its saved notes and ledger back.
func openSessionState(sess *scanSession) {
	sctx := scanctx.New(sess.id, sess.scanDir)
	// Resume continuity: reload compact per-request token records persisted
	// before a restart so attribution aggregates continue across restarts.
	sctx.Tokens.LoadPersisted()
	scanctx.Activate(sctx)
	// The instance learns about the context only together with the agent, in
	// registerSessionAgent; publishing it earlier would reopen a
	// stop-before-agent race.
	sess.sctx = sctx
	log.Printf("[scanctx] Activated context %s for target %s (dir=%s)", sctx.ID, sess.target, sess.scanDir)

	// Panic-safe persistence: register the child→parent reporting mapping so
	// reporting.PromoteToParent runs incrementally on every report_vulnerability
	// call. CleanupContext clears the mapping on session teardown.
	if sess.parentReportingCtxID != "" {
		reporting.SetParentContext(sctx.ID, sess.parentReportingCtxID)
	}
	if sess.resetState {
		func() {
			defer logRecover("session.resetContextState")
			reporting.ResetVulnerabilitiesForContext(sctx.ID)
			notes.ResetNotesForContext(sctx.ID)
		}()
	}

	notes.SetPersistPathForContext(sctx.ID, sess.scanDir)
	// The ledger is shared by the coordinator and every delegated specialist, so
	// persisting it makes the whole hypothesis graph durable across a restart,
	// not just findings and notes.
	sctx.Ledger.SetPersistPath(sess.scanDir)
	if sess.resetState {
		sctx.Ledger.Reset()
	} else {
		restoreSessionNotes(sctx.ID)
		sctx.Ledger.LoadFromDisk()
	}
	sctx.Terminal.SetWorkDir(sess.scanDir)
	sctx.Browser.SetSessionPath(sess.scanDir)
}

// restoreSessionNotes loads the notes a resumed session saved. A failed restore
// must be visible, not silently equal to an empty note set: the session would
// proceed without the durable notes its predecessor saved. Absent snapshots
// (fresh context) and corrupt snapshots are logged distinctly.
func restoreSessionNotes(contextID string) {
	_, err := notes.LoadFromDiskForContext(contextID)
	switch {
	case err == nil:
	case errors.Is(err, os.ErrNotExist):
		log.Printf("[RESUME] %s: expected notes snapshot is absent (fresh context or cleared scan dir) — continuing without restored notes", contextID)
	default:
		log.Printf("[RESUME] %s: %v — continuing with in-memory notes only", contextID, err)
	}
}

// createSessionAgent builds the agent with the session's config and context.
func (s *Server) createSessionAgent(sess *scanSession) {
	sess.events = make(chan agent.Event, 512)
	opts := []any{sess.sctx}
	// A per-scan provider profile comes with its own client, so the traffic uses
	// the operator's chosen credentials. Without one the agent builds its
	// default client from the config.
	if sess.llmClient != nil {
		opts = append(opts, agent.WithLLMClient(sess.llmClient))
	}
	agnt := agent.NewAgent(sess.cfg, "XalgorixAgent", sess.events, s.localGuard(sess.allowLoopbackPorts), opts...)
	agnt.SetPhaseRestrictions(sess.phases)
	agnt.SetActivityPolicy(sess.reconMode, sess.scanIntensity, []string{sess.target, sess.parentTarget})
	if sess.discoveryMode || methodology.IsReconReportOnlySelection(sess.phases) {
		agnt.SetDiscoveryMode(true)
	}
	// A single-target scan is that host only; wildcard scans discover and
	// cover subdomains themselves.
	agnt.SetSingleHostScope(sess.scanMode == "single")
	applySessionScanInputs(agnt, sess)
	sess.agent = agnt
}

// openSessionRecord creates or reloads the scan record. Resume paths preserve
// previously persisted events, vulnerabilities, counters, and sub-scan
// progress, and hand them to the agent. It reports false if the event journal
// cannot be written.
func (s *Server) openSessionRecord(sess *scanSession) bool {
	sess.record = s.scanRecordForSession(sess)
	if err := s.retryWrite(sess, func() error {
		return prepareScanEventJournal(sess.scanDir, sess.record, sess.resetState)
	}); err != nil {
		s.pauseNotSaved(sess, "opening the event journal", err)
		return false
	}
	s.saveScanRecordTo(sess.record, sess.scanDir)

	if agnt, rec := sess.agent, sess.record; !sess.resetState && rec != nil {
		var findings []reporting.Vulnerability
		for _, summary := range rec.Vulns {
			findings = append(findings, vulnFromSummary(summary))
		}
		agnt.SetResumeFindings(findings)
		agnt.SetResumeBudget(rec.Iterations, rec.ToolCalls, rec.TotalTokens, rec.StartedAt)
		// Emitted budget totals now include the already-spent lifetime.
		sess.recordTokenOffset = 0
		if rec.DelegationDeferNoted {
			// The full-detail specialist-wave defer note already displayed
			// before the restart; resumed defer notes stay compact.
			agnt.SetDeferNoteDetailEmitted()
		}
		if briefing := formatResumeBriefing(rec, sess.sctx.ID); briefing != "" {
			agnt.SetResumeBriefing(briefing)
		}
	}

	// Restore before selecting event baselines: the private ledger can be
	// newer than the periodically saved record or exact instance snapshot.
	if _, err := sess.agent.RestoreExecutionCheckpoint(); err == nil {
		s.initializeSessionCounters(sess)
	}
	s.syncSessionAdmissionClocks(sess)
	return true
}

// runSessionAgent runs the agent until it finishes or is stopped, and returns
// once every event it sent is processed.
func (s *Server) runSessionAgent(sess *scanSession) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[PANIC] Event processor panicked: %v — continuing\n%s", r, debug.Stack())
			}
		}()
		for evt := range sess.events {
			s.processEvent(evt, sess)
		}
	}()

	instruction := sess.instruction
	if len(sess.severityFilter) > 0 {
		instruction = buildSeverityPrefix(sess.severityFilter) + "\n\n" + instruction
	}
	if note := lostLoginInstruction(sess.lostSecrets); note != "" {
		instruction += "\n\n" + note
	}
	// Recheck the parent after record setup; a stop racing this point either
	// makes this check fail or observes the registered agent and sets its
	// stopped flag before Run works.
	if status, _ := s.instanceRunStatus(sess.instanceID); sess.instanceID != "" && status != "running" {
		sess.agent.Stop()
	}
	sess.agent.Run([]string{sess.target}, instruction)
	close(sess.events)
	<-done
}

// broadcastSession sends an event to the session's instance, or to every
// dashboard client when the session has none.
func (s *Server) broadcastSession(sess *scanSession, evt WSEvent) {
	if sess.instanceID == "" {
		s.broadcast(evt)
		return
	}
	s.broadcastToInstance(sess.instanceID, evt)
}

// end marks the record as over, now, with the given status.
func (r *ScanRecord) end(status, stopReason string) {
	r.Status = status
	r.StopReason = stopReason
	r.FinishedAt = time.Now().Format(time.RFC3339)
}

// endSession ends the record and the live instance with the same status. The
// scan-status API (applyInstanceSnapshot) overlays the in-memory instance status
// over the record, and runMultiScan's deferred finalize would otherwise flip a
// still-"running" instance to "finished". An instance that is no longer active
// keeps its status: a user-initiated stop or pause is never overwritten.
func (s *Server) endSession(sess *scanSession, status, stopReason string) {
	sess.record.end(status, stopReason)
	settleReportPhase(sess.record)
	s.setInstanceEnd(sess.instanceID, status, stopReason, sess.record.FinishedAt)
	s.saveScanRecordTo(sess.record, sess.scanDir)
}

// setInstanceEnd gives the live instance its final status, unless it has one.
func (s *Server) setInstanceEnd(instanceID, status, stopReason, finishedAt string) {
	inst := s.instance(instanceID)
	if inst == nil {
		return
	}
	inst.mu.Lock()
	defer inst.mu.Unlock()
	if inst.Status == "running" || inst.Status == "pending" || inst.Status == "" {
		inst.Status = status
		inst.StopReason = stopReason
		inst.FinishedAt = finishedAt
		normalizeTerminalWildcardInstanceLocked(inst)
	}
}

// pauseSession handles an abnormal pause (provider rate limit, quota exhausted,
// overloaded, or a disk that takes no more data). It persists the current
// record, notes, ledger, iteration count, and workspace exactly as the resume
// machinery expects, without failing or marking finished.
func (s *Server) pauseSession(sess *scanSession) {
	stopReason := sess.abortReason
	if stopReason == "llm_rate_limited" {
		stopReason = "provider_rate_limited"
	}
	s.endSession(sess, "paused", stopReason)
	log.Printf("[SCAN] %s: agent paused (%s) at phase %d (%d iterations, %d tool calls); state preserved for resume",
		sess.id, stopReason, sess.record.CurrentPhase, sess.record.Iterations, sess.record.ToolCalls)
}

// failAbortedSession handles an abnormal LLM-side abort (agent bailed: refused
// tools / empty responses / repeated errors / unrecoverable failure). It reports
// whether the session ended as failed.
//
// Distinguish two very different situations that both surface as "the model
// stopped calling tools":
//
//	(a) The scan already reported findings — it ran the assessment and just
//	    failed to emit the final `finish` call, then rambled until the
//	    no-tool guard fired. This is effectively a COMPLETION: the report
//	    reflects real work, so record it as "finished" (and generate the
//	    report). Failing/refunding here would throw away a real result the
//	    customer is entitled to.
//
//	(b) The scan bailed with NOTHING to show (no findings) — a genuine
//	    malfunction that produced no result. Record it as "failed" with a
//	    diagnostic stop reason so it is never shown as a clean completion and
//	    (on hosted) is refunded.
//
// CRITICAL: only a TOP-LEVEL single/DAST session may fail the instance on
// abort. A wildcard scan runs one discovery session + one session per
// subdomain, and they ALL share the parent instance ID. Phase 1 discovery
// routinely ends with a no-tool abort AFTER it has already enumerated the
// subdomains, and individual subdomain sessions can abort while hundreds
// more are still queued. Failing the instance from any of those clobbers a
// scan that is genuinely still running (the reported "running but marked
// failed" bug) and wrongly refunds it. Wildcard parent status is owned by
// the orchestrator (runWildcardTarget / runMultiScan), so wildcard
// sub-sessions fall through to the normal "finished" finalize.
func (s *Server) failAbortedSession(sess *scanSession) bool {
	if sess.abortReason == "" || !shouldFailInstanceOnAbort(sess.scanMode, sess.parentTarget, sess.discoveryMode) {
		return false
	}
	rec := sess.record
	if len(reporting.GetVulnerabilitiesForContext(sess.sctx.ID)) == 0 && len(rec.Vulns) == 0 && rec.CurrentPhase < 20 && rec.ToolCalls < 5 {
		s.endSession(sess, "failed", sess.abortReason)
		s.finalizeTokenUsage(sess)
		return true
	}
	// Persist the typed abort reason on the record so the UI can always show
	// WHY the scan ended (e.g. target_unresponsive), even when the scan counts
	// as completed because findings were produced.
	rec.StopReason = sess.abortReason
	log.Printf("[SCAN] %s: agent stopped calling tools (%s) after testing (phase %d, %d tool calls); recording as completed with report intact",
		sess.id, sess.abortReason, rec.CurrentPhase, rec.ToolCalls)
	return false
}

// deliverReport writes the PDF and announces it.
func (s *Server) deliverReport(sess *scanSession) {
	path, err := s.generateReportAt(sess.record, sess.scanDir)
	if err != nil {
		log.Printf("Failed to generate PDF report: %v", err)
		return
	}
	log.Printf("PDF report saved: %s", path)
	// The scan-completion summary is opt-in via XALGORIX_NOTIFY_SCAN_COMPLETE
	// (default off) so operators get only per-vulnerability alerts, not a summary
	// after every scan (including clean scans). Per-finding notifications are sent
	// separately in processEvent and are unaffected by this toggle.
	if s.notifyScanComplete.Load() && s.telegramConfigured() {
		color, title, result := 0x2dd4bf, "✅ Scan Finished - Clean Report", "**Result:** No vulnerabilities found (clean scan)"
		if n := len(sess.record.Vulns); n > 0 {
			color, title, result = 0x3b82f6, "✅ Scan Finished - Report Ready", fmt.Sprintf("**Vulnerabilities:** %d found", n)
		}
		s.sendTelegramWithFile(color, title, fmt.Sprintf("**Target:** %s\n%s\n**Completed at:** %s",
			sess.target, result, time.Now().Format("15:04:05 MST")), path)
	}

	ready := WSEvent{Type: "report_ready", Content: fmt.Sprintf("/api/report/%s", sess.id)}
	// The report being generated IS phase-22 work: record it on the phase
	// ledger so a completed scan never shows "Final report" as pending.
	if phaseAllowed(sess.phases, 22) {
		sess.record.markPhaseWorked(22)
		sess.record.CurrentPhase = max(sess.record.CurrentPhase, 22)
		s.saveScanRecordTo(sess.record, sess.scanDir)
		ready.CurrentPhase = 22
	}
	s.broadcastSession(sess, ready)
}

// markPhaseWorked records that the engine observed concrete work tied to the
// given phase. Deduplicated; first-observation order preserved.
func (r *ScanRecord) markPhaseWorked(phase int) {
	if r == nil || phase <= 0 {
		return
	}
	if slices.Contains(r.PhasesWorked, phase) {
		return
	}
	r.PhasesWorked = append(r.PhasesWorked, phase)
}

// buildSeverityPrefix creates the severity filter instruction prefix.
func buildSeverityPrefix(severityFilter []string) string {
	severityText := "CRITICAL INSTRUCTION: You MUST ONLY look for and report "
	severities := make([]string, len(severityFilter))
	copy(severities, severityFilter)
	severityText += strings.Join(severities, " and ") + " severity vulnerabilities. "
	severityText += "DO NOT report, investigate, or mention any LOW severity, INFORMATIONAL, or INFO findings. "
	severityText += "Ignore any potential LOW/INFO issues - they are out of scope for this engagement. "
	severityText += "Focus ONLY on: " + strings.Join(severities, ", ") + "."
	return severityText
}

func firstSelectedPhase(phases []int) int {
	if len(phases) == 0 {
		return 1
	}
	first := 0
	for _, phase := range phases {
		if phase < 1 || phase > 22 {
			continue
		}
		if first == 0 || phase < first {
			first = phase
		}
	}
	if first == 0 {
		return 1
	}
	return first
}

func phaseAllowed(phases []int, phase int) bool {
	if phase < 1 || phase > 22 {
		return false
	}
	if len(phases) == 0 {
		return true
	}
	return slices.Contains(phases, phase)
}

var phaseMentionRe = regexp.MustCompile(`(?i)\bphase\s+([0-9]{1,2})\b`)

func parsePhaseMention(text string) int {
	match := phaseMentionRe.FindStringSubmatch(text)
	if len(match) != 2 {
		return 0
	}
	var phase int
	if _, err := fmt.Sscanf(match[1], "%d", &phase); err != nil {
		return 0
	}
	if phase < 1 || phase > 22 {
		return 0
	}
	return phase
}

func mapValues(values map[string]string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, value)
	}
	return out
}

func formatResumeBriefing(rec *ScanRecord, contextID string) string {
	if rec == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("🔄 SCENARIO RESUME BRIEFING (Continued scan session from Iteration %d):\n", rec.Iterations))
	sb.WriteString(fmt.Sprintf("Target: %s\n", rec.Target))
	if len(rec.Vulns) > 0 {
		sb.WriteString(fmt.Sprintf("Confirmed Vulnerabilities Reported So Far (%d):\n", len(rec.Vulns)))
		for _, v := range rec.Vulns {
			sb.WriteString(fmt.Sprintf(" - [%s] %s (%s)\n", strings.ToUpper(v.Severity), v.Title, v.Endpoint))
		}
	} else {
		sb.WriteString("No vulnerabilities reported yet.\n")
	}

	notesData := notes.FormatForContextID(contextID)
	if notesData != "" {
		sb.WriteString("\nDiscovered Endpoints & Target Notes:\n")
		sb.WriteString(notesData)
		sb.WriteString("\n")
	}

	var lastEvents []string
	if len(rec.Events) > 0 {
		for i := len(rec.Events) - 1; i >= 0 && len(lastEvents) < 6; i-- {
			e := rec.Events[i]
			switch e.Type {
			case "tool_call":
				lastEvents = append([]string{fmt.Sprintf("Executed tool %s with args: %v", e.ToolName, e.ToolArgs)}, lastEvents...)
			case "tool_result":
				out := e.Output
				errStr := e.Error
				if strings.Contains(out, "missing required parameter") || strings.Contains(errStr, "missing required parameter") {
					continue
				}
				if len(out) > 300 {
					out = out[:300] + "... (truncated)"
				}
				lastEvents = append([]string{fmt.Sprintf("Tool result (%s): %s", e.ToolName, out)}, lastEvents...)
			}
		}
	}
	if len(lastEvents) > 0 {
		sb.WriteString("\nRecent Execution Events Prior To Restart:\n")
		for _, te := range lastEvents {
			sb.WriteString(" • " + te + "\n")
		}
	}

	sb.WriteString("\nCONTINUE ASSESSMENT: Resume deep penetration testing from where you left off. Do not re-run basic recon steps already documented above. Target new endpoints or unverified attack vectors now.")
	return sb.String()
}

func isProviderPauseReason(reason string) bool {
	return reason == "provider_rate_limited" ||
		reason == "provider_quota_exhausted" ||
		reason == "provider_overloaded" ||
		reason == "llm_rate_limited"
}

// isPauseReason reports whether a session that ended with this reason is paused
// and not over.
func isPauseReason(reason string) bool {
	return isProviderPauseReason(reason) || reason == "checkpoint_write_failed"
}

func isRootAgentEvent(sess *scanSession, evt agent.Event) bool {
	if evt.AgentID == "" {
		return true
	}
	if sess != nil && sess.agent != nil && sess.agent.ID != "" && evt.AgentID == sess.agent.ID {
		return true
	}
	return !strings.HasPrefix(evt.AgentID, "sub_") && !strings.HasPrefix(evt.AgentID, "sync_")
}

// capturePlanDisposition records the root plan's final task dispositions on
// the scan record. Called on every terminal path (interrupted, server-shutdown,
// failed, and clean finish) so partial assessments are visible everywhere, not
// only on the happy path.
func (s *Server) capturePlanDisposition(sess *scanSession) {
	if sess == nil || sess.record == nil || sess.agent == nil {
		return
	}
	sess.record.PlanTasksTotal, sess.record.PlanTasksCompleted,
		sess.record.PlanTasksSkipped, sess.record.PlanTasksUnfinished = sess.agent.PlanDisposition()
	sess.record.PlanPresent = sess.agent.HasPlan()
	sess.record.AssessmentProgress = max(sess.record.AssessmentProgress, sess.agent.AssessmentProgress())
	// Completed plan tasks carry explicit phase numbers - the richest
	// per-phase work evidence (auth=5, business-logic=12, classes the command
	// heuristics never see). Merge them into the worked ledger so terminal
	// records are complete.
	for _, phase := range sess.agent.PlanWorkedPhases() {
		sess.record.markPhaseWorked(phase)
	}
	// Final authoritative dispositions: Phase 20 (verification) and 22
	// (reporting) settle here alongside the task-derived phases.
	if dispositions := sess.agent.PhaseDispositions(); len(dispositions) > 0 {
		sess.record.PhaseStatus = agent.PhaseStatusMap(dispositions)
		sess.record.PhaseReasons = agent.PhaseReasonMap(dispositions)
	}
	s.mirrorScanIntegrity(sess.instanceID, sess.record)
}

// settleReportPhase words the report phase of a record whose session is over.
// The engine settles that phase when it accepts a finish. A session that ends
// another way (stuck, target gone, stopped, paused) leaves it at "scan still
// running", which is no longer true. One that is over for good blocks the
// phase, like a finish with work left; one that can go on keeps it pending.
func settleReportPhase(rec *ScanRecord) {
	const report = "22"
	if rec == nil || rec.PhaseStatus[report] != string(agent.PhasePending) {
		return
	}
	status, reason := agent.PhasePending, "the scan is "+rec.Status+"; the report is settled when it finishes"
	if isCompletedScanStatus(rec.Status) || rec.Status == "failed" {
		status, reason = agent.PhaseBlocked, "the scan ended before every check was settled"
	}
	// Copies: a saved or published record may still be read elsewhere.
	rec.PhaseStatus, rec.PhaseReasons = maps.Clone(rec.PhaseStatus), maps.Clone(rec.PhaseReasons)
	if rec.PhaseReasons == nil {
		rec.PhaseReasons = make(map[string]string)
	}
	rec.PhaseStatus[report], rec.PhaseReasons[report] = string(status), reason
}

// finalizeScanSessionRecord saves the terminal or interrupted scan record to disk.
// Returns true if the scan finished normally and report generation should proceed,
// or false if the session was interrupted/stopped and must not generate a report.
func (s *Server) finalizeScanSessionRecord(sess *scanSession) bool {
	if sess == nil || sess.record == nil {
		return false
	}
	status, stopReason := s.instanceRunStatus(sess.instanceID)
	interrupted := isInterruptedInstanceStatus(status)
	if !interrupted && (s.serverShuttingDown() || (sess.parentCtx != nil && sess.parentCtx.Err() != nil)) {
		status, stopReason, interrupted = "stopped", "server_shutdown", true
	}
	if interrupted {
		sess.record.end(status, stopReason)
		sess.record.Completion = "partial"
		s.capturePlanDisposition(sess)
		settleReportPhase(sess.record)
		s.saveScanRecordTo(sess.record, sess.scanDir)
		return false
	}

	// Structured completeness: a session that terminated through a forced stop
	// (loop limit, exhausted budget, unrecoverable error) is NOT a complete
	// assessment even when findings exist and a report is generated. Persist
	// the completion outcome and reason separately from the terminal status so
	// billing/report flows stay unchanged while the record stays honest — a
	// forced stop must never read as an unqualified coverage-success claim.
	sess.record.Completion = "full"
	if sess.abortReason != "" {
		sess.record.Completion = "partial"
		sess.record.StopReason = sess.abortReason
	} else if sess.agent != nil && sess.agent.CompletionOutcome() == agent.CompletionStatusIncomplete {
		// The engine's honest terminal state: the finish gates released the
		// scan through the bounded rejection ceiling while obligations
		// remained (finish_gate_exhausted). Findings and the report are
		// preserved, but the record must never read as full coverage.
		sess.record.Completion = "partial"
		if sess.record.StopReason == "" {
			// Typed reason from the engine (finish_gate_exhausted, or
			// untested_at_finish when a principled finish closed plan work
			// unexecuted with no validated finding).
			reason := sess.agent.CompletionStopReason()
			if reason == "" {
				reason = agent.StopReasonFinishGateExhausted
			}
			sess.record.StopReason = reason
		}
	}
	// Final plan dispositions: the completion label alone cannot express what
	// the assessment actually executed. A clean finish with 8 skipped and 2
	// unfinished tasks is a different report from one with everything executed.
	s.capturePlanDisposition(sess)
	sess.record.Status = "finished"
	sess.record.FinishedAt = time.Now().Format(time.RFC3339)
	settleReportPhase(sess.record)
	s.mirrorScanIntegrity(sess.instanceID, sess.record)

	// NOTE: merges are deferred to sess.cleanup() under safe.Recover boundaries
	// to guarantee panic-safe persistence.
	s.saveScanRecordTo(sess.record, sess.scanDir)
	return true
}

// applySessionScanInputs gives the session's agent its per-scan inputs:
// authenticated scanning, whitebox source and context, and code-scan mode.
// Empty values are no-ops; non-empty values override the agent's cfg-derived
// defaults so each scan can carry its own credentials/source without leaking
// across sessions. SetSourceRepo only records intent — the clone/open happens
// lazily inside Run via prepareScanEnvironment.
func applySessionScanInputs(agnt *agent.Agent, sess *scanSession) {
	if sess.targetAuth != "" {
		agnt.SetTargetAuth(sess.targetAuth)
	}
	if sess.targetAuthB != "" {
		agnt.SetTargetAuthSecondary(sess.targetAuthB)
	}
	if sess.sourceRepo != "" {
		agnt.SetSourceRepo(sess.sourceRepo)
	}
	// A machine API token's source_repo is cloned in isolation, through the
	// scan's dial guard: it must not reach the scanner host or the operator's
	// git credentials.
	agnt.SetSourceUntrusted(sess.machineOrigin)
	if sess.scanContext != "" {
		agnt.SetScanContext(sess.scanContext)
	}
	if sess.codeScanMode != agent.CodeScanNone {
		agnt.SetCodeScanMode(sess.codeScanMode)
	}
}
