package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/resources"
	"github.com/xalgord/xalgorix/v4/internal/safe"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

// ────────────────────────────────────────────────────────

// isReplaceableResumePlaceholder accepts only the inert marker created by
// restart reconstruction. Auto-resume must never overwrite a newly reserved,
// queued, or live exact generation that happens to use the same ID.
func isReplaceableResumePlaceholder(inst *ScanInstance) bool {
	if inst == nil {
		return false
	}
	inst.mu.RLock()
	defer inst.mu.RUnlock()
	return inst.Status == "pending" && inst.agent == nil && inst.cancel == nil && inst.StopReason == stopReasonRestartResuming
}

// multiScanRun is a scan queue whose instance registerMultiScan installed in
// s.instances. It holds the queue ownership lock until runRegisteredMultiScan
// returns.
type multiScanRun struct {
	req        ScanRequest
	instanceID string
	instance   *ScanInstance
	ownership  *queueOwnership
	// placeholderDir is the scan dir of the restart-recovery placeholder
	// this run replaced, if any.
	placeholderDir string
}

var (
	errQueueOwnedElsewhere = errors.New("the scan queue is still owned by another run")
	errPausedInstanceGone  = errors.New("the instance is no longer paused, or another resume claimed it")
	errInstanceIDInUse     = errors.New("the instance id is already in use")
)

// tombstonedDispatchError means the durable exact snapshot for the instance ID
// is terminal or stopping, so no new run may start under that ID.
type tombstonedDispatchError struct {
	snapshot *ScanRecord
}

func (e *tombstonedDispatchError) Error() string {
	return fmt.Sprintf("the instance was already %s", e.snapshot.Status)
}

// runMultiScan processes targets sequentially, one at a time.
// Each target is scanned in a fully isolated scanSession.
func (s *Server) runMultiScan(req ScanRequest, scanCfg *config.Config, instanceIDs ...string) {
	run, err := s.registerMultiScan(req, instanceIDs...)
	if err != nil {
		// registerMultiScan has logged why it refused.
		return
	}
	s.runRegisteredMultiScan(run, scanCfg)
}

// registerMultiScan takes the queue ownership lock for the instance ID, checks
// the durable exact snapshot, and installs the pending instance, all before
// any scan work starts. On refusal it releases the lock and leaves
// s.instances unchanged, so a caller can report the refusal instead of losing
// the instance it meant to replace. req.resumeReplaces names a paused instance
// that the new run replaces in the same step that installs it.
func (s *Server) registerMultiScan(req ScanRequest, instanceIDs ...string) (*multiScanRun, error) {
	normalizeActivity(&req.ReconMode, &req.ScanIntensity)

	// Defensively flatten req.Targets in case the frontend or API sent them as a comma-separated mega string
	var cleanTargets []string
	for _, raw := range req.Targets {
		fields := strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ' ' || r == ';' || r == '\n' || r == '\r' || r == '\t'
		})
		for _, f := range fields {
			if f != "" {
				cleanTargets = append(cleanTargets, f)
			}
		}
	}

	// Filter out local/internal targets to prevent self-scanning. A
	// "provision" code scan opts a specific loopback port into scope
	// (req.allowLoopbackPorts); isBlockedTargetForScan honors that allowlist
	// so the deliberately-provisioned 127.0.0.1:<port> target survives the
	// filter. For all other scans allowLoopbackPorts is empty and this is
	// identical to isBlockedTarget.
	var safeTargets []string
	for _, t := range cleanTargets {
		if s.isBlockedTargetForScan(t, req.allowLoopbackPorts) {
			log.Printf("[BLOCKLIST] Skipping blocked target: %s (local/internal IP or self-listener)", t)
		} else {
			safeTargets = append(safeTargets, t)
		}
	}
	if len(safeTargets) < len(cleanTargets) {
		log.Printf("[BLOCKLIST] Filtered %d blocked targets, %d remaining", len(cleanTargets)-len(safeTargets), len(safeTargets))
	}
	req.Targets = safeTargets

	// Create instance ID immediately
	var instanceID string
	if len(instanceIDs) > 0 && instanceIDs[0] != "" {
		instanceID = instanceIDs[0]
	} else {
		instanceID = randomSlug()
	}

	// Hold a stable advisory lock for the entire registration/resume/run
	// lifetime. The lockfile inode is never renamed, so another scanner process
	// sharing dataDir cannot execute the same queue instance concurrently.
	ownership := req.queueOwnership
	req.queueOwnership = nil
	if ownership == nil {
		var owned bool
		var err error
		ownership, owned, err = s.acquireQueueOwnership(instanceID)
		if err != nil {
			log.Printf("[queue] refusing instance %s: could not acquire ownership: %v", instanceID, err)
			return nil, fmt.Errorf("could not acquire queue ownership: %w", err)
		}
		if !owned {
			log.Printf("[queue] refusing instance %s: queue is owned by another process", instanceID)
			return nil, errQueueOwnedElsewhere
		}
	}
	registered := false
	defer func() {
		if !registered {
			ownership.release()
		}
	}()
	resumeReplaces := req.resumeReplaces
	req.resumeReplaces = nil
	placeholderDir := ""
	if req.IsResume && len(cleanTargets) > 0 && len(safeTargets) == 0 {
		log.Printf("[queue] refusing resume of %s: %v", instanceID, errNoAllowedTargets)
		return nil, errNoAllowedTargets
	}

	// Register instance as pending initially
	instance := &ScanInstance{
		ID:                  instanceID,
		Name:                req.Name,
		Targets:             strings.Join(req.Targets, ", "),
		Status:              "pending",
		StartedAt:           time.Now().Format(time.RFC3339Nano),
		ScanMode:            req.ScanMode,
		Instruction:         req.Instruction,
		SeverityFilter:      req.SeverityFilter,
		Phases:              req.Phases,
		ReconMode:           req.ReconMode,
		ScanIntensity:       req.ScanIntensity,
		CurrentPhase:        firstSelectedPhase(req.Phases),
		CompanyName:         req.CompanyName,
		LogoPath:            req.LogoPath,
		DiscordWebhook:      req.DiscordWebhook,
		TargetAuth:          req.TargetAuth,
		TargetAuthSecondary: req.TargetAuthSecondary,
		SourceRepo:          req.SourceRepo,
		ScanContext:         req.ScanContext,
		modelChoice:         req.modelChoice(),
		codeScanMode:        req.codeScanMode,
		allowLoopbackPorts:  req.allowLoopbackPorts,
		hadSecrets:          req.hadSecrets,
		machineOrigin:       req.MachineOrigin,
		SubScans:            make([]SubScanSummary, 0),
		snapshotFinalizing:  true,
		Iterations:          req.ResumeIterations,
		TotalTokens:         req.ResumeTotalTokens,
		ToolCalls:           req.ResumeToolCalls,
	}
	if len(req.Targets) == 0 {
		instance.Targets = strings.Join(cleanTargets, ", ") // the run fails; show what was refused
	}
	s.seedResumeInstanceFromRecord(instance, req)
	// Disk discovery is intentionally outside the global instance-map lock.
	// The dispatch mutex below is the serialization point that revalidates the
	// durable tombstone before any map entry can be installed.
	legacyClaimed := false
	if !req.IsResume {
		if _, err := s.loadExactDispatchSnapshot(instanceID); errors.Is(err, errDispatchSnapshotNotFound) {
			_, legacyClaimed = s.persistedInstanceIDClaim(instanceID)
		}
	}
	s.dispatchMu.Lock()
	durable, durErr := s.loadExactDispatchSnapshot(instanceID)
	if durErr == nil &&
		(isTerminalScanStatus(durable.Status) || strings.EqualFold(durable.Status, "stopping")) {
		// A durable terminal snapshot normally tombstones this id so a stale
		// dispatch can't resurrect a stopped scan. BUT a graceful shutdown
		// persists interrupted scans as "stopped" + "signal_..." while
		// deliberately PRESERVING their queue_state for resume. Those must be
		// allowed to auto-resume — otherwise the exact-snapshot tombstone
		// silently blocks every restart resume and the scans sit at "pending"
		// forever (they were dispatched but refused here).
		//
		// Only an auto-resume (req.IsResume, set exclusively by the boot
		// queue-state resumer) of a RECOVERABLE interruption may pass. A
		// user/terminal stop clears queue_state (so it's never auto-resumed)
		// and its stop reason is not signal_/panic_/restart, so it stays
		// refused on both counts.
		if req.IsResume && isInterruptedRecoverableRecord(durable.Status, durable.StopReason) {
			log.Printf("[scan] resume dispatch %q proceeding past durable %q/%q (recoverable interruption)",
				instanceID, durable.Status, durable.StopReason)
		} else {
			delete(s.dispatchReservations, instanceID)
			s.dispatchMu.Unlock()
			log.Printf("[scan] refusing dispatch %q after durable exact stop/status %q", instanceID, durable.Status)
			return nil, &tombstonedDispatchError{snapshot: durable}
		}
	} else if durErr != nil && !errors.Is(durErr, errDispatchSnapshotNotFound) {
		delete(s.dispatchReservations, instanceID)
		s.dispatchMu.Unlock()
		log.Printf("[scan] refusing dispatch %q with unreadable durable state: %v", instanceID, durErr)
		return nil, fmt.Errorf("unreadable durable dispatch state: %w", durErr)
	}
	if req.IsResume && durable != nil {
		instance.TotalTokens = max(instance.TotalTokens, durable.TotalTokens)
		instance.AssessmentProgress = max(instance.AssessmentProgress, durable.AssessmentProgress)
		instance.UsageBySession = mergeSessionUsage(instance.UsageBySession, durable.UsageBySession)
	}
	s.instancesMu.Lock()
	existing := s.instances[instanceID]
	if existing == resumeReplaces {
		// Resuming under the same ID: the paused entry is replaced below.
		existing = nil
	}
	if existing != nil {
		replaceableResumePlaceholder := req.IsResume && isReplaceableResumePlaceholder(existing)
		if !replaceableResumePlaceholder {
			s.instancesMu.Unlock()
			delete(s.dispatchReservations, instanceID)
			s.dispatchMu.Unlock()
			log.Printf("[scan] refusing live instance id collision for %q", instanceID)
			return nil, errInstanceIDInUse
		}
		existing.mu.RLock()
		placeholderDir = existing.scanDir
		if existing.Iterations > instance.Iterations {
			instance.Iterations = existing.Iterations
		}
		if existing.TotalTokens > instance.TotalTokens {
			instance.TotalTokens = existing.TotalTokens
		}
		if existing.ToolCalls > instance.ToolCalls {
			instance.ToolCalls = existing.ToolCalls
		}
		instance.AssessmentProgress = max(instance.AssessmentProgress, existing.AssessmentProgress)
		instance.UsageBySession = mergeSessionUsage(instance.UsageBySession, existing.UsageBySession)
		if len(existing.Vulns) > len(instance.Vulns) {
			instance.Vulns = append([]VulnSummary(nil), existing.Vulns...)
			instance.VulnCount = len(instance.Vulns)
		}
		if len(existing.SubScans) > len(instance.SubScans) {
			instance.SubScans = cloneSubScanSummaries(existing.SubScans)
			instance.SubScanTotal = existing.SubScanTotal
			instance.SubScanCompleted = existing.SubScanCompleted
			instance.SubScanRunning = existing.SubScanRunning
			instance.SubScanRemaining = existing.SubScanRemaining
		}
		existing.mu.RUnlock()
	}
	if !req.IsResume && legacyClaimed {
		s.instancesMu.Unlock()
		delete(s.dispatchReservations, instanceID)
		s.dispatchMu.Unlock()
		log.Printf("[scan] refusing legacy persisted instance id collision for %q", instanceID)
		return nil, errInstanceIDInUse
	}
	// Remove the paused instance in the same critical section that installs
	// its replacement, so the paused scan is never missing from the map: a
	// refusal anywhere above leaves it in place and resumable.
	if resumeReplaces != nil && !s.claimPausedInstanceLocked(resumeReplaces) {
		s.instancesMu.Unlock()
		delete(s.dispatchReservations, instanceID)
		s.dispatchMu.Unlock()
		log.Printf("[scan] refusing resume %q: paused instance %q is no longer paused or was already resumed", instanceID, resumeReplaces.ID)
		return nil, errPausedInstanceGone
	}
	if req.IsResume {
		retainKnownSessionProgress(instance)
	}
	select {
	case <-req.stopAll:
		// "Stop all" came between the request and this registration. Install
		// the scan as stopped: its run ends before any work starts, and
		// records the stop.
		instance.Status = "stopped"
		instance.StopReason = "user_stopped"
		instance.FinishedAt = time.Now().Format(time.RFC3339Nano)
	default:
	}
	s.instances[instanceID] = instance
	delete(s.dispatchReservations, instanceID)
	s.instancesMu.Unlock()
	s.dispatchMu.Unlock()
	registered = true
	return &multiScanRun{req: req, instanceID: instanceID, instance: instance, ownership: ownership, placeholderDir: placeholderDir}, nil
}

// runRegisteredMultiScan runs a scan queue that registerMultiScan registered,
// and releases its queue ownership lock when the queue ends.
func (s *Server) runRegisteredMultiScan(run *multiScanRun, scanCfg *config.Config) {
	defer run.ownership.release()
	// Every scan path (new, saved, scheduled, resumed) passes through here,
	// so this is where a machine-started scan drops the operator's global
	// target credentials, scan context and source repo.
	scanCfg = scanConfigForRun(run.req, scanCfg)

	// Persist the queue state immediately, BEFORE the wait for a slot, so an
	// instance parked at "pending" leaves a disk trace. Without it a server
	// restart finds nothing (scan.json does not exist yet) and silently drops
	// the pending scan; with CurrentIdx=0 saved here the auto-resume path
	// (scanRequestFromQueueState → runMultiScan) re-queues it. The request
	// carries the instance ID from now on so the file lands at the right path.
	run.req.InstanceID = run.instanceID
	s.saveQueueState(0, run.req)
	s.broadcastDashboard(WSEvent{Type: "instance_started", Content: run.instanceID})

	// Register cleanup before the wait for a slot so pending instances that
	// are stopped early still release server-side references.
	ranScan := false
	defer func() {
		r := recover()
		if r != nil {
			log.Printf("[CRITICAL] runMultiScan goroutine panicked: %v\n%s", r, debug.Stack())
			s.broadcastToInstance(run.instanceID, WSEvent{Type: "error", Content: fmt.Sprintf("⛔ Scan goroutine crashed: %v — cleaning up", r)})
		}
		s.closeQueueRun(run, ranScan, r != nil)
	}()

	if len(run.req.Targets) == 0 {
		s.failQueueWithoutTargets(run)
		return
	}
	if !s.waitForScanSlot(run) {
		return
	}
	ranScan = true
	// A resumed scan is running again: take its durable records out of the
	// restart-recovery pending state now, not when a session next saves.
	s.recordRestartResumeStarted(run)
	s.broadcastDashboard(WSEvent{Type: "instance_updated", Content: run.instanceID})
	s.running.Store(true)

	webhook := strings.TrimSpace(run.req.DiscordWebhook)
	if webhook == "" {
		webhook = s.discordWebhook
	}
	s.announceQueueStart(run.req, webhook)
	if !s.runQueuedTargets(run, scanCfg) {
		log.Printf("[INFO] runMultiScan queue interrupted before completion")
		return
	}

	// Use the instance's accumulated vulnerability count; inst.sctx.ID may
	// point to a cleaned-up session context.
	vulnCount := 0
	if inst := s.instance(run.instanceID); inst != nil {
		inst.mu.RLock()
		vulnCount = inst.VulnCount
		inst.mu.RUnlock()
	}
	s.sendScanCompletionSummary(webhook, len(run.req.Targets), vulnCount)
	log.Printf("[INFO] runMultiScan main body complete")
}

// waitForScanSlot parks the queue until the server has room for another scan.
// It reports false if the instance was stopped first.
//
// Wakeup model (Task 11.2 / R3.2, R3.6): instead of busy-sleeping for 2s
// between admission attempts, we park on a select that wakes when
// (a) another instance terminates and signals s.admissionWake (fair
// wakeup — exactly one waiter per terminate), (b) the 2s ticker fires
// as a safety-net, or (c) the server is shutting down. The top of the
// loop re-checks the instance's status after every wake.
func (s *Server) waitForScanSlot(run *multiScanRun) bool {
	instance := run.instance
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		// The per-instance status is the authoritative stop signal: the stop
		// API, Stop All, pause and delete all flip it. There is no global stop
		// flag on purpose: one that outlived the Stop All it was set for would
		// stop scans that were started afterwards.
		instance.mu.RLock()
		stopped := instance.Status == "stopped"
		instance.mu.RUnlock()
		if stopped {
			return false
		}
		if s.tryAdmitScan(run) {
			return true
		}

		select {
		case <-s.admissionWake:
			// A peer instance freed a slot — re-check immediately.
		case <-ticker.C:
			// Periodic safety-net wake; prevents indefinite waits if a
			// signal is ever missed (e.g. concurrent terminates collapse
			// onto a single buffered slot).
		case <-s.shutdownChan:
			// Server is shutting down. Mark this pending instance stopped.
			instance.mu.Lock()
			if instance.Status == "pending" {
				instance.Status = "stopped"
				instance.StopReason = "server_shutdown"
				instance.FinishedAt = time.Now().Format(time.RFC3339)
			}
			instance.mu.Unlock()
			return false
		}
	}
}

// tryAdmitScan moves the pending instance to running if resources allow it.
// CRITICAL: the slot check and the status transition are atomic under a single
// lock to prevent a TOCTOU race where two goroutines both see runningCount=0
// and start simultaneously, causing mutual process kills.
func (s *Server) tryAdmitScan(run *multiScanRun) bool {
	instance := run.instance
	gotSlot := false
	s.instancesMu.Lock()
	runningCount := 0
	recentAdmissions := 0
	now := time.Now()
	for _, inst := range s.instances {
		inst.mu.RLock()
		if inst.Status == "running" {
			runningCount++
			if admissionMemoryUnreflected(instanceAdmissionTime(inst), now) {
				recentAdmissions++
			}
		}
		inst.mu.RUnlock()
	}
	canAdmit, reason := resources.CanAdmitScanWithReservations(runningCount, recentAdmissions)
	instance.mu.Lock()
	if canAdmit && instance.Status == "pending" {
		instance.Status = "running"
		instance.AdmittedAt = time.Now().Format(time.RFC3339Nano)
		if instance.StartedAt == "" {
			instance.StartedAt = instance.AdmittedAt
		} else if run.req.IsResume {
			instance.ResumedAt = instance.AdmittedAt
		}
		gotSlot = true
		log.Printf("[ADMIT] Scan %s started (running: %d) — %s", run.instanceID, runningCount+1, reason)
	}
	instance.mu.Unlock()
	s.instancesMu.Unlock()
	if gotSlot {
		return true
	}

	// Admission refused — record the event and emit a structured INFO log.
	// Each refusal observation is a distinct event; ticker cadence keeps
	// counter growth proportional to wait time, while admissionWake
	// signals collapse multiple near-simultaneous terminates into a
	// single fair wakeup for the next waiter.
	safe.IncAdmissionRefusal()
	ceiling, _ := resources.EffectiveMaxInstancesForAdmission(runningCount, recentAdmissions)
	level, _ := resources.CurrentLevel()
	log.Printf("[admission] refused level=%s reason=%q ceiling=%d running=%d recent_admissions=%d scan=%s",
		level.String(), reason, ceiling, runningCount, recentAdmissions, run.instanceID)
	return false
}

// announceQueueStart refreshes the saved queue state and tells the dashboard
// and the notification channels that the queue starts.
func (s *Server) announceQueueStart(req ScanRequest, webhook string) {
	// Only this scan's state may be cleaned here: killing processes or other
	// global resets would destroy another running instance's work. Per-context
	// resets happen in executeScanSession.
	if req.IsResume {
		log.Printf("[AUTO-RESUME] Skipping state reset — preserving vulns, notes, and recon files from previous session")
	} else {
		func() {
			defer logRecover("multiScan.cleanTmpSubdomainFiles")
			cleanTmpSubdomainFiles()
		}()
	}

	// Write the refreshed state before clearing the file the scan was resumed
	// from; a resume relies on it if the process exits during startup.
	s.saveQueueState(0, req)
	if req.ResumeQueueStatePath != "" && filepath.Clean(req.ResumeQueueStatePath) != filepath.Clean(s.queueStatePathForInstance(req.InstanceID)) {
		s.clearQueueStatePath(req.ResumeQueueStatePath)
	}

	total := len(req.Targets)
	s.broadcastToInstance(req.InstanceID, WSEvent{
		Type:         "queue_started",
		Content:      fmt.Sprintf("Starting scan queue: %d target(s)", total),
		TotalTargets: total,
		CurrentPhase: firstSelectedPhase(req.Phases),
	})

	// A resumed queue (after a restart or a pause) continues an existing scan,
	// so say so rather than announcing a second start.
	title := "🚀 Scan Started"
	if req.IsResume {
		title = "🔁 Scan Resumed"
	}
	desc := fmt.Sprintf("**Targets:** %s\n**Mode:** %s\n**Total:** %d target(s)", strings.Join(req.Targets, ", "), req.ScanMode, total)
	s.sendDiscordTo(webhook, 0x00ff88, title, desc)
	if s.telegramConfigured() {
		s.sendTelegram(0x00ff88, title, desc)
	}
}

// runQueuedTargets scans the queue's targets one after the other. It reports
// false if the queue was interrupted.
func (s *Server) runQueuedTargets(run *multiScanRun, scanCfg *config.Config) bool {
	req, instance := run.req, run.instance
	total := len(req.Targets)
	completed := true
	for i, target := range req.Targets {
		// Stop All, single-stop, pause, and delete all flip instance.Status
		// (see waitForScanSlot).
		instance.mu.RLock()
		status := instance.Status
		instance.mu.RUnlock()
		if isInterruptedInstanceStatus(status) {
			if status == "paused" {
				s.broadcastToInstance(run.instanceID, WSEvent{Type: "paused", Content: "Scan queue paused"})
			} else if !instanceHasExactStopEvent(instance) {
				s.broadcastToInstance(run.instanceID, WSEvent{Type: "stopped", Content: "Scan queue stopped by user"})
			}
			return false
		}
		s.saveQueueState(i, req)

		// No per-target timeout — let scans run indefinitely; user uses stop
		// button, which cancels the scan context through the instance.
		ctx, cancel := context.WithCancel(context.Background())
		s.mu.Lock()
		s.cancelScan = cancel
		s.mu.Unlock()
		instance.mu.Lock()
		instance.cancel = cancel
		instance.mu.Unlock()

		if req.ScanMode == "wildcard" {
			// Every target gets the full wildcard treatment, whether the user
			// provides 1 or 300+ root domains.
			s.runWildcardTarget(ctx, scanCfg, req, target, i, total)
		} else {
			s.runOneTarget(ctx, scanCfg, req, target, i, total)
		}

		instance.mu.RLock()
		status = instance.Status
		instance.mu.RUnlock()
		stopRequested := s.serverShuttingDown() || s.instanceInterrupted(run.instanceID) || ctx.Err() != nil
		if shouldAdvanceQueueAfterTarget(stopRequested, status) {
			s.saveQueueState(i+1, req)
		} else {
			completed = false
		}
		cancel() // always cancel context after target is done
	}
	return completed
}

// closeQueueRun gives the instance its final status, persists it, and releases
// what the run held on the server.
func (s *Server) closeQueueRun(run *multiScanRun, ranScan, panicked bool) {
	instance, instanceID := run.instance, run.instanceID
	instance.mu.Lock()
	if instance.Status == "running" {
		if panicked {
			instance.Status = "stopped"
			instance.StopReason = "panic_recovered"
		} else if s.serverShuttingDown() {
			instance.Status = "stopped"
			instance.StopReason = "server_shutdown"
		} else {
			instance.Status = "finished"
		}
	}
	instance.FinishedAt = time.Now().Format(time.RFC3339)
	normalizeTerminalWildcardInstanceLocked(instance)
	instance.agent = nil
	instance.cancel = nil
	instance.sctx = nil
	status, stopReason := instance.Status, instance.StopReason
	instance.mu.Unlock()

	// Decide queue retention now, but do not unlink anything until the exact
	// terminal aggregate has been durably committed below. A failed snapshot
	// must leave enough state for a later GET retry or process restart.
	preserveQueue := shouldPreserveQueueStateOnExit(status, stopReason, panicked)
	if !ranScan {
		preserveQueue = stopReason == "server_shutdown" || panicked
	}
	if preserveQueue {
		log.Printf("[AUTO-RESUME] Preserving queue state after interrupted scan %s", instanceID)
	}

	// Always clean up server references (safe even if never set)
	s.mu.Lock()
	if s.currentScanID == instanceID {
		s.cancelScan = nil
		delete(s.currentAgents, instanceID)
	}
	s.mu.Unlock()

	if status == "paused" {
		s.markQueueStatePaused(instanceID)
	}
	if status != "stopped" || !instanceHasExactStopEvent(instance) {
		s.broadcastToInstance(instanceID, queueEndEvent(status, stopReason, run.req.Phases))
	}
	s.persistFinalSnapshot(run, preserveQueue)

	// No session writes this queue's scan.json any more. A stop that
	// landed after the last session ended, or before the first one started
	// on a resumed scan, has not reached it; record it so a restart does
	// not rebuild the stopped scan as paused. Read the status again: a
	// paused run can be stopped while it exits. A stop after this point
	// records itself once this run releases the queue lock.
	instance.mu.RLock()
	lastScanDir := instance.scanDir
	status, stopReason, finishedAt := instance.Status, instance.StopReason, instance.FinishedAt
	instance.mu.RUnlock()
	if lastScanDir == "" {
		lastScanDir = run.req.ResumeScanDir
	}
	s.persistStopToScanDir(lastScanDir, status, stopReason, finishedAt)
	s.broadcastDashboard(WSEvent{Type: "instance_updated", Content: instanceID})
	time.Sleep(500 * time.Millisecond)

	if !s.otherInstanceRunning(instanceID) {
		s.running.Store(false)
	}
	// Wake exactly one admission waiter (if any) now that this
	// instance has finished and a slot is free. Non-blocking send:
	// the channel is buffered to len=1 so a single pending wake is
	// always queued; additional terminate signals while a wake is
	// already pending are intentionally collapsed (the recipient
	// will re-check via runningCount and either admit or wait
	// again on the safety-net ticker). This wake fires regardless
	// of whether the scan finished, errored, was stopped, or
	// panicked.
	s.notifyAdmissionWake()
	log.Printf("[INFO] runMultiScan instance %s exited (ranScan=%v)", instanceID, ranScan)
}

// queueEndEvent is the last event of a queue that ended with this status.
func queueEndEvent(status, stopReason string, phases []int) WSEvent {
	switch status {
	case "paused":
		return WSEvent{Type: "paused", Content: "Scan queue paused"}
	case "stopped":
		if strings.HasPrefix(stopReason, "signal_") || stopReason == "panic_recovered" {
			return WSEvent{Type: "stopped", Content: "Scan queue interrupted; resume state saved"}
		}
		return WSEvent{Type: "stopped", Content: "Scan queue stopped"}
	}
	evt := WSEvent{Type: "queue_finished", Content: "Scan queue ended"}
	if phaseAllowed(phases, 22) {
		evt.CurrentPhase = 22
	}
	return evt
}

// persistFinalSnapshot writes the coherent terminal aggregate before it is
// exposed through the live API, then deletes the queue file unless it has to
// stay. A transient disk error keeps snapshotFinalizing true and is retried;
// terminal visibility never outruns durable findings/events.
func (s *Server) persistFinalSnapshot(run *multiScanRun, preserveQueue bool) {
	instance, instanceID := run.instance, run.instanceID
	// The final event is buffered and every session cleanup has run, so a
	// later exact-stop request may safely retry terminal persistence if the
	// writes below encounter a transient disk failure.
	instance.mu.Lock()
	instance.snapshotReady = true
	instance.mu.Unlock()
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if err = s.persistExactInstanceSnapshot(instance); err == nil {
			break
		}
		log.Printf("[scan] failed to persist exact terminal snapshot for %s (attempt %d/3): %v", instanceID, attempt, err)
		time.Sleep(time.Duration(attempt) * 50 * time.Millisecond)
	}
	if err != nil {
		log.Printf("[queue] preserving queue state for %s because exact terminal persistence failed", instanceID)
		return
	}
	instance.mu.Lock()
	instance.snapshotFinalizing = false
	instance.mu.Unlock()
	if preserveQueue {
		return
	}
	if err := s.clearQueueStateDurable(instanceID); err != nil {
		log.Printf("[queue] exact snapshot for %s is durable but queue deletion failed: %v", instanceID, err)
	}
}

// otherInstanceRunning reports whether any instance but this one is running.
func (s *Server) otherInstanceRunning(instanceID string) bool {
	s.instancesMu.RLock()
	defer s.instancesMu.RUnlock()
	for _, inst := range s.instances {
		inst.mu.RLock()
		running := inst.Status == "running" && inst.ID != instanceID
		inst.mu.RUnlock()
		if running {
			return true
		}
	}
	return false
}

// sendScanCompletionSummary sends the queue-level completion notification to
// the configured Discord and Telegram channels. Completion notifications are
// opt-in; per-finding alerts are sent elsewhere and are unaffected.
func (s *Server) sendScanCompletionSummary(discordWebhook string, totalTargets, vulnCount int) {
	if !s.notifyScanComplete.Load() {
		return
	}

	title := "✅ Scan Finished"
	if vulnCount > 0 {
		title = "✅ Scan Finished - Vulnerabilities Found"
	}
	desc := fmt.Sprintf("**Targets:** %d completed\n**Vulnerabilities:** %d found\n**Completed at:** %s", totalTargets, vulnCount, time.Now().Format("15:04:05 MST"))
	s.sendDiscordTo(discordWebhook, 0x3b82f6, title, desc)
	if s.telegramConfigured() {
		s.sendTelegram(0x3b82f6, title, desc)
	}
}

// ────────────────────────────────────────────────────────
// Mode-specific target handlers
// ────────────────────────────────────────────────────────

// Bounds on a scan folder built from a target. os.Root creates folders one
// level at a time, so the OS path limit no longer rejects absurdly deep
// targets; these caps keep folder creation cheap and every scan folder short
// enough to hold its files.
const (
	maxScanTargetDirSegments = 32
	maxScanDirPathLen        = 1024
)

// makeScanDir creates a per-target scan directory with nested structure: target/date/randomslug
func (s *Server) makeScanDir(target string) string {
	dateDir := time.Now().Format("2006-01-02")
	scanDirName := fmt.Sprintf("%s_%s", sanitizeTarget(target), randomSlug())
	rel := filepath.Join(scanTargetDirPath(target), dateDir, scanDirName)
	var err error
	if len(filepath.Join(s.dataDir, rel)) > maxScanDirPathLen {
		err = fmt.Errorf("folder path longer than %d bytes", maxScanDirPathLen)
	} else {
		err = s.createScanDir(rel, true)
	}
	if err != nil {
		// The target's folder is unusable (it runs through a symlink, into
		// another scan's folder, or cannot be created). Keep the scan inside
		// the data dir under "unknown" rather than lose its record.
		log.Printf("[WARN] Scan folder for target %q is unusable (%v); storing the scan under unknown/", target, err)
		rel = filepath.Join("unknown", dateDir, scanDirName)
		err = s.createScanDir(rel, true)
	}
	scanDir := filepath.Join(s.dataDir, rel)
	if err != nil {
		log.Printf("[ERROR] Failed to create scan directory %s: %v", scanDir, err)
	}
	return scanDir
}

// createScanDir creates rel, a path relative to the data dir, through an
// os.Root so a symlink already inside the data dir cannot send the new folders
// anywhere else on disk. With refuseNested it also refuses to put a new scan
// inside an existing scan's folder: the scan walker stops at the first
// scan.json, so a nested scan would never be listed, retained or deleted on
// its own.
func (s *Server) createScanDir(rel string, refuseNested bool) error {
	if err := os.MkdirAll(s.dataDir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(s.dataDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if refuseNested {
		for dir := filepath.Dir(rel); dir != "." && dir != string(os.PathSeparator); dir = filepath.Dir(dir) {
			// Same test the scan walker uses: any non-folder named scan.json.
			if info, err := root.Lstat(filepath.Join(dir, "scan.json")); err == nil && !info.IsDir() {
				return fmt.Errorf("%s already holds a scan", dir)
			}
		}
	}
	return root.MkdirAll(rel, 0o700)
}

// scanTargetDirPath maps a scan target to the folder, relative to the data
// dir, that its scans are stored under. Targets come from whoever starts the
// scan, so the folder is rebuilt from the target's path segments with empty
// and dot-only segments dropped: no target can climb out of the data dir or
// collapse onto it. Ordinary targets keep their existing layout
// ("example.com", "https:/example.com/app"). A first segment naming one of
// the data dir's reserved stores (uploads, schedules, saved scans, dot state)
// gets a prefix so scan output never lands inside those stores.
func scanTargetDirPath(target string) string {
	segments := strings.FieldsFunc(target, func(r rune) bool {
		return r == '/' || r == filepath.Separator
	})
	kept := make([]string, 0, len(segments))
	for _, seg := range segments {
		// "." and ".." (and longer runs of dots) never name a target folder.
		if strings.Trim(seg, ". ") == "" {
			continue
		}
		if len(kept) == maxScanTargetDirSegments {
			return "unknown"
		}
		kept = append(kept, seg)
	}
	if len(kept) == 0 {
		return "unknown"
	}
	if reservedTopLevelEntry(kept[0]) {
		kept[0] = "target-" + kept[0]
	}
	return strings.Join(kept, string(os.PathSeparator))
}

// findLatestScanDirForTarget returns the newest scan folder on disk for target
// that belongs to the queue instanceID. A resume adopts only a folder of its
// own queue: on a server that runs scans for several operators or API tokens,
// another queue's folder for the same target belongs to someone else, and
// adopting it would show this scan that scan's events, findings and agent
// state and let it write into them. With no instance ID there is nothing to
// match, so no folder is adopted and the caller starts a new one. A wildcard
// child record shares its parent's instance ID and can share its target too,
// so only top-level records count.
func (s *Server) findLatestScanDirForTarget(instanceID, target string) string {
	cleanTarget := normalizeScanTarget(target)
	if cleanTarget == "" || instanceID == "" {
		return ""
	}
	var latestDir string
	var latestTime time.Time
	for _, entry := range s.findAllScans() {
		if entry.rec.InstanceID == instanceID && entry.rec.ParentTarget == "" && normalizeScanTarget(entry.rec.Target) == cleanTarget {
			t, err := time.Parse(time.RFC3339Nano, entry.rec.StartedAt)
			if err != nil {
				t, _ = time.Parse(time.RFC3339, entry.rec.StartedAt)
			}
			if t.After(latestTime) || latestDir == "" {
				latestTime = t
				latestDir = entry.dir
			}
		}
	}
	return latestDir
}

func (s *Server) scanDirForResume(req ScanRequest, target string) (string, bool) {
	if !req.IsResume {
		return s.makeScanDir(target), false
	}
	if req.ResumeScanDir != "" {
		if req.ResumeActiveTarget == "" || req.ResumeActiveTarget == target {
			if dir, ok := s.resumeScanDirOrNew(req.ResumeScanDir, target); ok {
				return dir, true
			}
		}
	}
	if latestDir := s.findLatestScanDirForTarget(req.InstanceID, target); latestDir != "" {
		log.Printf("[AUTO-RESUME] Resuming latest existing scan dir on disk: %s", latestDir)
		return latestDir, true
	}
	return s.makeScanDir(target), false
}

func (s *Server) scanDirForWildcardSubdomainResume(req ScanRequest, subdomain string, subIndex int) (string, bool) {
	if !req.IsResume || req.ResumeSubScanDir == "" {
		return s.makeScanDir(subdomain), false
	}
	if req.ResumeSubIndex != subIndex {
		return s.makeScanDir(subdomain), false
	}
	if req.ResumeSubScanTarget != "" && req.ResumeSubScanTarget != subdomain {
		return s.makeScanDir(subdomain), false
	}
	return s.resumeScanDirOrNew(req.ResumeSubScanDir, subdomain)
}

func (s *Server) resumeScanDirOrNew(scanDir, target string) (string, bool) {
	cleanDir := filepath.Clean(scanDir)
	dataDir := filepath.Clean(s.dataDir)
	rel, err := filepath.Rel(dataDir, cleanDir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		log.Printf("[AUTO-RESUME] Ignoring unsafe resume scan dir %q", scanDir)
		return s.makeScanDir(target), false
	}
	if err := s.createScanDir(rel, false); err != nil {
		log.Printf("[AUTO-RESUME] Failed to reuse scan dir %s: %v", cleanDir, err)
		return s.makeScanDir(target), false
	}
	return cleanDir, true
}

func loadScanRecordFromDir(scanDir string) (*ScanRecord, bool) {
	if scanDir == "" {
		return nil, false
	}
	data, err := os.ReadFile(filepath.Join(scanDir, "scan.json"))
	if err != nil {
		return nil, false
	}
	var rec ScanRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, false
	}
	if rec.EventsJournal {
		rec.Events = nil
		total, _, err := walkEventJournal(scanDir, func(_ int, event WSEvent) { rec.Events = append(rec.Events, event) })
		if err != nil {
			return nil, false
		}
		rec.EventsTotal = total
		rec.EventsTruncated = false
	}
	return &rec, true
}

func subdomainTargetsFromRecord(rec *ScanRecord) []string {
	if rec == nil {
		return nil
	}
	seen := make(map[string]bool)
	targets := make([]string, 0, len(rec.SubScans))
	for _, child := range rec.SubScans {
		target := strings.TrimSpace(child.Target)
		if target == "" || seen[target] {
			continue
		}
		seen[target] = true
		targets = append(targets, target)
	}
	return targets
}

// newScanSession builds the agent session for one target from the scan request.
// The caller adds what differs per scan mode, above all the instruction.
func (s *Server) newScanSession(ctx context.Context, scanCfg *config.Config, req ScanRequest, target, scanDir, scanMode string) *scanSession {
	return &scanSession{
		id:                 filepath.Base(scanDir),
		target:             target,
		scanDir:            scanDir,
		cfg:                scanCfg,
		server:             s,
		codeScanMode:       req.codeScanMode,
		allowLoopbackPorts: req.allowLoopbackPorts,
		name:               req.Name,
		userInstruction:    req.Instruction,
		severityFilter:     req.SeverityFilter,
		discordWebhook:     req.DiscordWebhook,
		instanceID:         req.InstanceID,
		parentCtx:          ctx,
		scanMode:           scanMode,
		companyName:        req.CompanyName,
		logoPath:           req.LogoPath,
		phases:             req.Phases,
		reconMode:          req.ReconMode,
		scanIntensity:      req.ScanIntensity,
		targetAuth:         req.TargetAuth,
		targetAuthB:        req.TargetAuthSecondary,
		sourceRepo:         req.SourceRepo,
		scanContext:        req.ScanContext,
		machineOrigin:      req.MachineOrigin,
		lostSecrets:        req.lostSecrets(),
		llmClient:          s.scanLLMClientForRequest(req, scanCfg),
	}
}

// singleTargetInstruction tells the agent how to scan one site.
func singleTargetInstruction(scanCfg *config.Config, req ScanRequest, target string, resumed bool) string {
	instruction := "This is a SINGLE TARGET scan. Do NOT enumerate subdomains or perform wildcard discovery. Only test the exact target URL provided. Focus on the main domain/IP only. " + req.Instruction
	if resumed {
		instruction += " This is an AUTO-RESUMED scan. Before doing new work, read existing notes and files in the current workspace, then continue from the last saved evidence instead of starting discovery from scratch."
	}
	instruction += buildPhaseFilterInstruction(req.Phases)
	instruction += buildActivityPolicyInstruction(req.ReconMode, req.ScanIntensity)
	return buildAutonomousInstruction(target, instruction, scanCfg.AllowLocalTargets)
}

// dastTargetInstruction tells the agent how to scan one URL in DAST mode.
func dastTargetInstruction(scanCfg *config.Config, req ScanRequest, target string, resumed bool) string {
	instruction := buildDASTInstruction(target, scanCfg.AllowLocalTargets)
	if req.Instruction != "" {
		instruction += "\n\n" + req.Instruction
	}
	if resumed {
		instruction += "\n\n## AUTO-RESUME\nRead existing notes and files in the current workspace first, then continue from the last saved evidence instead of starting from scratch."
	}
	instruction += buildPhaseFilterInstruction(req.Phases)
	return instruction + buildActivityPolicyInstruction(req.ReconMode, req.ScanIntensity)
}

// runOneTarget scans one target in a single session (single-site or DAST mode).
func (s *Server) runOneTarget(ctx context.Context, scanCfg *config.Config, req ScanRequest, target string, idx, total int) {
	scanMode, instructionFor := "single", singleTargetInstruction
	started := fmt.Sprintf("Scanning target %d/%d: %s", idx+1, total, target)
	completed := fmt.Sprintf("Target %d/%d completed: %s", idx+1, total, target)
	if req.ScanMode == "dast" {
		scanMode, instructionFor = "dast", dastTargetInstruction
		started = fmt.Sprintf("[DAST] Scanning URL: %s", target)
		completed = fmt.Sprintf("[DAST] Completed: %s", target)
	}

	scanDir, resumed := s.scanDirForResume(req, target)
	s.saveQueueState(idx, req, queueProgress{
		ActiveTarget:  target,
		ActiveScanDir: scanDir,
		ActiveScanID:  filepath.Base(scanDir),
	})
	s.broadcastToInstance(req.InstanceID, WSEvent{
		Type:         "target_started",
		Content:      started,
		Target:       target,
		AgentID:      filepath.Base(scanDir),
		TargetIndex:  idx + 1,
		TotalTargets: total,
		CurrentPhase: firstSelectedPhase(req.Phases),
	})

	sess := s.newScanSession(ctx, scanCfg, req, target, scanDir, scanMode)
	sess.instruction = instructionFor(scanCfg, req, target, resumed)
	sess.genReport = true
	sess.resetState = !resumed
	s.executeScanSession(sess)
	if s.instanceInterrupted(req.InstanceID) || s.serverShuttingDown() || (ctx != nil && ctx.Err() != nil) {
		return
	}

	s.broadcastToInstance(req.InstanceID, WSEvent{
		Type:         "target_completed",
		Content:      completed,
		Target:       target,
		TargetIndex:  idx + 1,
		TotalTargets: total,
	})
}

// beginWildcardSubScan is the serialization point between per-host dispatch
// and an exact stop. If dispatch wins, the stop snapshot includes immutable
// positive evidence (ID + started_at). If stop wins, no new child can start.
func (s *Server) beginWildcardSubScan(instanceID string, index int, target, childID string) bool {
	inst := s.instance(instanceID)
	if inst == nil {
		return false
	}

	inst.mu.Lock()
	defer inst.mu.Unlock()
	if inst.Status != "running" || index < 0 || index >= len(inst.SubScans) {
		return false
	}
	child := inst.SubScans[index]
	child.Target = target
	child.Status = "running"
	child.ID = childID
	if child.StartedAt == "" {
		child.StartedAt = time.Now().Format(time.RFC3339Nano)
	}
	inst.SubScans[index] = child
	inst.SubScanRunning = 1
	remaining := max(inst.SubScanTotal-inst.SubScanCompleted-1, 0)
	inst.SubScanRemaining = remaining
	return true
}

func commandRateForPolicy(policy scanctx.RequestRatePolicy) int {
	if !policy.Enabled() {
		if cfg := config.Get(); cfg != nil && cfg.RateLimitRPS > 0 {
			policy = scanctx.RequestRatePolicy{MaxRPS: cfg.RateLimitRPS}
		}
	}
	if rate := policy.CommandRPS(); rate > 0 {
		return rate
	}
	return 1
}

func commandDelayForPolicy(policy scanctx.RequestRatePolicy) string {
	if !policy.Enabled() {
		if cfg := config.Get(); cfg != nil && cfg.RateLimitRPS > 0 {
			policy = scanctx.RequestRatePolicy{MaxRPS: cfg.RateLimitRPS}
		}
	}
	delay := policy.Delay()
	if delay <= 0 {
		return "1s"
	}
	if delay%time.Second == 0 {
		return strconv.Itoa(int(delay/time.Second)) + "s"
	}
	return strconv.Itoa(int(delay/time.Millisecond)) + "ms"
}

// buildDiscoveryInstruction creates the Phase 1 subdomain enumeration instruction.
func buildDiscoveryInstruction(target, reconMode string, ratePolicy scanctx.RequestRatePolicy) string {
	if agent.NormalizeActivityMode(reconMode) == agent.ActivityModePassive {
		return buildPassiveDiscoveryInstruction(target)
	}
	rate := commandRateForPolicy(ratePolicy)
	delay := commandDelayForPolicy(ratePolicy)

	instruction := `# PHASE 1: SUBDOMAIN ENUMERATION ONLY

## YOUR TASK: Find ALL subdomains of TARGET — NOTHING ELSE.

## STRICT RULES:
- You are ONLY allowed to enumerate subdomains in this phase.
- DO NOT run any vulnerability scanners (nuclei, sqlmap, ffuf, gobuster, nikto, etc.).
- DO NOT test for XSS, SQLi, SSRF, IDOR, or any other vulnerability.
- DO NOT analyze JavaScript files, test authentication, or probe endpoints.
- If a source fails or limits your requests, try it once more at most, then go on without it. Do not wait for it with sleep.
- After collecting subdomains, you MUST call finish IMMEDIATELY.

## SAVE ALL FILES IN THE CURRENT DIRECTORY
Save all output files directly in the current working directory (not subdirectories).

## SUBDOMAIN ENUMERATION COMMANDS - RUN ALL:

## REQUEST RATE LIMIT
All target-touching commands must stay at or below RATE_LIMIT requests/sec. Use RATE_DELAY or slower when a tool needs an explicit delay.

# 1. subfinder (passive)
subfinder -d TARGET -recursive -silent -o ./passive_subfinder.txt
subfinder -d TARGET -all -recursive -silent -o ./passive_subfinder2.txt

# 2. Certificate Transparency (curl)
curl -s "https://crt.sh/?q=%.TARGET&output=json" | jq -r '.[].name_value' 2>/dev/null | sort -u > ./passive_crt.txt

# 3. findomain
findomain -t TARGET --unique-output ./passive_findomain.txt 2>/dev/null || true

# 4. assetfinder
assetfinder --subs-only TARGET | tee ./passive_assetfinder.txt 2>/dev/null || true

# 5. DNS Bufferover
curl -s "https://dns.bufferover.run/dns?q=.TARGET" | jq -r '.FDNS_A[]' 2>/dev/null | cut -d',' -f2 | sort -u > ./passive_dnsbufferover.txt
curl -s "https://dns.bufferover.run/dns?q=.TARGET" | jq -r '.RDNS[]' 2>/dev/null | cut -d',' -f1 | sort -u >> ./passive_dnsbufferover.txt

# 6. Wayback Machine
curl -s "https://web.archive.org/cdx/search/cdx?url=*.TARGET/*&output=json&fl=original&filter=statuscode:200" | jq -r '.[].original' 2>/dev/null | cut -d'/' -f3 | sort -u > ./archive_subdomains.txt

# 7. Active enumeration
subfinder -d TARGET -all -recursive -rl RATE_LIMIT -t RATE_LIMIT -o ./active_subfinder.txt

# 8. MERGE ALL RESULTS
cat ./passive_*.txt ./active_*.txt ./archive_subdomains.txt 2>/dev/null | grep -v '*' | grep -v '@' | sort -u > ./all_subdomains.txt
echo "Total unique subdomains found:"
wc -l ./all_subdomains.txt

# 9. RESOLVE TO FIND LIVE HOSTS
cat ./all_subdomains.txt | dnsx -silent -a -resp -rl RATE_LIMIT -threads RATE_LIMIT -o ./live_resolved.txt 2>/dev/null || true
cat ./live_resolved.txt | cut -d' ' -f1 | grep -v '^$' | sort -u > ./live_subdomains.txt
echo "Live subdomains:"
wc -l ./live_subdomains.txt

## FINAL STEP (MANDATORY):
1. Call add_note with the complete list of live subdomains from ./live_subdomains.txt
2. Call finish IMMEDIATELY after. The system will handle vulnerability scanning of each subdomain separately.

DO NOT continue past this point. DO NOT scan for vulnerabilities. Call finish NOW.`

	// Replace TARGET placeholder with actual target
	instruction = strings.ReplaceAll(instruction, "TARGET", target)
	instruction = strings.ReplaceAll(instruction, "RATE_LIMIT", strconv.Itoa(rate))
	instruction = strings.ReplaceAll(instruction, "RATE_DELAY", delay)
	return instruction
}

func buildPassiveDiscoveryInstruction(target string) string {
	instruction := `# PHASE 1: PASSIVE SUBDOMAIN ENUMERATION ONLY

## YOUR TASK: Find subdomains of TARGET without direct target contact.

## STRICT PASSIVE RULES:
- Do NOT send HTTP requests, browser traffic, port scans, DNS brute force, crawlers, fingerprinting probes, or payloads to TARGET or discovered subdomains.
- Do NOT run dnsx, httpx, nmap, naabu, masscan, ffuf, gobuster, dirsearch, feroxbuster, katana, gospider, nuclei, sqlmap, dalfox, nikto, wpscan, whatweb, ping, dig, host, or nslookup against the target.
- Use passive sources only: web_search, certificate transparency, public archives, search engines, third-party intel datasets, existing notes, and already collected files.
- If a source fails or limits your requests, try it once more at most, then go on without it. Do not wait for it with sleep.
- After collecting passive names, call finish IMMEDIATELY. The system will handle the selected scanning policy separately.

## SAVE ALL FILES IN THE CURRENT DIRECTORY
Save all output files directly in the current working directory.

## PASSIVE ENUMERATION COMMANDS:

# 1. Passive provider tools when available
subfinder -d TARGET -recursive -silent -o ./passive_subfinder.txt 2>/dev/null || true
subfinder -d TARGET -all -recursive -silent -o ./passive_subfinder2.txt 2>/dev/null || true
findomain -t TARGET --unique-output ./passive_findomain.txt 2>/dev/null || true
assetfinder --subs-only TARGET | tee ./passive_assetfinder.txt 2>/dev/null || true

# 2. Public third-party datasets
curl -s "https://crt.sh/?q=%.TARGET&output=json" | jq -r '.[].name_value' 2>/dev/null | sort -u > ./passive_crt.txt || true
curl -s "https://dns.bufferover.run/dns?q=.TARGET" | jq -r '.FDNS_A[]?' 2>/dev/null | cut -d',' -f2 | sort -u > ./passive_dnsbufferover.txt || true
curl -s "https://dns.bufferover.run/dns?q=.TARGET" | jq -r '.RDNS[]?' 2>/dev/null | cut -d',' -f1 | sort -u >> ./passive_dnsbufferover.txt || true
curl -s "https://web.archive.org/cdx/search/cdx?url=*.TARGET/*&output=json&fl=original&filter=statuscode:200" | jq -r '.[].original' 2>/dev/null | cut -d'/' -f3 | sort -u > ./archive_subdomains.txt || true

# 3. Merge passive names only. Do not resolve or probe them.
cat ./passive_*.txt ./archive_subdomains.txt 2>/dev/null | grep -v '*' | grep -v '@' | sort -u > ./all_subdomains.txt
echo "Total passive subdomains found:"
wc -l ./all_subdomains.txt

## FINAL STEP (MANDATORY):
1. Call add_note with the complete passive subdomain list from ./all_subdomains.txt.
2. Call finish IMMEDIATELY after.

DO NOT resolve hosts. DO NOT verify liveness. DO NOT scan for vulnerabilities. Call finish NOW.`

	instruction = strings.ReplaceAll(instruction, "TARGET", target)
	return instruction
}

func (s *Server) notifyAdmissionWake() {
	select {
	case s.admissionWake <- struct{}{}:
	default:
	}
}
