package web

import (
	"context"
	"fmt"
	"log"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/tools/notes"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

// wildcardRun is the scan of one wildcard target: find its hosts (phase 1),
// then assess each host in its own session (phase 2).
type wildcardRun struct {
	s          *Server
	ctx        context.Context
	cfg        *config.Config
	req        ScanRequest
	target     string
	idx, total int

	// subject keeps the registrable root, which drives enumeration, apart from
	// the exact host the operator supplied, which is always assessed (see
	// wildcard_target.go).
	subject wildcardTarget
	// findingsID is the reporting context in which every host's findings
	// collect. It lives as long as the run.
	findingsID string
	scanDir    string
	record     *ScanRecord

	hosts []string
	next  int // index of the first host that still needs a scan
	// savedHosts is true when hosts was restored from the list saved after
	// filtering and capping (queue state or the parent record), which is what
	// next points into. A raw discovery re-read is not that list.
	savedHosts bool

	// hostAnswers reports whether anything answers for a discovered host.
	hostAnswers func(ctx context.Context, host string) bool

	stopped bool
	// interruptReason is the recoverable stop reason when the run ends because
	// of a server shutdown observed before the instance status was flipped.
	interruptReason string
}

// runWildcardTarget handles wildcard mode for one target.
func (s *Server) runWildcardTarget(ctx context.Context, scanCfg *config.Config, req ScanRequest, target string, idx, total int) {
	w := &wildcardRun{
		s: s, ctx: ctx, cfg: scanCfg, req: req, target: target, idx: idx, total: total,
		subject:    parseWildcardTarget(target),
		findingsID: fmt.Sprintf("wc-%s-%s", req.InstanceID, sanitizeTarget(target)),
	}
	w.hostAnswers = s.hostAnswers
	if w.hostAnswers == nil {
		w.hostAnswers = newHostProbe(agent.EffectiveRequestRatePolicy(scanCfg, req.Instruction).Delay(), s.localGuard(nil)).answers
	}
	w.run()
}

func (w *wildcardRun) run() {
	if !w.req.IsResume {
		reporting.ResetVulnerabilitiesForContext(w.findingsID) // start clean
	}
	defer func() {
		reporting.CleanupContext(w.findingsID)
		log.Printf("[wildcard] Cleaned up parent reporting context: %s", w.findingsID)
	}()

	// ── PHASE 1: Subdomain Discovery ──
	scanDir, resumed := w.s.scanDirForResume(w.req, w.target)
	w.scanDir = scanDir
	if resumed && w.req.ResumeDiscoveryDone {
		w.restoreHosts()
	} else if !w.discoverHosts(resumed) {
		return
	}

	// Mandatory inventory merge: the exact operator-supplied target (with its
	// original scheme/port/path context when provided) and the authorized
	// registrable root are ALWAYS assessment subjects. An empty or filtered
	// discovery result can never remove them - this merge is the last word
	// on inventory membership. It is order-stable, so resume indexes that
	// were persisted against the earlier inventory remain valid.
	w.hosts = mergeWildcardInventory(w.hosts, w.subject)
	if w.req.IsResume {
		w.restoreFindings()
	}
	log.Printf("[INFO] Assessment inventory for %s: %d host(s) (supplied target %q, discovery root %q)", w.target, len(w.hosts), w.subject.Assessment, w.subject.Root)
	w.broadcast(WSEvent{
		Type:         "target_completed",
		Content:      fmt.Sprintf("[PHASE 1] Discovery complete: %d host(s) in the assessment inventory for %s (supplied target and authorized root domain always included). Now scanning each individually.", len(w.hosts), w.target),
		Target:       w.target,
		TargetIndex:  w.idx + 1,
		TotalTargets: w.total,
	})
	w.dropExcludedHosts()
	w.capHosts()
	w.startInventory()

	// ── PHASE 2: Scan each subdomain individually ──
	for j := w.next; j < len(w.hosts) && w.scanHost(j); j++ {
	}
	w.finish()
}

func (w *wildcardRun) broadcast(evt WSEvent) { w.s.broadcastToInstance(w.req.InstanceID, evt) }

// loadRecord reads the parent record from disk if the run has none yet.
func (w *wildcardRun) loadRecord() {
	if w.record == nil {
		w.record, _ = loadScanRecordFromDir(w.scanDir)
	}
}

// saveRecord persists the parent record and shows its progress on the instance.
func (w *wildcardRun) saveRecord() {
	w.s.saveScanRecordTo(w.record, w.scanDir)
	w.s.mirrorWildcardProgress(w.req.InstanceID, w.record)
}

// saveQueue persists where the run is, so a restart can continue it.
func (w *wildcardRun) saveQueue(progress queueProgress) {
	progress.ActiveTarget = w.target
	progress.ActiveScanDir = w.scanDir
	progress.ActiveScanID = filepath.Base(w.scanDir)
	w.s.saveQueueState(w.idx, w.req, progress)
}

// restoreHosts picks the host list and position of an interrupted run up again.
func (w *wildcardRun) restoreHosts() {
	w.next = w.req.ResumeSubIndex
	w.hosts = append([]string(nil), w.req.ResumeSubdomains...)
	if len(w.hosts) == 0 {
		if rec, ok := loadScanRecordFromDir(w.scanDir); ok {
			w.record = rec
			w.hosts = subdomainTargetsFromRecord(rec)
		}
	}
	w.savedHosts = len(w.hosts) > 0
	if len(w.hosts) == 0 {
		w.hosts = w.s.collectSubdomains(w.scanDir, w.subject.Root, "")
	}
	log.Printf("[AUTO-RESUME] Resuming wildcard scan for %s at subdomain index %d/%d (scanDir=%s)", w.target, w.next, len(w.hosts), w.scanDir)
	w.broadcast(WSEvent{
		Type:           "target_started",
		Content:        fmt.Sprintf("[AUTO-RESUME] Resuming wildcard scan for %s at subdomain %d/%d", w.target, min(w.next+1, len(w.hosts)), len(w.hosts)),
		Target:         w.target,
		AgentID:        filepath.Base(w.scanDir),
		TargetIndex:    w.idx + 1,
		TotalTargets:   w.total,
		SubTargetTotal: len(w.hosts),
		ParentTarget:   w.target,
		CurrentPhase:   firstSelectedPhase(w.req.Phases),
	})
}

// discoverHosts runs the discovery session and collects the hosts it found. It
// reports false if the run was interrupted.
func (w *wildcardRun) discoverHosts(resumed bool) bool {
	s, req := w.s, w.req
	w.saveQueue(queueProgress{})

	// Organization-wide enumeration runs against the registrable root
	// (www.example.com -> example.com), never the raw input string.
	instruction := buildDiscoveryInstruction(w.subject.Root, req.ReconMode, agent.EffectiveRequestRatePolicy(w.cfg, req.Instruction))
	if req.Instruction != "" {
		instruction += "\n\n" + req.Instruction
	}
	instruction += buildActivityPolicyInstruction(req.ReconMode, req.ScanIntensity)

	w.broadcast(WSEvent{
		Type:         "target_started",
		Content:      fmt.Sprintf("[PHASE 1] Discovering subdomains for: %s", w.target),
		Target:       w.target,
		AgentID:      filepath.Base(w.scanDir),
		TargetIndex:  w.idx + 1,
		TotalTargets: w.total,
		CurrentPhase: 1,
	})

	sess := s.newScanSession(w.ctx, w.cfg, req, w.target, w.scanDir, "wildcard")
	sess.instruction = instruction
	sess.discoveryMode = true
	sess.resetState = !resumed
	// The session's notes are one of the places hosts are collected from, so
	// they are cleaned up here and not by the session.
	sess.skipNotesCleanup = true
	s.executeScanSession(sess)
	if s.instanceInterrupted(req.InstanceID) {
		return false
	}
	w.record = sess.record
	if w.record != nil {
		discovery := subScanSummaryFromRecord(w.record)
		w.record.Discovery = &discovery
	}

	notesID := ""
	if sess.sctx != nil {
		notesID = sess.sctx.ID
	}
	w.hosts = s.collectSubdomains(w.scanDir, w.subject.Root, notesID)
	if notesID != "" {
		notes.CleanupContext(notesID)
		log.Printf("[wildcard] Cleaned up discovery notes context: %s", notesID)
	}
	return true
}

// restoreFindings rebuilds the shared findings from the durable child records:
// previously verified findings must not disappear (nor be re-attributed to the
// first resumed child) after a restart.
func (w *wildcardRun) restoreFindings() {
	w.loadRecord()
	n := w.s.reseedWildcardParentVulnerabilities(w.findingsID, w.req.InstanceID, w.record)
	if n == 0 {
		return
	}
	log.Printf("[AUTO-RESUME] Restored %d previously verified findings into parent reporting context for %s", n, w.target)
	w.broadcast(WSEvent{
		Type:    "message",
		Target:  w.target,
		Content: fmt.Sprintf("[AUTO-RESUME] Restored %d previously verified findings from completed host assessments.", n),
	})
}

// dropExcludedHosts removes discovered hosts the operator never wants scanned
// (dev/staging/internal/etc.). It runs BEFORE the resource cap, so exclusions
// free up budget the cap would otherwise spend on unwanted hosts. The supplied
// target and the authorized root are mandatory and always survive. On a resume
// of a saved inventory the server-wide patterns come from the live config and
// may have changed, so positions the scan has already moved past and hosts with
// a started child are kept: next must keep pointing at the same host.
func (w *wildcardRun) dropExcludedHosts() {
	patterns := effectiveWildcardExcludes(w.cfg, w.req)
	if len(patterns) == 0 {
		return
	}
	consumed := 0
	var existing []SubScanSummary
	if w.savedHosts {
		consumed = w.next
		if w.record != nil {
			existing = w.record.SubScans
		}
	}
	kept, excluded := filterExcludedSubdomains(w.hosts, patterns, consumed, existing, w.subject.Assessment, w.subject.Root)
	if excluded == 0 {
		return
	}
	if w.record != nil {
		w.record.SubScanSkipped += excluded
	}
	w.hosts = kept
	log.Printf("[wildcard] Subdomain exclusions removed %d discovered host(s); %d remain (patterns=%v, XALGORIX_WILDCARD_EXCLUDE / exclude_subdomains); supplied target and root retained", excluded, len(kept), patterns)
	w.broadcast(WSEvent{
		Type:         "message",
		Target:       w.target,
		Content:      fmt.Sprintf("🔽 Subdomain exclusion: skipped %d discovered host(s) matching operator patterns; %d host(s) will be scanned (supplied target and authorized root always included).", excluded, len(kept)),
		TargetIndex:  w.idx + 1,
		TotalTargets: w.total,
	})
}

// capHosts applies the optional limit on hosts. A wildcard target is one
// user-visible scan, but every discovered live subdomain is intentionally
// expanded into a full agent session: coverage takes priority over an arbitrary
// fan-out limit, so the default is unlimited. The cap covers DISCOVERED hosts
// only: the exact operator-supplied target and the authorized root always
// survive it. Order-stable and idempotent across a resume rebuild.
func (w *wildcardRun) capHosts() {
	if w.cfg == nil || w.cfg.MaxWildcardSubdomains <= 0 || len(w.hosts) <= w.cfg.MaxWildcardSubdomains {
		return
	}
	var existing []SubScanSummary
	if w.record != nil {
		existing = w.record.SubScans
	}
	kept, skipped := capWildcardInventory(w.hosts, w.cfg.MaxWildcardSubdomains, w.next, w.subject, existing)
	if w.record != nil {
		w.record.SubScanSkipped += skipped
	}
	w.hosts = kept
	log.Printf("[wildcard] Explicitly capped full subdomain scans at %d; skipping %d discovered candidates (XALGORIX_MAX_WILDCARD_SUBDOMAINS); mandatory targets retained", len(kept), skipped)
	w.broadcast(WSEvent{
		Type:    "message",
		Target:  w.target,
		Content: fmt.Sprintf("⚠️ Explicit wildcard scan resource cap: scanning %d host(s) (mandatory targets retained); %d additional discovered candidates were not expanded into full LLM sessions.", len(w.hosts), skipped),
	})
}

// startInventory writes the final host list to the parent record and the queue.
// Per-child metadata (scan id, lifecycle timestamps, vuln/token counters, and
// any pre-restart "failed" outcome) is preserved: a resume rebuild that reset
// these would orphan the child scan records on disk, break a later vuln reseed,
// and re-brand a failed host assessment as finished.
func (w *wildcardRun) startInventory() {
	existing := make(map[string]SubScanSummary)
	if w.record != nil {
		for _, child := range w.record.SubScans {
			if prev, ok := existing[child.Target]; !ok || (child.ID != "" && prev.ID == "") {
				existing[child.Target] = child
			}
		}
	}
	w.next = clampInt(w.next, 0, len(w.hosts))
	children := make([]SubScanSummary, 0, len(w.hosts))
	for i, host := range w.hosts {
		child := existing[host]
		child.Target = host
		if i >= w.next {
			child.Status = "pending"
		} else if !isTerminalScanStatus(child.Status) {
			child.Status = "finished"
		}
		children = append(children, child)
	}
	w.loadRecord()
	if rec := w.record; rec != nil {
		rec.SubScans = children
		rec.SubScanTotal = len(w.hosts)
		rec.SubScanCompleted = w.next
		rec.SubScanRunning = 0
		rec.SubScanRemaining = len(w.hosts) - w.next
		rec.Status = "running"
		rec.FinishedAt = ""
		rec.StopReason = ""
		w.s.refreshWildcardAssessmentChildren(rec)
		aggregateWildcardAssessment(rec)
		w.saveRecord()
	}
	w.saveQueue(queueProgress{
		WildcardDiscoveryDone: true,
		WildcardSubdomains:    w.hosts,
		WildcardSubIndex:      w.next,
	})
	w.broadcast(WSEvent{
		Type:           "subdomains_discovered",
		Content:        fmt.Sprintf("Discovered %d subdomains for %s", len(w.hosts), w.target),
		Target:         w.target,
		Output:         strings.Join(w.hosts, "\n"),
		TargetIndex:    w.idx + 1,
		TotalTargets:   w.total,
		SubTargetTotal: len(w.hosts),
		ParentTarget:   w.target,
		CurrentPhase:   firstSelectedPhase(w.req.Phases),
	})
}

// saveProgress records that the hosts before nextIndex are done and that the
// one at runningIndex (-1 for none) is being scanned in activeDir. lastOutcome
// is the outcome of the host just moved past ("" when not applicable). A failed
// or crashed host assessment must never be recorded as "finished": unfinished
// work stays identifiable in the parent inventory while the run continues with
// the remaining hosts.
func (w *wildcardRun) saveProgress(nextIndex, runningIndex int, activeDir, lastOutcome string) {
	activeHost, activeID := "", ""
	if activeDir != "" {
		activeHost, activeID = w.hosts[runningIndex], filepath.Base(activeDir)
	}
	w.loadRecord()
	if rec := w.record; rec != nil {
		now := time.Now().Format(time.RFC3339)
		existing := make(map[string]SubScanSummary)
		for _, child := range rec.SubScans {
			existing[child.Target] = child
		}
		children := make([]SubScanSummary, 0, len(w.hosts))
		completed, running := 0, 0
		for i, host := range w.hosts {
			child := existing[host]
			child.Target = host
			switch {
			case i == runningIndex:
				child.Status = "running"
				if activeDir != "" {
					child.ID = activeID
					if child.StartedAt == "" {
						child.StartedAt = now
					}
				}
				running++
			case i < nextIndex:
				if child.Status == "" || child.Status == "pending" || child.Status == "running" {
					child.Status = "finished"
					if i == nextIndex-1 && lastOutcome != "" {
						child.Status = lastOutcome
					}
				}
				if child.FinishedAt == "" {
					child.FinishedAt = now
				}
				completed++
			default:
				if child.Status == "" || child.Status == "running" {
					child.Status = "pending"
				}
			}
			children = append(children, child)
		}
		rec.SubScans = children
		rec.SubScanTotal = len(w.hosts)
		rec.SubScanCompleted = completed
		rec.SubScanRunning = running
		rec.SubScanRemaining = len(w.hosts) - completed - running
		rec.Status = "running"
		aggregateWildcardAssessment(rec)
		w.addInstanceTotals()
		w.saveRecord()
	}
	w.saveQueue(queueProgress{
		WildcardActiveTarget:  activeHost,
		WildcardActiveScanDir: activeDir,
		WildcardActiveScanID:  activeID,
		WildcardDiscoveryDone: true,
		WildcardSubdomains:    w.hosts,
		WildcardSubIndex:      nextIndex,
	})
}

// addInstanceTotals raises the parent record's counters to the instance's,
// which add up every session of the run.
func (w *wildcardRun) addInstanceTotals() {
	w.s.instancesMu.RLock()
	inst := w.s.instances[w.req.InstanceID]
	w.s.instancesMu.RUnlock()
	if inst == nil {
		return
	}
	inst.mu.RLock()
	defer inst.mu.RUnlock()
	rec := w.record
	rec.TotalTokens = max(rec.TotalTokens, inst.TotalTokens)
	rec.Iterations = max(rec.Iterations, inst.Iterations)
	rec.ToolCalls = max(rec.ToolCalls, inst.ToolCalls)
	rec.AssessmentProgress = max(rec.AssessmentProgress, inst.AssessmentProgress)
	rec.UsageBySession = cloneSessionUsage(inst.UsageBySession)
}

// interruptedBefore reports whether the run has to end before host j. Stop All,
// single-stop, pause and delete flip the instance status, which
// instanceInterrupted observes. A server shutdown is checked separately: its
// signal handler flips instance statuses only after it has already stopped the
// agents.
func (w *wildcardRun) interruptedBefore(j int) bool {
	if w.s.serverShuttingDown() {
		log.Printf("[INFO] Subdomain loop interrupted by server shutdown at %d/%d for %s", j+1, len(w.hosts), w.target)
		w.interruptReason = "server_shutdown"
		return true
	}
	if w.s.instanceInterrupted(w.req.InstanceID) {
		log.Printf("[INFO] Subdomain loop stopped by user at %d/%d for %s", j+1, len(w.hosts), w.target)
		if !serverInstanceHasExactStopEvent(w.s, w.req.InstanceID) {
			w.broadcast(WSEvent{Type: "stopped", Content: "Scan queue stopped by user"})
		}
		return true
	}
	return false
}

// scanHost scans host j and reports whether the run goes on to the next one.
func (w *wildcardRun) scanHost(j int) bool {
	if !w.pickHost(j) {
		return true
	}
	if w.interruptedBefore(j) {
		w.stopped = true
		return false
	}
	host := w.hosts[j]
	logMemStats(fmt.Sprintf("Before subdomain %d/%d: %s", j+1, len(w.hosts), host))
	// Force GC between subdomain scans to free accumulated memory
	runtime.GC()
	debug.FreeOSMemory()

	dir, resumed := w.s.scanDirForWildcardSubdomainResume(w.req, host, j)
	if resumed {
		log.Printf("[AUTO-RESUME] Reusing interrupted subdomain scan dir for %s: %s", host, dir)
	}
	if !w.s.beginWildcardSubScan(w.req.InstanceID, j, host, filepath.Base(dir)) {
		log.Printf("[INFO] Subdomain dispatch stopped before %d/%d for %s", j+1, len(w.hosts), w.target)
		w.stopped = true
		return false
	}
	log.Printf("[INFO] Starting subdomain %d/%d: %s (parent: %s)", j+1, len(w.hosts), host, w.target)
	w.saveProgress(j, j, dir, "")

	outcome := w.assessHost(j, dir, resumed)
	if w.stopped {
		return false
	}
	w.saveProgress(j+1, -1, "", outcome)

	// Cooldown between subdomain scans: prevents LLM API rate-limiting and
	// gives GC time to reclaim memory.
	if j < len(w.hosts)-1 && !w.s.instanceInterrupted(w.req.InstanceID) {
		log.Printf("[INFO] Cooldown: 10s pause before next subdomain (memory recovery + rate limit prevention)")
		time.Sleep(10 * time.Second)
	}
	return true
}

// assessHost runs the session of host j and returns its outcome. The outcome
// starts pessimistic: a session that panics or bails is recorded "failed"
// (identifiable, never "finished") and never terminates its siblings.
func (w *wildcardRun) assessHost(j int, dir string, resumed bool) (outcome string) {
	s, req, host := w.s, w.req, w.hosts[j]
	outcome = "failed"
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[PANIC] Subdomain %d/%d crashed (%s): %v — skipping to next\n%s", j+1, len(w.hosts), host, r, debug.Stack())
			w.broadcast(WSEvent{Type: "error", Content: fmt.Sprintf("⚠️ Subdomain %s crashed: %v — skipping", host, r)})
		}
	}()

	instruction := composeWildcardChildInstruction(host, w.target, req.Instruction, w.cfg != nil && w.cfg.AllowLocalTargets, resumed, req.Phases, req.ReconMode, req.ScanIntensity)
	w.broadcast(WSEvent{
		Type:           "target_started",
		Content:        fmt.Sprintf("[PHASE 2] Scanning subdomain %d/%d: %s", j+1, len(w.hosts), host),
		Target:         host,
		AgentID:        filepath.Base(dir),
		TargetIndex:    w.idx + 1,
		TotalTargets:   w.total,
		SubTargetIndex: j + 1,
		SubTargetTotal: len(w.hosts),
		ParentTarget:   w.target,
		CurrentPhase:   firstSelectedPhase(req.Phases),
	})
	before := len(reporting.GetVulnerabilitiesForContext(w.findingsID))

	sess := s.newScanSession(w.ctx, w.cfg, req, host, dir, "wildcard")
	sess.instruction = instruction
	sess.parentTarget = w.target
	sess.parentReportingCtxID = w.findingsID // merge vulns into parent on cleanup
	s.executeScanSession(sess)

	// A child cut short by a stop or a server shutdown is not an assessed
	// host. Leave the resume index on it (scanHost saves no progress) so the
	// next run continues its saved session; advancing here dropped the host
	// from the inventory for good.
	if s.instanceInterrupted(req.InstanceID) {
		w.stopped = true
		return outcome
	}
	if interrupted := wildcardChildInterrupted(sess.record); interrupted || s.serverShuttingDown() {
		w.interruptReason = "server_shutdown"
		if interrupted {
			w.interruptReason = sess.record.StopReason
		}
		w.stopped = true
		return outcome
	}
	// Propagate the child's real outcome and per-host counters into the parent
	// inventory so the record reflects what each host assessment actually
	// produced.
	outcome = wildcardChildOutcome(sess.record)
	if sess.record != nil && w.record != nil && j < len(w.record.SubScans) {
		w.record.SubScans[j] = subScanSummaryFromRecord(sess.record)
	}

	if all := reporting.GetVulnerabilitiesForContext(w.findingsID); before < len(all) {
		w.reportHost(host, dir, all[before:])
	}
	w.broadcast(WSEvent{
		Type:           "target_completed",
		Content:        fmt.Sprintf("[PHASE 2] Subdomain %d/%d completed: %s", j+1, len(w.hosts), host),
		Target:         host,
		TargetIndex:    w.idx + 1,
		TotalTargets:   w.total,
		SubTargetIndex: j + 1,
		SubTargetTotal: len(w.hosts),
		ParentTarget:   w.target,
	})
	return outcome
}

// reportHost writes the PDF for a host with new findings and sends it out.
func (w *wildcardRun) reportHost(host, dir string, found []reporting.Vulnerability) {
	s, req := w.s, w.req
	now := time.Now().Format(time.RFC3339)
	rec := ScanRecord{
		ID:                       filepath.Base(dir),
		InstanceID:               req.InstanceID,
		Name:                     req.Name,
		Target:                   host,
		ParentTarget:             w.target,
		ScanMode:                 "wildcard",
		Instruction:              req.Instruction,
		SeverityFilter:           append([]string(nil), req.SeverityFilter...),
		DiscordWebhook:           req.DiscordWebhook,
		DiscordWebhookConfigured: req.DiscordWebhook != "" || s.discordWebhook != "",
		MachineOrigin:            req.MachineOrigin,
		TelegramConfigured:       s.telegramConfigured(),
		ReconMode:                req.ReconMode,
		ScanIntensity:            req.ScanIntensity,
		StartedAt:                now,
		Status:                   "finished",
		FinishedAt:               now,
		Vulns:                    []VulnSummary{},
		CompanyName:              req.CompanyName,
		LogoPath:                 req.LogoPath,
		Phases:                   append([]int(nil), req.Phases...),
		CurrentPhase:             22,
	}
	for _, v := range found {
		summary := vulnToSummary(v)
		summary.SourceScanID = rec.ID
		rec.Vulns = append(rec.Vulns, summary)
	}
	reportPath, err := s.generateReportAt(&rec, dir)
	if err != nil {
		return
	}
	const title = "🔴 Vulnerability Found - Report Ready"
	desc := fmt.Sprintf("**Target:** %s\n**Vulnerabilities:** %d found", host, len(found))
	s.sendDiscordWithFile(0x3b82f6, title, desc, reportPath)
	if s.telegramConfigured() {
		s.sendTelegramWithFile(0x3b82f6, title, desc, reportPath)
	}
}

// finish writes the run's final state and releases its memory and processes.
func (w *wildcardRun) finish() {
	s := w.s
	w.loadRecord()
	if rec := w.record; rec != nil {
		if w.stopped {
			rec.Status, rec.StopReason = w.stopStatus()
		} else {
			w.saveProgress(len(w.hosts), -1, "", "")
			rec.Status = "finished"
		}
		rec.FinishedAt = time.Now().Format(time.RFC3339)
		// Interrupted children finalize before this point; recover their saved
		// assessments without replaying work or consulting the shared instance.
		s.refreshWildcardAssessmentChildren(rec)
		normalizeTerminalWildcardProgress(rec)
		w.addInstanceTotals()
		w.saveRecord()
	}

	log.Printf("[INFO] Wildcard scan complete for %s: scanned %d subdomains", w.target, len(w.hosts))
	logMemStats(fmt.Sprintf("Wildcard scan complete for %s", w.target))
	debug.FreeOSMemory()
	// Clean up this instance's processes before the next target. Only its
	// own: terminal.KillAllProcesses would stop every other scan's processes.
	if inst := s.instance(w.req.InstanceID); inst != nil {
		inst.mu.RLock()
		defer inst.mu.RUnlock()
		if inst.sctx != nil && inst.sctx.Terminal != nil {
			inst.sctx.Terminal.KillAll()
		}
	}
}

// stopStatus is the final status and stop reason of a run that did not reach
// its last host.
func (w *wildcardRun) stopStatus() (status, reason string) {
	if status, reason := w.s.instanceRunStatus(w.req.InstanceID); isInterruptedInstanceStatus(status) {
		return status, reason
	}
	if w.interruptReason != "" {
		// Keep the parent recoverable: a shutdown is not a user stop.
		return "stopped", w.interruptReason
	}
	return "stopped", "user_stopped"
}
