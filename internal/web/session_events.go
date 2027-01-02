package web

import (
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/storage"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

// processEvent handles a single agent event: it updates the scan record and the
// instance, saves the event, and forwards it to the dashboard.
func (s *Server) processEvent(evt agent.Event, sess *scanSession) {
	// Redact provider-internal control tokens from every event surface before
	// the event is broadcast or persisted. A model occasionally leaks its
	// transport's channel delimiters into prose; those artifacts must never
	// reach clients or the persisted event history (they also poison the
	// conversation when fed back to the model). Contains-gated, so clean text
	// skips the regex entirely.
	wsEvt := WSEvent{
		Type:        evt.Type,
		Content:     llm.StripProviderControlTokens(evt.Content),
		ToolName:    evt.ToolName,
		ToolArgs:    evt.ToolArgs,
		AgentID:     evt.AgentID,
		Timestamp:   evt.Timestamp.Format(time.RFC3339),
		TotalTokens: evt.TotalTokens,
		Aborted:     evt.Aborted,
		AbortReason: evt.AbortReason,
	}

	// Latch the full-detail specialist-wave defer diagnostic so a scan
	// resumed after a server restart does not repeat the wall of text:
	// it already displayed once in a previous process lifetime.
	if evt.Type == "message" && strings.HasPrefix(evt.Content, "⏸️ Specialist wave deferred") && sess.record != nil {
		sess.record.DelegationDeferNoted = true
	}
	if evt.Type == "tool_result" {
		s.recordToolResult(evt, sess, &wsEvt)
	}
	recordPhase(sess, &wsEvt)
	if evt.Type == "finished" || evt.Type == "paused" {
		recordAbort(evt, sess)
		addUnsentFindings(sess, &wsEvt)
	}
	s.countEvent(evt, sess)

	// Thinking events only count; they are neither stored nor shown.
	if evt.Type == "thinking" {
		return
	}
	// The operator still has to see why the scan paused.
	if !s.saveEvent(sess, &wsEvt) && evt.Type != "paused" {
		return
	}
	log.Printf("[VULN] Broadcasting: type=%s, instanceID=%s, vulns=%d", evt.Type, sess.instanceID, len(wsEvt.Vulns))
	if sess.instanceID != "" {
		s.broadcastToInstance(sess.instanceID, wsEvt)
	} else {
		s.broadcast(wsEvt)
	}
}

func (s *Server) recordToolResult(evt agent.Event, sess *scanSession, wsEvt *WSEvent) {
	wsEvt.Output = llm.StripProviderControlTokens(evt.ToolResult.Output)
	wsEvt.Error = llm.StripProviderControlTokens(evt.ToolResult.Error)
	// Typed outcome provenance (duplicate / verifier_rejected / saved
	// receipt ids): previously only output+error crossed the event schema,
	// so rejected reports were indistinguishable from clean ones unless a
	// consumer parsed prose.
	wsEvt.ResultMeta = evt.ToolResult.Metadata
	// The plan's completed tasks are the richest per-phase work signal:
	// merge their phases into the worked ledger on EVERY result.
	// reconcilePlan completes tasks automatically from coverage and
	// deterministic-verifier evidence WITHOUT update_plan, so per-phase
	// accounting must not depend on the model calling it.
	if sess.record != nil && sess.agent != nil {
		for _, phase := range sess.agent.PlanWorkedPhases() {
			sess.record.markPhaseWorked(phase)
		}
		if dispositions := sess.agent.PhaseDispositions(); len(dispositions) > 0 {
			sess.record.PhaseStatus = agent.PhaseStatusMap(dispositions)
			sess.record.PhaseReasons = agent.PhaseReasonMap(dispositions)
		}
	}
	if evt.ToolName == "report_vulnerability" && evt.ToolResult.Error == "" {
		s.recordFinding(evt, sess, wsEvt)
	}
}

// recordFinding saves a newly reported finding to the scan record and shows it
// at once.
//
// The severity filter is a DISPLAY/BROADCAST gate, NOT a persistence gate. Every
// vuln the agent reports must be persisted to the scan record (and thus the
// on-disk scan.json + the PDF report) so the report reflects everything found,
// not just the severities the operator chose to surface live. Filtering here
// previously dropped below-threshold vulns from the record entirely, causing
// "report shows no findings but logs show critical" (#157 customer feedback).
func (s *Server) recordFinding(evt agent.Event, sess *scanSession, wsEvt *WSEvent) {
	vulnID, reported := metadataString(evt.ToolResult.Metadata, "vuln_id")
	if !reported {
		log.Printf("[VULN] report_vulnerability returned without a new vuln_id; not broadcasting stored vuln again")
		return
	}
	latest, found := findReportedVulnerabilityByID(reporting.GetVulnerabilitiesForContext(sess.sctx.ID), vulnID)
	if !found {
		log.Printf("[VULN] report_vulnerability metadata referenced %s, but it was not found in context %s", vulnID, sess.sctx.ID)
		return
	}
	vs := vulnToSummary(latest)
	vs.SourceScanID = sess.id
	// In-place upgrade: the reporting store replaced the unverified candidate
	// (same finding ID) with the verified evidence. Mirror the replacement in
	// the record instead of accumulating the stale candidate next to the upgrade.
	if metadataBool(evt.ToolResult.Metadata, "upgraded") {
		applySummaryReplacement(&sess.record.Vulns, &vs, true)
	}
	if !appendVulnSummaryUnique(&sess.record.Vulns, vs) {
		log.Printf("[VULN] Skipping duplicate vuln already present in session record: %s %s", vs.ID, vs.Title)
		return
	}
	log.Printf("[VULN] Saved to the record: %s %s (CVSS %.1f)", vs.Severity, vs.Title, vs.CVSS)
	if !severityAllowed(sess.severityFilter, vs.Severity) {
		log.Printf("[VULN] Not broadcast: severity %s is outside the filter %v", vs.Severity, sess.severityFilter)
		return
	}
	wsEvt.Vulns = []VulnSummary{vs}
	s.notifyFinding(sess, vs)
}

// notifyFinding sends a finding to Discord and Telegram, each with its own
// minimum severity.
func (s *Server) notifyFinding(sess *scanSession, vs VulnSummary) {
	color := 0xef4444 // red for critical/high
	switch vs.Severity {
	case "medium":
		color = 0xd97706
	case "low", "info":
		color = 0x3b82f6
	}
	title := fmt.Sprintf("🐛 %s Vulnerability Found", strings.ToUpper(vs.Severity))
	details := vulnNotificationDetails(vs)
	if severityMeetsThreshold(vs.Severity, s.discordMinSeverity) {
		s.sendDiscordTo(s.discordWebhookForScan(sess.discordWebhook), color, title, details)
	} else {
		log.Printf("[DISCORD] Skipping %s vuln notification (min severity: %s)", vs.Severity, s.discordMinSeverity)
	}
	if !s.telegramConfigured() {
		return
	}
	if severityMeetsThreshold(vs.Severity, s.telegramMinSeverity) {
		s.sendTelegram(color, title, details)
	} else {
		log.Printf("[TELEGRAM] Skipping %s vuln notification (min severity: %s)", vs.Severity, s.telegramMinSeverity)
	}
}

// severityAllowed reports whether filter lets a severity through. An empty
// filter allows all.
func severityAllowed(filter []string, severity string) bool {
	return len(filter) == 0 || slices.ContainsFunc(filter, func(allowed string) bool { return strings.EqualFold(allowed, severity) })
}

// recordPhase moves the phase progress forward. It only ever moves forward: the
// agent is autonomous and non-linear (it dips back into recon between exploit
// attempts), so a last-wins update made the bar bounce backward.
func recordPhase(sess *scanSession, wsEvt *WSEvent) {
	phase := inferCurrentPhase(*wsEvt, sess.phases)
	if phase <= 0 {
		return
	}
	wsEvt.CurrentPhase = phase
	if sess.record == nil {
		return
	}
	// Observed-work ledger HONESTY: only phases inferred from TOOL ACTIVITY
	// (engine-classified command/tool arguments) count as worked. Prose mentions
	// ("moving to phase 20 now") and lifecycle events advance the monotonic
	// CurrentPhase (pure narration) but never mark a phase as worked;
	// authoritative per-phase completion comes from record.PhaseStatus.
	if wsEvt.Type == "tool_call" {
		sess.record.markPhaseWorked(phase)
	}
	sess.record.CurrentPhase = max(sess.record.CurrentPhase, phase)
	wsEvt.CurrentPhase = sess.record.CurrentPhase
}

// recordAbort keeps the reason of an abnormal LLM-side end (refused tools, empty
// responses, repeated errors, rate limit). It reuses the "finished" or "paused"
// event type but is NOT a clean completion, so the session is later marked
// failed or paused.
//
// Delegated-agent events share the root event stream. A failed specialist must be
// surfaced to the coordinator (the agent graph marks it failed), but must not
// poison the root session's final status: the coordinator can still cover that
// lane itself or use another specialist. Upstream provider unavailability (rate
// limits, quota exhaustion, server overload) is different: it affects the shared
// account and cannot be bypassed by switching agents, so it pauses the root too.
// So does a disk that takes no more data.
func recordAbort(evt agent.Event, sess *scanSession) {
	isPause := evt.Type == "paused" || isProviderPauseReason(evt.AbortReason)
	if !evt.Aborted || (!isPause && !isRootAgentEvent(sess, evt)) {
		return
	}
	if !isPauseReason(sess.abortReason) || isPause {
		sess.abortReason = evt.AbortReason
		if sess.abortReason == "" {
			sess.abortReason = "llm_aborted"
			if evt.Type == "paused" {
				sess.abortReason = "provider_rate_limited"
			}
		}
	}
	if isPause && sess.agent != nil {
		sess.agent.Stop()
	}
}

// addUnsentFindings adds to the last event the findings that were not broadcast
// when they were reported.
func addUnsentFindings(sess *scanSession, wsEvt *WSEvent) {
	seen := make(map[string]bool)
	for _, v := range sess.record.Vulns {
		seen[vulnSummaryKey(v)] = true
	}
	for _, v := range reporting.GetVulnerabilitiesForContext(sess.sctx.ID) {
		vs := vulnToSummary(v)
		vs.SourceScanID = sess.id
		key := vulnSummaryKey(vs)
		if !seen[key] && severityAllowed(sess.severityFilter, vs.Severity) {
			seen[key] = true
			wsEvt.Vulns = append(wsEvt.Vulns, vs)
		}
	}
	log.Printf("[VULN] Finished: %d vulns in final broadcast", len(wsEvt.Vulns))
}

// countEvent updates the counters of the record and of the parent instance. The
// instance ACCUMULATES across sessions (phases/subdomains): each subdomain scan
// creates a fresh scanSession with zeroed counters.
func (s *Server) countEvent(evt agent.Event, sess *scanSession) {
	count := func(iterations, toolCalls *int) {
		switch evt.Type {
		case "thinking":
			*iterations++
		case "tool_call":
			*toolCalls++
			// Some turns emit no thinking event.
			*iterations = max(*iterations, *toolCalls)
		}
	}
	count(&sess.record.Iterations, &sess.record.ToolCalls)
	if evt.TotalTokens > 0 {
		sess.record.TotalTokens = max(sess.record.TotalTokens, sess.recordTokenOffset+evt.TotalTokens)
	}
	s.capturePlanDisposition(sess)
	progress := sess.record.AssessmentProgress

	if sess.instanceID == "" {
		return
	}
	s.instancesMu.RLock()
	defer s.instancesMu.RUnlock()
	inst, ok := s.instances[sess.instanceID]
	if !ok {
		return
	}
	inst.mu.Lock()
	defer inst.mu.Unlock()
	count(&inst.Iterations, &inst.ToolCalls)
	accountSessionUsageLocked(inst, sess.id, evt.TotalTokens, progress)
	sess.lastSessionTokens = max(sess.lastSessionTokens, evt.TotalTokens)
	sess.lastSessionProgress = max(sess.lastSessionProgress, progress)
	if sess.parentTarget == "" {
		sess.record.UsageBySession = cloneSessionUsage(inst.UsageBySession)
	}
	// Vulns: route through effectiveVulnCount so the counter source
	// is consistent across the scan lifecycle. While running, this
	// returns the in-memory count (parent context for wildcard child
	// sessions, session context otherwise); after teardown the
	// helper falls back to len(inst.Vulns).
	inst.VulnCount = s.effectiveVulnCount(inst, sess)
}

// saveEvent adds the event to the scan's history, with a limited output size,
// and saves the record every 10 events. It returns false when the event could
// not be saved, which pauses the scan.
func (s *Server) saveEvent(sess *scanSession, wsEvt *WSEvent) bool {
	saved := *wsEvt
	if len(saved.Output) > 500 {
		saved.Output = saved.Output[:500] + "..."
	}
	if sess.record.EventsJournal {
		saved.EventID = fmt.Sprintf("%s:%d", sess.id, sess.record.EventsTotal+1)
		wsEvt.EventID = saved.EventID
		if err := s.retryWrite(sess, func() error { return appendScanEventJournal(sess.scanDir, saved) }); err != nil {
			s.pauseNotSaved(sess, "event append", err)
			return false
		}
		sess.record.EventsTotal++
		sess.record.Events = appendEventTail(sess.record.Events, saved)
		sess.record.EventsTruncated = sess.record.EventsTotal > len(sess.record.Events)
	} else {
		sess.record.Events = append(sess.record.Events, saved)
	}
	if max(sess.record.EventsTotal, len(sess.record.Events))%10 == 0 {
		s.writeScanRecord(sess.record, sess.scanDir, storage.Briefly)
	}
	return true
}

// phaseKeywords tell the phase from the arguments of a tool call; the first
// match wins.
//
// Phases 4 and 5 are deliberately missing. Their words ("authorization",
// "cookie", "login", "session") appear in ORDINARY requests on almost every
// target, so they made the progress bar jump to a late phase during early
// reconnaissance. Those phases advance via the agent's own phase narration
// (parsePhaseMention), which is a real signal.
var phaseKeywords = []struct {
	phase int
	words []string
}{
	{6, []string{"sqlmap", "dalfox", "union select", "<script", "sleep("}},
	{3, []string{"ffuf", "gobuster", "dirsearch", "feroxbuster"}},
	{7, []string{"ssrf", "169.254.169.254"}},
	{8, []string{"idor", "broken access", "access control", "horizontal", "vertical privilege", "privilege escalation"}},
	{9, []string{"graphql", "introspection", "__schema", "batch query", "rest api", "swagger", "openapi"}},
	{10, []string{"file upload", "multipart", "upload.php", "webshell", "shell.php"}},
	{11, []string{"deserialize", "rce", "command injection", "code execution", "pickle", "ysoserial"}},
	{12, []string{"race condition", "concurrent", "business logic", "turbo intruder", "time-of-check"}},
	{13, []string{"subdomain takeover", "dangling", "cname", "can-i-take-over-xyz", "nuclei takeover"}},
	{14, []string{"open redirect", "url redirect", "redirect=", "next=", "returnurl=", "return_to="}},
	{16, []string{"s3 bucket", "aws", "gcp", "azure", "cloud storage", "terraform"}},
	{17, []string{"websocket", "ws://", "wss://", "socket.io"}},
	{20, []string{"exploit", "proof of concept", "poc"}},
	{21, []string{"novel", "fuzzing", "mutation", "edge case"}},
	{1, []string{
		"nmap", "naabu", "masscan", "dig ", "nslookup", "host ", "whatweb", "wappalyzer",
		"httpx", "wafw00f", "subfinder", "amass", "crt.sh",
		// Any other request to the target. Without it the recon phase, which
		// every scan does, never counted as worked and showed as "skipped".
		"http",
	}},
}

func inferCurrentPhase(evt WSEvent, allowed []int) int {
	if phase := parsePhaseMention(evt.Content); phaseAllowed(allowed, phase) {
		return phase
	}
	phase := 0
	switch evt.Type {
	case "queue_started", "target_started", "scan_started":
		return firstSelectedPhase(allowed)
	case "queue_finished", "report_ready":
		phase = 22
	case "tool_call":
		args := strings.ToLower(strings.Join(mapValues(evt.ToolArgs), " "))
		for _, entry := range phaseKeywords {
			if slices.ContainsFunc(entry.words, func(word string) bool { return strings.Contains(args, word) }) {
				phase = entry.phase
				break
			}
		}
	}
	if !phaseAllowed(allowed, phase) {
		return 0
	}
	return phase
}
