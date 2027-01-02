package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/methodology"
	"github.com/xalgord/xalgorix/v4/internal/safe"
	"github.com/xalgord/xalgorix/v4/internal/tools"
	"github.com/xalgord/xalgorix/v4/internal/tools/browser"
	"github.com/xalgord/xalgorix/v4/internal/tools/httpclient"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

// configureState fills the scan state the hooks read from the agent's settings.
func (a *Agent) configureState(targets []string) {
	if a.state == nil {
		a.state = NewScanState()
	}
	a.state.Iteration = a.initialIter
	// A scan resumed after a server restart must not repeat the
	// full-detail specialist-wave defer wall: the persisted record already
	// displayed it.
	if a.deferNoteSuppressed {
		a.state.DelegationDeferDetailEmitted = true
	}
	if a.cfg != nil {
		// Thread the configurable no-tool abort threshold (0 = never give up).
		a.state.NoToolAbortLimit = a.cfg.NoToolAbortAt
		a.state.NoToolAbortConfigured = true
		a.state.MaxFinishRejections = a.cfg.MaxFinishRejections
		a.state.MinIterations = a.cfg.MinIterations
	}
	a.state.ScanContextID = a.scanCtx.ID
	// Recovery nudges word their call instructions for the active channel.
	a.state.NativeToolCalls = a.nativeToolCalling
	a.state.DelegatedAgent = a.delegatedAgentID != ""
	a.state.DelegatedAgentID = a.delegatedAgentID
	a.state.LaneScoped = a.laneScoped
	a.state.AssignedClasses = append([]string(nil), a.assignedClasses...)
	a.state.BenchmarkIsolated = a.benchmarkIsolated
	a.state.ProfessionalAssessment = !a.ctfMission
	a.state.AuthContextKnown = true
	a.state.AuthContextAvailable = len(httpclient.ParseAuthHeaders(a.targetAuth)) > 0
	if a.scanCtx != nil && len(httpclient.SessionAuthForContext(a.scanCtx.ID)) > 0 {
		a.state.AuthContextAvailable = true
	}
	a.state.PassiveScan = NormalizeActivityMode(a.scanIntensity) == ActivityModePassive
	a.state.DiscoveryMode = a.discoveryMode
	a.state.SingleHostScope = a.singleHostScope && !a.discoveryMode
	a.state.AllowedPhases = append([]int(nil), a.allowedPhases...)
	// Derive the explicit depth mode ONCE from the phase selection. Empty
	// AllowedPhases = the full methodology is allowed = deep requirements
	// apply; it must never be misread as "no phases selected = shallow".
	if len(a.allowedPhases) == 0 || len(a.allowedPhases) >= 20 {
		a.state.ScanDepth = "deep"
	} else {
		a.state.ScanDepth = "standard"
	}
	a.state.ReconOnlyMode = methodology.IsReconReportOnlySelection(a.allowedPhases)
	if a.state.ReconOnlyMode {
		a.state.DiscoveryMode = true
	}
	// Configured scope drives applicability: a single explicit host does not
	// owe subdomain enumeration; a bare domain or wildcard does.
	a.state.ScanTargets = append([]string(nil), targets...)
	// Deep-mode recon obligations are a function of depth + intensity ONLY —
	// never of specialist availability. Single-agent scans owe the same
	// deep reconnaissance as wave-enabled scans.
	a.state.DeepReconRequired = a.isDeepMode() && a.scanIntensity == ActivityModeActive
	// Epoch-based coverage convergence is derived once from config so the
	// coverage predicates read a single ScanState flag (never the global cfg).
	a.state.EpochCoverage = a.cfg != nil && a.cfg.EpochCoverage
	a.state.ConvergeReconcile = a.cfg != nil && a.cfg.ConvergeReconcile
	a.state.EndpointHygiene = a.cfg != nil && a.cfg.EndpointHygiene
	a.state.ConvergeFinish = a.cfg != nil && a.cfg.ConvergeFinish
	// Single-agent mode is an intentional configuration, not a failure
	// state; derived once so every delegation path reads one flag.
	a.state.DelegationEnabled = a.delegationEnabled()
	a.resetPassiveReconGuardForRun()
}

// handleModelError deals with a model request that failed after took: it waits
// before the next attempt, or reports that the scan must stop.
func (a *Agent) handleModelError(err error, took time.Duration) (stop bool) {
	// A configuration error (no provider configured, missing base
	// URL, refused endpoint, unknown profile) comes from the
	// resolver before any request is sent, so it fails the same way
	// on every attempt. The LLM client already returns it without
	// retrying; stop here too instead of spending the 25-attempt
	// backoff (~37 minutes) on an error that cannot clear.
	var cfgErr *llm.ConfigError
	if errors.As(err, &cfgErr) {
		// The resolver's own message, without the client's
		// "LLM request failed:" wrapper.
		errStr := cfgErr.Error()
		a.emit(Event{Type: "error", Content: fmt.Sprintf("⛔ Agent stopped: LLM configuration error: %s", errStr), TotalTokens: a.syncBudgetTokens()})
		a.emit(Event{Type: "finished", Content: fmt.Sprintf("Agent stopped: LLM configuration error: %s", errStr), TotalTokens: a.syncBudgetTokens(), Aborted: true, AbortReason: "llm_config_error"})
		return true
	}

	errStr := err.Error()
	classified := llm.ClassifyErrorString(errStr)
	switch classified.Class {
	case llm.ErrorClassContextWindow:
		// Context window overflow: force-prune messages so the next
		// attempt has a smaller payload. Don't count this as a
		// consecutive error — it's recoverable via pruning.
		a.emit(Event{Type: "error", Content: fmt.Sprintf("⚠️ Context window overflow — force-pruning message history (%d messages)", len(a.messages)), TotalTokens: a.syncBudgetTokens()})
		a.forcePruneMessages()
		return false
	case llm.ErrorClassRateLimit:
		return a.waitForProvider(err, "provider_rate_limited", 0)
	case llm.ErrorClassOverloaded:
		return a.waitForProvider(err, "provider_overloaded", 0)
	case llm.ErrorClassUnavailable:
		// An outage pauses the scan with the same reason as an overload, so
		// whatever resumes those scans resumes this one too. Unlike an overload
		// it can also be a wrong address in the settings, so the scan's log names
		// the error once.
		if a.state.ConsecutiveRateLimits == 0 {
			a.emit(Event{Type: "error", Content: fmt.Sprintf("LLM error, waiting for the provider: %s", errStr), TotalTokens: a.syncBudgetTokens()})
		}
		// A refusal comes at once, but a provider that hangs takes minutes to
		// fail. That time is part of the wait.
		a.state.CumulativeRateLimitWait += took
		return a.waitForProvider(err, "provider_overloaded", 0)
	case llm.ErrorClassQuotaExhausted:
		return a.waitForProvider(err, "provider_quota_exhausted", 30*time.Second)
	}

	a.state.ConsecutiveErrors++
	a.emit(Event{Type: "error", Content: fmt.Sprintf("LLM error (attempt %d/25): %s", a.state.ConsecutiveErrors, errStr), TotalTokens: a.syncBudgetTokens()})
	if a.state.ConsecutiveErrors >= 25 {
		a.emit(Event{Type: "error", Content: fmt.Sprintf("⛔ Agent stopped: LLM failed %d consecutive times. Last error: %s", a.state.ConsecutiveErrors, errStr), TotalTokens: a.syncBudgetTokens()})
		a.emit(Event{Type: "finished", Content: fmt.Sprintf("Agent stopped: LLM failed %d consecutive times. Last error: %s", a.state.ConsecutiveErrors, errStr), TotalTokens: a.syncBudgetTokens(), Aborted: true, AbortReason: "llm_repeated_errors"})
		return true
	}
	// Exponential backoff: 10s, 20s, 30s... capped at 120s
	// Long-running wildcard scans need more tolerance for transient API issues
	backoff := min(time.Duration(a.state.ConsecutiveErrors*10)*time.Second, 120*time.Second)
	a.pauseIdleClock(backoff)
	a.providerRetry = true
	return a.waitOrStop(backoff) || a.stopped.Load()
}

// waitForProvider deals with a rate limited, overloaded, unavailable or exhausted provider:
// back off in progressive increments and keep retrying until the upstream provider recovers or the window refreshes.
//
// CRITICAL:
//  1. DO NOT terminate the scan on rate limits or quota resets. Keep the agent alive
//     in memory so that when the provider window refreshes (e.g. rolling 5h provider quota,
//     RPM/TPM resets), the scan resumes seamlessly without interruption.
//  2. DO NOT emit provider rate-limit or quota error messages to the frontend/user.
//     All upstream provider wait messages are logged strictly to backend server logs
//     (log.Printf) so dashboard users never see billing or provider notices.
func (a *Agent) waitForProvider(err error, abortReason string, minBackoff time.Duration) (stop bool) {
	a.state.ConsecutiveRateLimits++
	// Progressive retry backoff: 15s -> 30s -> 60s max per attempt.
	backoff := a.rateLimitBackoff(a.state.ConsecutiveRateLimits)
	if a.rateLimitBackoffFn == nil {
		backoff = max(backoff, minBackoff)
	}
	maxWait := a.maxRateLimitWait()
	waitedOut := func() bool {
		if maxWait <= 0 || a.state.CumulativeRateLimitWait < maxWait {
			return false
		}
		a.pauseForProviderWait(err, abortReason, maxWait, a.syncBudgetTokens())
		return true
	}
	if waitedOut() {
		return true
	}
	// Cap backoff by remaining cumulative budget
	if maxWait > 0 {
		backoff = min(backoff, maxWait-a.state.CumulativeRateLimitWait)
	}

	// Log strictly to backend server logs for operator visibility (silent on user frontend)
	a.logProviderWait(err, backoff, maxWait)
	// Provider waiting time is not idle assessment time.
	a.pauseIdleClock(backoff)
	a.providerRetry = true
	if a.waitOrStop(backoff) || a.stopped.Load() {
		return true
	}
	a.state.CumulativeRateLimitWait += backoff
	a.touchActivity() // keep watchdog alive during rate-limit/quota backoff
	return waitedOut()
}

// waitOrStop sleeps, and reports true if the scan was canceled in the meantime.
func (a *Agent) waitOrStop(d time.Duration) (stop bool) {
	if a.ctx == nil {
		time.Sleep(d)
		return false
	}
	select {
	case <-a.ctx.Done():
		a.emitContextStop()
		return true
	case <-time.After(d):
		return false
	}
}

// handleEmptyResponse deals with an answer that has neither text nor tool calls.
// It reports whether the scan must stop.
func (a *Agent) handleEmptyResponse(usage *llm.TokenUsage) (stop bool) {
	finishReason := ""
	if usage != nil {
		finishReason = usage.FinishReason
	}
	emptyResult := a.hooks.Fire(OnEmptyResponse, a.state, map[string]string{"finish_reason": finishReason})
	a.emit(Event{Type: "message", Content: fmt.Sprintf("⚠️ LLM returned empty response (%d/12)", a.state.EmptyResponseCount), TotalTokens: a.syncBudgetTokens()})
	if emptyResult.ForceSkip {
		a.emit(Event{Type: "error", Content: emptyResult.EmitMessage, TotalTokens: a.syncBudgetTokens()})
		a.emit(Event{Type: "finished", Content: "Agent stopped: LLM returned too many empty responses", TotalTokens: a.syncBudgetTokens(), Aborted: true, AbortReason: "llm_empty_responses"})
		return true
	}
	if emptyResult.Nudge != "" {
		a.appendUserNudge(emptyResult.Nudge)
	}
	if pause := emptyResponseBackoff(a.state.EmptyResponseCount); pause > 0 {
		a.pauseIdleClock(pause)
		if a.waitOrStop(pause) {
			return true
		}
		a.touchActivity()
	}
	return false
}

// toolCallsFrom returns the calls to run for a model answer, without fragments
// and repeats. nativeTurn reports whether the model used the native channel.
func (a *Agent) toolCallsFrom(responseClean string, apiToolCalls []llm.ToolCall, iter int) (toolCalls []llm.ToolCall, nativeTurn bool) {
	// Native calls take precedence: when the model answered on the native
	// channel there is nothing to recover from the text. The XML parser
	// stays as the fallback for every other backend — and for a native
	// model that still emits tags out of habit.
	toolCalls = apiToolCalls
	nativeTurn = a.nativeToolCalling && len(apiToolCalls) > 0
	if nativeTurn {
		toolCalls = llm.EnsureToolCallIDs(toolCalls, fmt.Sprintf("call_%d", iter))
	} else if parsed := llm.ParseToolCalls(responseClean); len(parsed) > 0 || len(apiToolCalls) == 0 {
		toolCalls = parsed
	}
	// ── Drop empty-Args calls for tools that require parameters ──
	// When a model drifts and splits a multi-parameter call's fields
	// across separate <function=NAME> blocks, the parser produces
	// well-formed calls with EMPTY bodies (e.g. <function=update_plan>
	// </function> → ToolCall{Name:"update_plan", Args:{}}). Such a call
	// can never satisfy the tool's required params, so sending it to the
	// registry just wastes an iteration on a guaranteed "missing required
	// parameter" error. Drop these fragments here so they fall through to the
	// orphan-recovery path (which can re-associate stray params) or the
	// no-tool compaction path. Tools whose params are ALL optional (e.g.
	// code_search) legitimately accept an empty body and are kept.
	// Native calls are exempt: an argument-less native call is a model
	// decision the registry can reject with a precise error the model gets
	// to read, which is more useful than silently dropping the turn.
	if len(toolCalls) > 0 && !nativeTurn {
		kept := toolCalls[:0]
		for _, tc := range toolCalls {
			if len(tc.Args) == 0 && a.registry.RequiresParams(tc.Name) {
				continue
			}
			kept = append(kept, tc)
		}
		toolCalls = kept
	}
	// ── In-batch duplicate dedup ──
	// A model response can carry many tool calls, and executing a
	// byte-identical call twice within ONE turn cannot produce a different
	// result: the model has not seen the first result yet. Worse, the
	// repeat-call tracker counted in-batch duplicates toward the loop-limit
	// kill, force-finishing healthy scans mid-batch (production: a final
	// bookkeeping batch carried several identical empty update_plan calls
	// and a 60-minute scan with 11 unfinished tasks died without the model
	// ever getting a turn to adapt). Skip duplicates quietly; CROSS-turn
	// repeats still count toward the stuck-loop guard exactly as before.
	if deduped := dedupeBatchCalls(toolCalls); len(deduped) != len(toolCalls) {
		a.emit(Event{Type: "recovery", Content: fmt.Sprintf("Skipped %d duplicate tool call(s) within one response — an identical repeat in the same turn cannot produce a different result.", len(toolCalls)-len(deduped)), TotalTokens: a.syncBudgetTokens()})
		toolCalls = deduped
	}
	// ── Schema-guided recovery of dropped-open-tag tool calls ──
	// Some models intermittently drop the <function=NAME> open tag and
	// emit only <parameter=X>…</parameter> blocks + a trailing
	// </function>. ParseToolCalls can't recover the tool name from that,
	// so every such response counts as "no tool call" and the scan
	// force-stops at 15. Recover by matching
	// the orphaned parameter set against the registered tool schemas:
	// a tool whose required params are all present is the intended call.
	// This runs BEFORE the no-tool hook so recovered calls are healthy,
	// not counted toward the reasoning-loop threshold.
	if len(toolCalls) == 0 {
		for _, oc := range llm.ParseOrphanedCalls(responseClean) {
			// Prefer the tool name the model actually emitted (it dropped only
			// the "<function=" prefix, e.g. `terminal_execute>`), validated
			// against the registry. This rescues the common case that
			// MatchByParams cannot resolve: a call carrying only {command},
			// which ties across terminal_execute / browser_action / pageagent
			// and is rejected as ambiguous — the exact regression that turned
			// dropped-tag shell calls into "no tool call" → reasoning loops.
			name, ok := "", false
			if oc.NameHint != "" {
				if _, exists := a.registry.Get(oc.NameHint); exists {
					name, ok = oc.NameHint, true
				}
			}
			if !ok {
				name, ok = a.registry.MatchByParams(oc.ParamNames)
			}
			if ok {
				a.emit(Event{Type: "message", Content: fmt.Sprintf("🔧 Recovered a tool call whose <function> open tag was dropped — resolved to '%s' (params %v).", name, oc.ParamNames), TotalTokens: a.syncBudgetTokens()})
				toolCalls = append(toolCalls, llm.ToolCall{Name: name, Args: oc.Args})
			}
		}
	}
	return toolCalls, nativeTurn
}

// recordAssistantTurn adds the model's answer to the conversation.
//
// When tool calls were parsed OR recovered, store a CANONICAL rendering
// (clean prose + well-formed <function=…> blocks) instead of the raw
// response. The model few-shot-mimics its own prior turns, so persisting
// malformed tool-call XML (e.g. a dropped "<function=" tag) teaches it to
// keep malforming — the format drifts and escalates until it emits an
// unrecoverable shape and the scan reasoning-loops. Rewriting to the
// canonical form keeps the conversation self-consistent so the model
// stays on-format. When NO tool call was found, store the raw response so
// the no-tool hook's format nudge reflects the real (malformed) output.
func (a *Agent) recordAssistantTurn(response, cleanText string, toolCalls []llm.ToolCall, nativeTurn bool) {
	turn := llm.Message{Role: "assistant"}
	if nativeTurn {
		// On the native channel the provider expects the call structure
		// to be replayed as-is; re-encoding it as XML would teach the
		// model — which few-shot-mimics its own turns — to go back to
		// the dialect we are migrating away from.
		turn.Content = cleanText
		turn.ToolCalls = llm.MessageToolCallsFrom(toolCalls)
	} else {
		turn.Content = response
		if len(toolCalls) > 0 {
			turn.Content = canonicalizeAssistantTurn(cleanText, toolCalls)
		}
	}
	a.appendMessage(turn)
}

// handleNoToolCall deals with an answer that holds no runnable tool call: it asks
// the model for one, or reports that the scan must stop.
func (a *Agent) handleNoToolCall(cleanText, malformedToolReason string) (stop bool) {
	// No healthy tool call this turn — a refusal/disclaimer or malformed
	// output. When the always-on core is active, re-inject the full
	// system prompt for the next turn so the model gets the complete
	// methodology back exactly where it stumbled. Harmless when off.
	a.reinjectFullSystemPrompt = true
	noToolResult := a.hooks.Fire(OnNoToolResponse, a.state, map[string]string{
		"response":         cleanText,
		"malformed_reason": malformedToolReason,
	})
	if noToolResult.ForceSkip {
		reason, detail := classifyNoToolAbort(a.state)
		if noToolResult.EmitMessage != "" {
			a.emit(Event{Type: "error", Content: noToolResult.EmitMessage, TotalTokens: a.syncBudgetTokens()})
		}
		a.emit(Event{Type: "finished", Content: detail, TotalTokens: a.syncBudgetTokens(), Aborted: true, AbortReason: reason})
		return true
	}
	// Reasoning-loop recovery is NUDGE-ONLY: we inject a focused
	// "resume and call a tool" prompt and let the model recover on
	// its own. We deliberately do NOT compact the context here —
	// compaction is a context-size concern, unrelated to reasoning
	// loops, and collapsing the model's own working notes mid-thought
	// tends to make a stall worse. Proactive size-based compaction
	// still happens independently in the main loop (shouldPruneBeforeLLM).
	// NoToolCount is not reset here; the count climbing is what drives
	// the escalating nudges (and, in bounded mode, the eventual abort).
	if noToolResult.PruneContext {
		// Hard context reset: truncate the conversation to the system
		// prompt only. The model's own context (oversized, poisoned by
		// provider control-token leaks, or few-shot-mimicking its own
		// malformed turns) is the CAUSE of the corruption — nudging
		// into the same context just produces more of the same.
		resetNudge := a.protocolResetNudge(noToolResult.Nudge)
		a.msgMu.Lock()
		if len(a.messages) > 0 && a.messages[0].Role == "system" {
			a.messages = append(a.messages[:0:1], llm.Message{Role: "user", Content: resetNudge})
		} else {
			a.messages = []llm.Message{{Role: "user", Content: resetNudge}}
		}
		a.msgMu.Unlock()
		a.emit(Event{Type: "recovery", Content: "Context hard-reset: truncated conversation to system prompt + protocol recovery instruction.", TotalTokens: a.syncBudgetTokens()})
		// The count resets so the model gets a full recovery window in the
		// clean context — a relapse starts the ladder from step 1, not
		// from the abort edge.
		a.state.MalformedToolOutputCount = 0
	} else if noToolResult.Nudge != "" {
		a.appendUserNudge(noToolResult.Nudge)
	}
	// Avoid a rapid paid retry storm for provider-protocol corruption. The
	// delay is deliberately small and bounded; ordinary prose-only turns
	// keep their existing immediate retry behavior.
	if malformedToolReason != "" {
		seconds := min(a.state.MalformedToolOutputCount, 3)
		time.Sleep(time.Duration(seconds) * time.Second)
	}
	return false
}

// runToolCall checks and runs one tool call of a turn and hands the result to the
// model. i is the position of the call in its turn. It reports whether the scan
// must stop.
func (a *Agent) runToolCall(i int, tc llm.ToolCall) (stop bool) {
	// The idle time ran out while earlier calls of this turn ran. Their
	// results reach the model, but further commands would run past the
	// limit one after another, and the check between turns could neither
	// skip the stalled task nor stop. Other tools are short and may
	// record evidence, so they still run.
	if a.idleLimitSkips(i, tc.Name) {
		a.emit(Event{Type: "tool_call", ToolName: tc.Name, ToolArgs: tc.Args})
		a.emit(Event{Type: "tool_result", ToolName: tc.Name, ToolResult: tools.Result{Output: idleLimitSkipMessage}, TotalTokens: a.syncBudgetTokens()})
		a.appendToolOutcome(tc, idleLimitSkipMessage)
		return false
	}
	// A malformed native `arguments` payload is reported back to the
	// model as a tool result rather than silently dropping the call: the
	// turn stays healthy and the model gets to correct itself.
	if tc.ArgumentError != "" {
		a.emit(Event{Type: "tool_call", ToolName: tc.Name, ToolArgs: tc.Args})
		a.emit(Event{Type: "tool_result", ToolName: tc.Name, ToolResult: tools.Result{Error: tc.ArgumentError}, TotalTokens: a.syncBudgetTokens()})
		a.appendToolOutcome(tc, fmt.Sprintf("⚠️ Malformed arguments for %s: %s\nCall it again with a valid JSON object.", tc.Name, tc.ArgumentError))
		return false
	}
	if tc.Name == "terminal_execute" {
		if command, ok := tc.Args["command"]; ok {
			normalized, note := a.normalizeTerminalCommand(command)
			if normalized != command {
				updatedArgs := make(map[string]string, len(tc.Args))
				maps.Copy(updatedArgs, tc.Args)
				updatedArgs["command"] = normalized
				tc.Args = updatedArgs
				if note != "" {
					a.emit(Event{Type: "message", Content: note, TotalTokens: a.syncBudgetTokens()})
				}
			}
		}
	}

	// ── Hook: OnToolCall (work tracking + stuck tracking) ──
	toolArgs := map[string]string{
		"tool_name": tc.Name,
	}
	maps.Copy(toolArgs, tc.Args)

	// Pre-execution block guards (activity policy, phase restriction,
	// auth prerequisite, out-of-scope, target boundary). The ordered
	// list lives in tool_dispatch.go so batch_exec evaluates the exact
	// same guards per sub-command and cannot drift from this loop.
	if reason, blocked := a.firstToolBlockReason(tc.Name, tc.Args); blocked {
		blockMsg := reason + noteBlockedToolCall(a.state, tc.Name, tc.Args)
		a.emit(Event{Type: "tool_call", ToolName: tc.Name, ToolArgs: tc.Args})
		a.emit(Event{Type: "tool_result", ToolName: tc.Name, ToolResult: tools.Result{Output: blockMsg}, TotalTokens: a.syncBudgetTokens()})
		a.appendToolOutcome(tc, blockMsg)
		return false
	}

	// This call passed every block guard — a real, allowed action.
	// Clear the consecutive-blocked-call counter so only a SUSTAINED
	// block loop (no allowed call in between) escalates.
	a.state.ConsecutiveBlockedCalls = 0

	toolCallHook := a.hooks.Fire(OnToolCall, a.state, toolArgs)
	if toolCallHook.Nudge != "" {
		a.appendMessage(llm.Message{Role: "user", Content: toolCallHook.Nudge})
	}
	if toolCallHook.EmitMessage != "" {
		a.emit(Event{Type: "message", Content: toolCallHook.EmitMessage, TotalTokens: a.syncBudgetTokens()})
	}
	if a.stopForHook(toolCallHook) {
		return true
	}
	if toolCallHook.ForceSkip {
		return false
	}

	// ── Hook: OnStuckCheck (nudge/force-skip based on stuck counters) ──
	stuckResult := a.hooks.Fire(OnStuckCheck, a.state, toolArgs)
	if a.stopForHook(stuckResult) {
		return true
	}
	if stuckResult.Nudge != "" {
		a.appendMessage(llm.Message{Role: "user", Content: stuckResult.Nudge})
	}
	if stuckResult.CleanupBrowser {
		browser.CleanupContext(a.scanCtx.ID)
	}
	if stuckResult.ForceSkip {
		return false // skip executing this tool call
	}

	// Track coverage only after every scope, activity, policy, and loop
	// guard has accepted the call. Recording at OnToolCall time would let
	// a force-skipped request count as endpoint/class evidence even though
	// it never reached the target.
	a.hooks.Fire(OnToolExecute, a.state, toolArgs)

	a.emit(Event{
		Type:     "tool_call",
		ToolName: tc.Name,
		ToolArgs: tc.Args,
	})

	// Execute tool ASYNC with heartbeat monitoring
	result, err := a.executeToolAsync(tc.Name, tc.Args)
	if err != nil {
		result = tools.Result{Error: err.Error()}
	}
	result.Error = a.unknownToolRecoveryError(result.Error)

	a.emit(Event{
		Type:        "tool_result",
		ToolName:    tc.Name,
		ToolResult:  result,
		TotalTokens: a.syncBudgetTokens(),
	})
	if deadline, ok := a.scanDeadline(); ok && !time.Now().Before(deadline) {
		a.stopForHook(HookResult{StopReason: "resource_budget", EmitMessage: "Scan stopped: duration budget exhausted during tool execution; saved findings are preserved."})
		return true
	}

	// ── Hook: OnToolResult (WAF detection, tech detection) ──
	resultArgs := make(map[string]string, len(toolArgs)+2)
	maps.Copy(resultArgs, toolArgs)
	resultArgs["output"] = result.Output
	resultArgs["error"] = result.Error
	// Propagate tool-emitted identity metadata (e.g. read_skill tags
	// its result with the canonical skill name and duplicate flag) so
	// result hooks can count successful canonical loads instead of
	// guessing from the raw request args.
	if result.Metadata != nil {
		if v, ok := result.Metadata["skill_name"].(string); ok && v != "" {
			resultArgs["skill_name"] = v
		}
		if v, ok := result.Metadata["skill_duplicate"].(bool); ok && v {
			resultArgs["skill_duplicate"] = "true"
		}
	}
	previousTargetErrors := a.state.ConsecutiveTargetErrors
	toolResultHook := a.hooks.Fire(OnToolResult, a.state, resultArgs)
	if !a.checkpointOrStop() {
		return true
	}
	if a.stopForHook(toolResultHook) {
		return true
	}
	if toolResultHook.EmitMessage != "" {
		a.emit(Event{Type: "message", Content: toolResultHook.EmitMessage, TotalTokens: a.syncBudgetTokens()})
	}
	if toolResultHook.Nudge != "" {
		a.appendMessage(llm.Message{Role: "user", Content: toolResultHook.Nudge})
	}

	if a.stopIfTargetDown(previousTargetErrors) {
		return true
	}

	// ── Hook: OnFinishAttempt ──
	if tc.Name == "finish" || (result.Metadata != nil && result.Metadata["finished"] == true) {
		return a.finishAttempt(tc, result)
	}

	resultMsg := formatToolResult(tc.Name, result)
	if a.boundedContextEnabled() && result.Error == "" {
		// Information-complete archiving: persist the COMPLETE raw
		// output (pre-truncation) so aged stubs can point at a
		// byte-identical retrievable original.
		minBytes := a.toolArchiveMinBytes()
		if len(result.Output) >= minBytes {
			if id := a.scanCtx.ToolOutputs.Archive(tc.Name, result.Output, minBytes); id != "" {
				resultMsg = strings.TrimRight(resultMsg, "\n") + "\n" + archiveToolResultMarker(id)
			}
		}
	}
	a.appendToolOutcome(tc, resultMsg)

	// ── Per-role temperature switching ──
	// Adjust LLM temperature based on what the agent is about to do
	// next, inferred from the tool it just called.
	switch tc.Name {
	case "report_vulnerability":
		// Next response will write/refine a vulnerability report
		a.client.SetTemperature(TempReporter)
	case "add_note", "read_notes":
		// Next response involves analysis/reasoning about findings
		a.client.SetTemperature(TempReasoner)
	default:
		// Default scanning temperature for all other tools
		a.client.SetTemperature(TempScanner)
	}
	return false
}

// stopIfTargetDown stops all agents when the target has been unreachable for too
// long. previousErrors is the failure streak before the last call.
//
// A stale failure streak alone cannot cancel a scan. Recheck the
// configured targets after a fresh network failure; only a
// corroborated outage may stop all agents.
func (a *Agent) stopIfTargetDown(previousErrors int) (stop bool) {
	if !a.state.TargetUnresponsiveSince.IsZero() &&
		time.Since(a.state.TargetUnresponsiveSince) > targetUnresponsiveKillThreshold &&
		a.state.ConsecutiveTargetErrors >= 3 &&
		a.state.ConsecutiveTargetErrors > previousErrors {
		if !a.confirmTargetUnresponsive() {
			a.state.ConsecutiveTargetErrors = 0
			a.state.TargetUnresponsiveSince = time.Time{}
			a.emit(Event{Type: "message", Content: "Target outage was not confirmed; scan continues on available routes.", TotalTokens: a.syncBudgetTokens()})
		} else {
			downFor := time.Since(a.state.TargetUnresponsiveSince).Round(time.Minute)
			detail := fmt.Sprintf(
				"Agent stopped before clean completion: the target was unreachable or returning gateway failures (connection refused / timeout / 502 / 503 / 504) continuously for %s across %d consecutive failed requests. Existing findings are preserved; re-run the scan once the target recovers.",
				downFor, a.state.ConsecutiveTargetErrors)
			a.emit(Event{Type: "error", Content: "⛔ TARGET UNRESPONSIVE: " + detail, TotalTokens: a.syncBudgetTokens()})
			safe.IncWatchdogKill()
			log.Printf("[watchdog] WARN kill scan=%s down_for=%s consecutive_failures=%d reason=target_unresponsive",
				a.scanCtx.ID, downFor, a.state.ConsecutiveTargetErrors)
			a.stopped.Store(true)
			if a.cancel != nil {
				a.cancel()
			}
			a.scanCtx.Terminal.KillAll()
			a.emit(Event{Type: "finished", Content: detail, TotalTokens: a.syncBudgetTokens(), Aborted: true, AbortReason: "target_unresponsive"})
			return true
		}
	}
	return false
}

// finishAttempt ends the scan if the finish checks accept it. Otherwise it tells
// the model what is missing and the scan goes on.
func (a *Agent) finishAttempt(tc llm.ToolCall, result tools.Result) (stop bool) {
	finishResult := a.hooks.Fire(OnFinishAttempt, a.state, nil)
	if finishResult.Block {
		noteFinishRejected(a.state)
		rejectMsg := fmt.Sprintf("⚠️ FINISH REJECTED — %s\n\nDO NOT call finish again until you have done more testing.\nContinue with the NEXT PHASE of testing NOW.", finishResult.BlockReason)
		a.emit(Event{Type: "tool_result", ToolName: "finish", ToolResult: tools.Result{Output: rejectMsg}, TotalTokens: a.syncBudgetTokens()})
		a.appendToolOutcome(tc, rejectMsg)
		// Finish was rejected — switch to validator temperature (0.0)
		// for deterministic re-verification of coverage gaps
		a.client.SetTemperature(TempValidator)
		return false
	}
	content := result.Output
	if !a.state.DelegatedAgent {
		count := 0
		if a.scanCtx != nil {
			count = len(reporting.GetVulnerabilitiesForContext(a.scanCtx.ID))
		}
		content = authoritativeFinishSummary(content, count)
		// ── Honest completion assessment ──
		// The gates release a finish after the bounded rejection
		// ceiling; that must never read as "full assessment
		// completed". Compute the explicit terminal state, make it
		// visible in the final summary, and emit one compact
		// telemetry block for post-scan debugging.
		status, reasons := settleCompletion(a.state)
		if status != CompletionStatusCompleted {
			content += "\n\n" + formatIncompleteSummary(status, reasons)
		}
		if summary := scanTelemetrySummary(a.state, status, reasons); summary != "" {
			a.emit(Event{Type: "message", Content: summary, TotalTokens: a.syncBudgetTokens()})
		}
	}
	a.emit(Event{Type: "finished", Content: content, TotalTokens: a.syncBudgetTokens()})
	return true
}

// emitLoopExit ends a scan whose main loop ran out. Report the ACTUAL termination reason instead of always
// blaming "maximum iterations". With the default unlimited iteration budget
// (maxIter == 0) the loop can ONLY end here via an external Stop() or a
// canceled context — mislabeling every such exit as "maximum iterations"
// hid the real cause (user stop, shutdown, watchdog kill, or upstream
// context cancellation) and made healthy scans look like they'd blown a cap.
func (a *Agent) emitLoopExit(iter int) {
	var finishReason string
	abortReason := ""
	switch {
	case a.ctx != nil && a.ctx.Err() != nil && a.idleExpired():
		a.emitContextStop()
		return
	case a.ctx != nil && a.ctx.Err() == context.DeadlineExceeded:
		finishReason = "Scan stopped: duration budget exhausted; saved findings are preserved."
		abortReason = "resource_budget"
	case a.maxIter > 0 && iter >= a.maxIter:
		finishReason = fmt.Sprintf("Agent reached maximum iterations (%d)", a.maxIter)
		abortReason = "resource_budget"
	case a.stopped.Load():
		finishReason = "Scan stopped"
	case a.ctx != nil && a.ctx.Err() != nil:
		finishReason = "Scan canceled: " + a.ctx.Err().Error()
	default:
		finishReason = "Scan ended"
	}
	a.emit(Event{Type: "finished", Content: finishReason, TotalTokens: a.syncBudgetTokens(), Aborted: abortReason != "", AbortReason: abortReason, Resumable: abortReason == ""})
}

func (a *Agent) appendMessage(m llm.Message) {
	a.msgMu.Lock()
	defer a.msgMu.Unlock()
	a.messages = append(a.messages, m)
}
