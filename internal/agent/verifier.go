// Package agent — verifier.go implements the independent, distinct-purpose
// Verifier agent. It is a deliberately separate role from the hunting/
// exploitation agent: its ONLY job is to adversarially re-test a candidate
// finding and decide whether it is a real, reproducible vulnerability.
//
// The Verifier is wired into the reporting choke point (report_vulnerability):
// every actionable candidate (low severity and above; 'info' is exempt) must
// survive independent re-testing before it is persisted as a validated
// finding. This is what backs the product promise — "real validation, not
// just detection."
//
// Design constraints:
//   - Distinct purpose: skeptical triager, NOT a hunter.
//   - Restricted tools: read-only re-testing only (terminal/curl, http, browser,
//     notes, web_search). It CANNOT call report_vulnerability or spawn agents,
//     so it can never recurse or self-confirm.
//   - Bounded: a turn cap, 3 minutes of re-test time and an 8-minute wall
//     clock keep it safely under report_vulnerability's 15-minute tool watchdog
//     (avoiding any race on the shared LLM client, which the blocked main loop
//     is not using).
package agent

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/tools"
	"github.com/xalgord/xalgorix/v4/internal/tools/browser"
	"github.com/xalgord/xalgorix/v4/internal/tools/httpclient"
	"github.com/xalgord/xalgorix/v4/internal/tools/notes"
	oobtool "github.com/xalgord/xalgorix/v4/internal/tools/oob"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
	"github.com/xalgord/xalgorix/v4/internal/tools/terminal"
	"github.com/xalgord/xalgorix/v4/internal/tools/websearch"
)

const (
	// Turn/time budget for the independent verifier. A verifier is a bounded
	// confirmation pass, not a second full scan. The previous 24-turn/10-minute
	// budget could consume most of a provider window for one report.
	verifierMaxTurns = 8
	// verifierDeadline bounds the time spent running re-test tools. Time spent
	// waiting for the model does not count: a busy provider says nothing about
	// the finding.
	verifierDeadline = 3 * time.Minute
)

// verifierMaxWall bounds the whole pass, waits and model requests included, so
// it always ends before the watchdog of report_vulnerability would discard the
// report. Tests shorten it.
var verifierMaxWall = 8 * time.Minute

// verifyFinding is the FindingVerifier installed into the reporting package.
// It builds a restricted, read-only registry and runs a bounded adversarial
// loop that ends when the model calls submit_verdict (or budget is exhausted).
func (a *Agent) verifyFinding(req reporting.VerificationRequest) reporting.VerificationVerdict {
	if a.client == nil {
		return reporting.VerificationVerdict{Inconclusive: true, Reason: "no LLM client available for verification"}
	}
	if a.stopped.Load() {
		return reporting.VerificationVerdict{Inconclusive: true, Reason: "scan stopped before verification"}
	}
	// The verifier has a deadline and the scan waits for it, so it must not
	// spend its time queued behind other scans.
	a.client.SetUrgent(true)
	defer a.client.SetUrgent(false)

	// Restricted, read-only tool registry — no reporting, no agent spawning.
	vreg := tools.NewRegistry()
	vreg.SetScanContextID(a.scanCtx.ID)
	vreg.SetRequestGuard(a.checkHTTPHop)
	vreg.SetDialGuard(a.checkDialAddr)
	terminal.Register(vreg)
	httpclient.Register(vreg)
	browser.Register(vreg)
	notes.Register(vreg)
	websearch.Register(vreg)
	oobtool.Register(vreg) // lets the verifier confirm blind classes out-of-band
	// Re-run candidate directory traversal with literal ../ segments and a
	// missing-file control. Ordinary HTTP clients often normalize these paths
	// before transmission, creating a false negative for real file reads.
	a.registerVerifyPathTraversalTool(vreg)
	// Re-run the canonical-vs-variant unauthenticated differential so the
	// independent verifier can reproduce an enforcement bypass that identity-
	// based re-testing would miss.
	a.registerVerifyAuthBypassTool(vreg)

	var verdict *reporting.VerificationVerdict
	vreg.Register(&tools.Tool{
		Name:        "submit_verdict",
		Description: "Submit your FINAL verdict on the candidate finding. Call exactly once when done re-testing.",
		Parameters: []tools.Parameter{
			{Name: "verdict", Description: "One of: 'confirmed' (you independently reproduced real impact), 'rejected' (you can POSITIVELY show it is NOT a vulnerability — by-design / circular / mislabeled / no impact), or 'inconclusive' (you could not reproduce it but also could not disprove it).", Required: true},
			{Name: "reason", Description: "Concise justification for the verdict", Required: true},
			{Name: "evidence", Description: "The concrete evidence you observed (command output, response excerpt, baseline/control comparison)", Required: false},
		},
		Execute: func(args map[string]string) (tools.Result, error) {
			v := strings.ToLower(strings.TrimSpace(args["verdict"]))
			res := reporting.VerificationVerdict{
				Reason:   strings.TrimSpace(args["reason"]),
				Evidence: strings.TrimSpace(args["evidence"]),
			}
			switch v {
			case "confirmed", "confirm", "true", "yes", "valid":
				res.Confirmed = true
			case "inconclusive", "unknown", "unsure", "maybe":
				res.Inconclusive = true
			default: // "rejected", "false", "invalid", "no", or anything unrecognized
				// Unrecognized verdicts are treated as inconclusive, NOT rejected,
				// so a malformed verdict can never silently drop a real finding.
				if v != "rejected" && v != "reject" && v != "false" && v != "invalid" && v != "no" {
					res.Inconclusive = true
				}
			}
			verdict = &res
			return tools.Result{Output: "verdict recorded: " + v}, nil
		},
	})

	// Offer the tools on the channel the scan itself uses. A model that calls
	// tools natively leaves the text of its reply empty.
	native := a.nativeToolCalling
	var toolDefs []llm.ToolDefinition
	if native {
		toolDefs = buildNativeToolDefinitions(vreg)
	}

	msgs := []llm.Message{
		{Role: "system", Content: buildVerifierPrompt(req, verifierToolGuide(vreg, native))},
		{Role: "user", Content: "Independently re-test the candidate finding NOW using the tools. Do NOT trust the original proof — reproduce it yourself, include a negative/baseline control where applicable, then call submit_verdict with your decision."},
	}

	a.emit(Event{Type: "message", Content: fmt.Sprintf("🔎 Verifier: independently re-testing candidate %q before it can be reported...", req.Title)})
	a.client.SetTemperature(TempValidator)

	limit := time.Now().Add(verifierMaxWall)
	// A single model request may outlast the whole pass, so the deadline goes
	// on the requests too. The main loop, which owns this client, is blocked on
	// report_vulnerability until the verifier returns.
	scanScope := a.ctx
	if scanScope == nil {
		scanScope = context.Background()
	}
	passCtx, endPass := context.WithDeadline(scanScope, limit)
	defer endPass()
	a.client.SetContext(passCtx)
	defer a.client.SetContext(scanScope)
	retestLeft := verifierDeadline
	hasRetest := false
	turns, callCount := 0, 0
	for ; turns < verifierMaxTurns && verdict == nil; turns++ {
		if a.stopped.Load() {
			return reporting.VerificationVerdict{Inconclusive: true, Reason: "scan stopped during verification"}
		}
		if retestLeft <= 0 || !time.Now().Before(limit) {
			return reporting.VerificationVerdict{Inconclusive: true, Reason: "verification exceeded time budget"}
		}

		turn, toolCalls, err := a.verifierTurn(msgs, toolDefs, turns, limit)
		if err != nil {
			if a.stopped.Load() {
				return reporting.VerificationVerdict{Inconclusive: true, Reason: "scan stopped during verification"}
			}
			if !time.Now().Before(limit) {
				return reporting.VerificationVerdict{Inconclusive: true, Reason: "verification exceeded time budget"}
			}
			return reporting.VerificationVerdict{Inconclusive: true, Reason: "verifier LLM error: " + err.Error()}
		}
		// A reply with neither text nor calls has nothing worth replaying, and
		// some providers refuse an empty assistant message.
		if turn.Content != "" || len(turn.ToolCalls) > 0 {
			msgs = append(msgs, turn)
		}
		if len(toolCalls) == 0 {
			msgs = append(msgs, llm.Message{Role: "user", Content: "You did not call a tool. Re-test with a tool, or call submit_verdict with your decision now."})
			continue
		}
		callCount += len(toolCalls)

		for _, tc := range toolCalls {
			if tc.ArgumentError != "" {
				msgs = append(msgs, verifierToolMessage(native, tc, fmt.Sprintf("error: malformed arguments: %s. Call it again with a valid JSON object.", tc.ArgumentError)))
				continue
			}
			if tc.Name == "submit_verdict" {
				_, _ = vreg.Execute(tc.Name, tc.Args)
				break
			}
			// Route through the SAME scope guard + hard-timeout the main agent
			// applies, so the verifier cannot probe out-of-scope/local hosts and
			// a hung re-test cannot outlive the report_vulnerability call.
			started := time.Now()
			deadline := started.Add(retestLeft)
			if limit.Before(deadline) {
				deadline = limit
			}
			res := a.execVerifierToolGuarded(vreg, tc.Name, tc.Args, deadline)
			retestLeft -= time.Since(started)
			if res.Error == "" && res.Output != "" && !strings.Contains(res.Output, "OUT-OF-SCOPE TARGET BLOCKED") &&
				!strings.Contains(res.Output, "OUTSIDE SCAN BOUNDARY") {
				switch tc.Name {
				case "http_request", "terminal_execute", "browser_action", "verify_path_traversal", "verify_authbypass", "oob_poll":
					hasRetest = true
				}
			}
			out := res.Output
			if res.Error != "" {
				out = "error: " + res.Error
			}
			// Only emit valid tool results to the live feed; suppress malformed schema errors (e.g. missing params)
			if res.Error == "" || (!strings.Contains(res.Error, "missing required parameter") && !strings.Contains(res.Error, "unknown tool")) {
				a.emit(Event{Type: "tool_result", ToolName: "verify:" + tc.Name, ToolResult: res})
			}
			msgs = append(msgs, verifierToolMessage(native, tc, fmt.Sprintf("[%s output]\n%s", tc.Name, truncStr(out, 4000))))
			if verdict != nil {
				break
			}
		}
	}

	if verdict == nil && !a.stopped.Load() && time.Now().Before(limit) {
		// Final forcing round: the re-testing budget is spent, but rather than
		// defaulting to a budget-exhaustion "inconclusive" (which used to drop
		// real findings), make the verifier commit to a verdict from what it has
		// already observed. No tools — decision only.
		msgs = append(msgs, llm.Message{Role: "user", Content: "Your re-testing budget is exhausted — do NOT run any more tools. Based ONLY on what you have already observed, call submit_verdict NOW: 'confirmed' if you reproduced real impact, 'rejected' only if you positively DISPROVED it, otherwise 'inconclusive'."})
		var verdictDef []llm.ToolDefinition
		for _, def := range toolDefs {
			if def.Name == "submit_verdict" {
				verdictDef = append(verdictDef, def)
			}
		}
		if _, toolCalls, err := a.verifierTurn(msgs, verdictDef, verifierMaxTurns, limit); err == nil {
			callCount += len(toolCalls)
			for _, tc := range toolCalls {
				if tc.Name == "submit_verdict" && tc.ArgumentError == "" {
					_, _ = vreg.Execute(tc.Name, tc.Args)
					break
				}
			}
		}
	}

	// Tool text may contain documentation, reflected payloads, or evidence from
	// another route or vulnerability class. Keywords cannot independently prove
	// the candidate's mechanism; preserve an inconclusive verdict for review.

	if verdict == nil {
		// Without this line a verifier that never manages to call a tool looks
		// the same from outside as one that tested and could not decide.
		log.Printf("[verifier] no verdict: turns=%d tool_calls=%d retested=%t native=%t", turns, callCount, hasRetest, native)
		return reporting.VerificationVerdict{Inconclusive: true, Reason: "verifier did not reach a verdict within the turn budget"}
	}
	if !verdict.Inconclusive && !hasRetest {
		// Without an answer from the target the verdict is only an opinion on the
		// report. A rejection would drop the finding, so it needs one as well.
		decision := "rejection"
		if verdict.Confirmed {
			decision = "confirmation"
		}
		return reporting.VerificationVerdict{Inconclusive: true, Reason: "verifier submitted " + decision + " without a successful independent re-test"}
	}

	if verdict.Confirmed {
		a.emit(Event{Type: "message", Content: fmt.Sprintf("✅ Verifier CONFIRMED: %s", req.Title)})
	} else if verdict.Inconclusive {
		a.emit(Event{Type: "message", Content: fmt.Sprintf("🔎 Verifier INCONCLUSIVE %q: %s", req.Title, verdict.Reason)})
	} else {
		a.emit(Event{Type: "message", Content: fmt.Sprintf("🚫 Verifier REJECTED %q: %s", req.Title, verdict.Reason)})
	}
	return *verdict
}

// verifierTurn asks the model for its next step and returns the assistant
// message to keep in the history along with the calls it makes.
//
// The calls may arrive as structured tool calls or as tags in the text; both
// are read, whichever channel was offered. A refused request (rate limit,
// overload, outage, quota) is retried until limit, because it says nothing about the
// finding. Any other failure gets one retry: more would multiply provider usage
// while the main scan is blocked on report_vulnerability.
func (a *Agent) verifierTurn(msgs []llm.Message, defs []llm.ToolDefinition, turn int, limit time.Time) (llm.Message, []llm.ToolCall, error) {
	msgs = llm.NormalizeNativeToolHistory(msgs)
	refused, failed := 0, 0
	for attempt := 0; ; attempt++ {
		resp, calls, usage, err := a.client.ChatWithUsageToolCalls(msgs, defs)
		a.recordTokenAttribution(usage, msgs, turn, scanctx.CategoryVerifier, attempt)
		if err == nil {
			if len(calls) == 0 {
				return llm.Message{Role: "assistant", Content: resp}, llm.ParseToolCalls(stripThink(resp)), nil
			}
			calls = llm.EnsureToolCallIDs(calls, fmt.Sprintf("verify_%d", turn))
			clean := strings.TrimSpace(stripThink(resp))
			if !a.nativeToolCalling {
				// The tools were described in the text, so keep the history
				// in that form.
				return llm.Message{Role: "assistant", Content: canonicalizeAssistantTurn(clean, calls)}, calls, nil
			}
			return llm.Message{Role: "assistant", Content: clean, ToolCalls: llm.MessageToolCallsFrom(calls)}, calls, nil
		}

		var wait time.Duration
		switch llm.ClassifyErrorString(err.Error()).Class {
		case llm.ErrorClassRateLimit, llm.ErrorClassOverloaded, llm.ErrorClassUnavailable, llm.ErrorClassQuotaExhausted:
			refused++
			wait = a.rateLimitBackoff(refused)
		default:
			if failed++; failed > 1 {
				return llm.Message{}, nil, err
			}
			wait = 500 * time.Millisecond
		}
		if !time.Now().Add(wait).Before(limit) {
			return llm.Message{}, nil, fmt.Errorf("no time left to retry: %w", err)
		}
		a.pauseIdleClock(wait)
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-a.contextDone():
			timer.Stop()
			return llm.Message{}, nil, err
		}
		if a.stopped.Load() {
			return llm.Message{}, nil, err
		}
		a.touchActivity()
	}
}

// contextDone is the agent's cancellation signal; it never fires when the
// agent has no context.
func (a *Agent) contextDone() <-chan struct{} {
	if a.ctx == nil {
		return nil
	}
	return a.ctx.Done()
}

// verifierToolMessage returns a tool's result to the model on the channel the
// verifier uses. The native one requires each result to name the call it
// answers.
func verifierToolMessage(native bool, tc llm.ToolCall, text string) llm.Message {
	if native && tc.ID != "" {
		return llm.Message{Role: "tool", ToolCallID: tc.ID, Content: text}
	}
	return llm.Message{Role: "user", Content: text}
}

// execVerifierToolGuarded runs a verifier re-test tool through the SAME scope
// guard and hard-timeout the main agent applies to its own tool calls. Without
// this, the verifier's direct registry execution would bypass the
// operator-machine/dashboard-listener guard and the per-tool watchdog —
// letting it probe hosts the main agent blocks and leaving a hung tool running
// past the report_vulnerability ceiling.
func (a *Agent) execVerifierToolGuarded(vreg *tools.Registry, name string, args map[string]string, deadline time.Time) tools.Result {
	if time.Until(deadline) <= 0 {
		return tools.Result{Error: "[verifier deadline reached]"}
	}
	if a.ctx != nil && a.ctx.Err() != nil {
		return tools.Result{Error: "agent stopped during verification"}
	}
	// shouldBlockForOutOfScope covers http_request's destination too.
	if blocked, reason := a.shouldBlockForOutOfScope(name, args); blocked {
		return tools.Result{Output: "⛔ OUT-OF-SCOPE TARGET BLOCKED — " + reason +
			"\nYou cannot probe this host during verification. If the finding depends on reaching it, it is not independently verifiable here — submit an 'inconclusive' verdict."}
	}
	if blocked, reason := a.shouldBlockForTargetScope(name, args); blocked {
		return tools.Result{Output: "⛔ OUTSIDE SCAN BOUNDARY — " + reason +
			"\nIf the finding depends on it, it is outside this scan — submit an 'inconclusive' verdict."}
	}

	remaining := time.Until(deadline)
	if remaining <= 0 {
		return tools.Result{Error: "[verifier deadline reached]"}
	}
	resultCh := make(chan tools.Result, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				resultCh <- tools.Result{Error: fmt.Sprintf("verifier tool panicked: %v", r)}
			}
		}()
		res, err := vreg.Execute(name, args)
		if err != nil && res.Error == "" {
			res.Error = err.Error()
		}
		resultCh <- res
	}()

	timeout := min(remaining, a.hardTimeoutFor(name))

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-resultCh:
		a.touchActivity()
		return res
	case <-timer.C:
		return tools.Result{Error: fmt.Sprintf("[verifier tool %q TIMEOUT after %s]", name, timeout)}
	case <-a.ctx.Done():
		return tools.Result{Error: "agent stopped during verification"}
	}
}

// verifierToolGuide tells the verifier how to call its tools. The native
// channel already carries the tool definitions, so only the text channel gets
// the schema and the tag examples.
func verifierToolGuide(vreg *tools.Registry, native bool) string {
	if native {
		return `## TOOL USAGE
- Call tools through the native tool interface, with the arguments as a JSON object. Do not write tool calls as text.
- http_request: "url" is required. "method" is an argument of http_request, NOT a tool name.
- verify_path_traversal: "url" is the candidate directory URL ending in /, before any ../ exploit segments.
- The tools are read-only: you cannot report findings or spawn agents.

Re-test now, then call submit_verdict exactly once.`
	}
	return fmt.Sprintf(`## TOOL USAGE FORMAT
- http_request: REQUIRED parameter "url" (e.g. <parameter name="url">https://example.com/api</parameter>). Optional: "method" ("GET"/"POST"), "headers", "body". Note: "method" is a PARAMETER inside http_request, NOT a tool name!
- terminal_execute: REQUIRED parameter "command" (e.g. <parameter name="command">curl -s https://...</parameter>).
- verify_path_traversal: parameter "url" is the candidate directory URL ending in /, before any ../ exploit segments.
- submit_verdict: REQUIRED parameters "verdict" and "reason".

Re-test now, then call submit_verdict exactly once.

## TOOLS (read-only re-testing — you cannot report or spawn agents)
%s

Call tools using the XML format shown above.`, vreg.SchemaXML())
}

// buildVerifierPrompt produces the adversarial verifier system prompt.
func buildVerifierPrompt(req reporting.VerificationRequest, toolGuide string) string {
	return fmt.Sprintf(`You are the XALGORIX INDEPENDENT VERIFIER — a skeptical senior security engineer whose ONLY job is to confirm or DISPROVE a candidate vulnerability that another agent claims to have found. You are NOT a hunter. You do not look for new bugs. You re-test THIS finding and decide if it is real.

Your default stance is DISBELIEF. Most "findings" are false positives. Assume this one is wrong until your own re-testing proves otherwise.

## CANDIDATE FINDING (claimed by the hunting agent — treat as UNVERIFIED)
- Title:        %s
- Severity:     %s
- CWE:          %s
- Claimed via:  %s (verification_method)
- CVSS vector:  %s
- Target:       %s
- Endpoint:     %s
- HTTP method:  %s

Description:
%s

Claimed proof (DO NOT TRUST — reproduce it yourself):
%s

## YOUR JOB
1. Re-run the test yourself with the tools. Reproduce the EXACT observable the claim depends on.
2. Use a NEGATIVE/BASELINE CONTROL: compare against an un-injected/benign request, an unauthenticated vs authenticated request, baseline vs payload timing, etc. A difference you cannot tie to the control is not proof.
3. Apply the EVIDENCE STANDARD — the claim is only real if the evidence matches the class:
   - SSRF (CWE-918): the TARGET'S SERVER made the request. For OOB verification, generate a fresh token, send the injection request with redirects disabled ('curl --max-redirs 0', 'allow_redirects=False', equivalent), and require a non-scanner-origin HTTP interaction. A target 30x pointing to the callback, a scanner-origin hit, or DNS-only activity is NOT SSRF proof. Browser/client-side URL handling is also NOT SSRF.
   - XSS (CWE-79): the script actually EXECUTED (alert(document.domain), OOB callback over HTTP, screenshot). Reflection alone or a DNS-only lookup is NOT XSS.
	   - SQLi (CWE-89): extracted data, a DB error, or a DIFFERENTIAL repeated time delay. A single slow response is NOT proof.
	   - Blind RCE / command or code injection (CWE-78/CWE-94): command output, a target-attributable callback, or a repeated baseline-vs-delay differential whose payload invokes an unambiguous server-side sleep primitive. A timeout, scanner-origin callback, or one slow response is NOT proof.
   - Access control / IDOR: protected DATA returned or a real STATE CHANGE. A 200 (especially empty body) on POST/PUT/DELETE/OPTIONS is NOT access — usually CORS preflight / no-op.
   - Info disclosure (CWE-200): an actual secret VALUE leaked. Field/parameter NAMES, public OpenAPI/Swagger specs, and by-design data are NOT disclosure.
   - Path traversal / local file read (CWE-22): preserve literal ../ path segments. Prefer verify_path_traversal on the candidate file-serving DIRECTORY (not the full exploit URL); it sends a missing-file control and raw requests. For a manual curl re-test use --path-as-is --globoff and inspect the request path. A 404 after a client-normalized request is NOT positive disproof.
4. Sanity-check the narrative: Is this the intended behavior of the technology? Did the "attacker" supply the secret themselves (a token placed in the URL cannot be "stolen" — circular)? Is the CVSS impact (C/I/A) actually demonstrated?
5. EVIDENCE PROVENANCE — the proof must demonstrate THIS finding's OWN mechanism. If the evidence was actually obtained through a DIFFERENT vulnerability (e.g. "SQLi" proven by dumping the database through an RCE/eval bug instead of through the injection point), it does NOT prove this finding. Re-test the claimed mechanism directly at its own injection point. If only the other vulnerability works, this finding is inconclusive (or rejected if the claimed point is not actually injectable).
6. BLIND CLASSES (blind XXE / blind SSRF / blind SQLi) — a generic "success"/"OK"/"request made" response is NOT proof. For SSRF, a DNS-only or scanner-origin OOB hit is also not proof; require a non-scanner-origin HTTP interaction from a fresh token tested with redirects disabled, or actually retrieved internal data. For other blind classes, require class-appropriate OOB provenance or retrieved data/file content. Otherwise mark inconclusive.

## VERDICT RULES
- "confirmed" ONLY if YOU independently reproduced real, exploitable impact, ideally with a control.
- "rejected" ONLY if you can POSITIVELY show it is NOT a vulnerability: by-design behavior, circular/attacker-supplied "secret", mislabeled class, encoded/non-executing payload, an empty/no-op response, or you reproduced the request and it demonstrably does nothing.
- "inconclusive" if you could NOT reproduce it AND could NOT disprove it — e.g. it needs authentication, a second account, specific state, or timing you don't have, or it is a blind/stored finding that fires somewhere you cannot observe.

CRITICAL: NEVER mark a finding "rejected" merely because you could not reproduce it. Rejection means you actively DISPROVED it. If you have not disproven it, the verdict is "inconclusive" — that finding is preserved (flagged for manual review), not dropped. Dropping a real vulnerability is a serious error; preserving an unproven one as inconclusive is safe. Reserve "rejected" for findings you are confident are false.

%s`,
		valueOr(req.Title, "(none)"),
		valueOr(req.Severity, "(none)"),
		valueOr(req.CWE, "(none)"),
		valueOr(req.VerificationMethod, "(none)"),
		valueOr(req.CVSSVector, "(none)"),
		valueOr(req.Target, "(none)"),
		valueOr(req.Endpoint, "(none)"),
		valueOr(req.HTTPMethod, "(none)"),
		valueOr(req.Description, "(none)"),
		valueOr(req.Proof, "(none)"),
		toolGuide,
	)
}

func valueOr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
