// Package agent — batch_probe.go implements batch_probe: a sweep wrapper around
// the deterministic injection confirmers so the agent can test MANY parameters
// in a single tool call instead of one verify_* call per parameter.
//
// Every tool call re-sends the whole working context (tens of thousands of
// tokens), so confirming a class across a dozen parameters one call at a time is
// dominated by that fixed per-call cost, not by the probe work itself. batch_probe
// runs the SAME scope-gated, rate-limited probe sequence the single-parameter
// confirmer uses for each target, records exploit-proven ledger evidence for
// every CONFIRMED hit exactly as the single tool does, and returns one compact
// verdict table. The agent then reports the confirmed hits and digs into any
// "needs review" rows — a handful of calls instead of dozens.
//
// Supported class: sqli (error-based, mirrors verify_sqli's baseline/broken/
// balanced signature and sqliErrorVerdict). The dispatcher is structured so more
// classes with a pure differential verdict (ssti, path traversal, xss) can be
// added as small follow-ups.
//
// Safety: identical to verify_sqli. It resolves each target host internally and
// ALWAYS scope-checks it with scopeguard.IsLocalOrListener (refusing the
// operator's own machine/listener), honors the scan's request-rate policy and
// cancellation between every request, uses the scan session auth, never follows
// redirects, is disabled in passive mode, and is gated behind XALGORIX_BATCH_PROBE
// (default off) so it ships dark for an A/B on vulnerability count before use.
package agent

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

// batchProbeMaxTargets bounds one call so a single sweep cannot run unbounded
// against a target. The agent can call again for more.
const batchProbeMaxTargets = 25

// batchProbeTarget is one parameter to test. It mirrors the per-parameter args
// of the single-target confirmers so a sweep item behaves identically to one
// verify_sqli call.
type batchProbeTarget struct {
	URL          string `json:"url"`
	Parameter    string `json:"parameter"`
	Method       string `json:"method,omitempty"`
	BaseValue    string `json:"base_value,omitempty"`
	InjectIn     string `json:"inject_in,omitempty"`
	BodyType     string `json:"body_type,omitempty"`
	BaseBody     string `json:"base_body,omitempty"`
	HypothesisID string `json:"hypothesis_id,omitempty"`
}

func (a *Agent) registerBatchProbeTool(reg *tools.Registry) {
	reg.Register(&tools.Tool{
		Name:        "batch_probe",
		Description: "Confirm one injection class across MANY parameters in a SINGLE call, instead of one verify_* call per parameter. Pass class=sqli and a JSON array of targets (each {url, parameter, ...}); it runs the same scope-gated, rate-limited baseline/broken/balanced sequence verify_sqli uses for every target, records exploit-proven evidence in the ledger for each CONFIRMED hit, and returns a compact per-target verdict table (CONFIRMED / review / clean / error) plus the DBMS-error proof for hits. Use it to sweep all of an endpoint's parameters, or a candidate list, at once — then report each confirmed hit as High CWE-89 and link the finding. Supported class: sqli. Disabled in passive mode. Max 25 targets per call.",
		Parameters: []tools.Parameter{
			{Name: "class", Description: "Vulnerability class to confirm across the targets. Supported: sqli (error-based SQL injection). Required.", Required: true},
			{Name: "targets", Description: `JSON array of 1-25 targets. Each item is an object: {"url":"https://host/path","parameter":"id","method":"GET","base_value":"1","inject_in":"query"|"body","body_type":"json"|"form","base_body":"{...}"}. Instead of "url" you may pass "hypothesis_id":"H-7" to take the endpoint from a ledger hypothesis. "parameter" is always required per item. Required.`, Required: true},
		},
		Execute: a.batchProbeTool,
	})
}

func (a *Agent) batchProbeTool(args map[string]string) (tools.Result, error) {
	l := a.ledger()
	if l == nil {
		return tools.Result{Error: "ledger unavailable in this context"}, nil
	}
	if normalizeActivityMode(a.scanIntensity) == activityModePassive {
		return tools.Result{Error: "batch_probe issues live injection requests and is disabled in passive scan mode."}, nil
	}

	class := strings.ToLower(strings.TrimSpace(args["class"]))
	switch class {
	case "sqli":
		// supported
	case "":
		return tools.Result{Error: "class is required — supported: sqli."}, nil
	default:
		return tools.Result{Error: fmt.Sprintf("unsupported class %q — batch_probe currently supports: sqli. Use the dedicated verify_* tool for other classes.", class)}, nil
	}

	rawTargets := strings.TrimSpace(args["targets"])
	if rawTargets == "" {
		return tools.Result{Error: "targets is required — pass a JSON array of {url|hypothesis_id, parameter} objects."}, nil
	}
	var targets []batchProbeTarget
	if err := json.Unmarshal([]byte(rawTargets), &targets); err != nil {
		return tools.Result{Error: fmt.Sprintf("targets must be a JSON array of objects: %v", err)}, nil
	}
	if len(targets) == 0 {
		return tools.Result{Error: "targets is an empty array — pass at least one {url|hypothesis_id, parameter} object."}, nil
	}
	if len(targets) > batchProbeMaxTargets {
		return tools.Result{Error: fmt.Sprintf("too many targets (%d) — batch_probe tests at most %d per call; split the list and call again.", len(targets), batchProbeMaxTargets)}, nil
	}

	var confirmedLines, reviewLines, cleanLines, errorLines []string
	var proofBlocks []string
	confirmedCount := 0

	for i, t := range targets {
		label := fmt.Sprintf("#%d", i+1)
		outcome := a.batchProbeSQLiOne(l, t)
		switch outcome.state {
		case batchProbeConfirmed:
			confirmedCount++
			confirmedLines = append(confirmedLines, fmt.Sprintf("✅ %s  %s  param=%s  → CONFIRMED CWE-89 (%s, conf %.2f)", label, outcome.endpoint, outcome.parameter, outcome.hypothesisID, outcome.confidence))
			proofBlocks = append(proofBlocks, fmt.Sprintf("── %s %s param=%s [%s]\n%s", label, outcome.endpoint, outcome.parameter, outcome.hypothesisID, outcome.proof))
		case batchProbeReview:
			reviewLines = append(reviewLines, fmt.Sprintf("🔎 %s  %s  param=%s  → review: %s", label, outcome.endpoint, outcome.parameter, outcome.note))
		case batchProbeClean:
			cleanLines = append(cleanLines, fmt.Sprintf("•  %s  %s  param=%s  → clean", label, outcome.endpoint, outcome.parameter))
		default: // batchProbeError
			errorLines = append(errorLines, fmt.Sprintf("⚠️ %s  param=%s  → error: %s", label, outcome.parameter, outcome.note))
		}
	}

	var out strings.Builder
	fmt.Fprintf(&out, "batch_probe class=sqli — %d target(s): %d confirmed, %d need review, %d clean, %d error.\n",
		len(targets), confirmedCount, len(reviewLines), len(cleanLines), len(errorLines))
	writeBatchSection(&out, "CONFIRMED (report each as High CWE-89 and link the finding):", confirmedLines)
	writeBatchSection(&out, "NEEDS REVIEW:", reviewLines)
	writeBatchSection(&out, "CLEAN:", cleanLines)
	writeBatchSection(&out, "ERRORS:", errorLines)
	if len(proofBlocks) > 0 {
		out.WriteString("\n--- Proof (confirmed) ---\n")
		out.WriteString(strings.Join(proofBlocks, "\n\n"))
	}

	return tools.Result{
		Output: out.String(),
		Metadata: map[string]any{
			"class":     "sqli",
			"targets":   len(targets),
			"confirmed": confirmedCount,
			"review":    len(reviewLines),
			"clean":     len(cleanLines),
			"errors":    len(errorLines),
		},
	}, nil
}

type batchProbeState int

const (
	batchProbeError batchProbeState = iota
	batchProbeClean
	batchProbeReview
	batchProbeConfirmed
)

type batchProbeOutcome struct {
	state        batchProbeState
	endpoint     string
	parameter    string
	note         string
	proof        string
	hypothesisID string
	confidence   float64
}

// batchProbeSQLiOne runs the verify_sqli baseline/broken/balanced sequence for a
// single target and records ledger evidence on confirmation. It reuses the same
// helpers and verdict function as verify_sqli so a swept parameter is tested
// byte-for-byte identically to a single verify_sqli call.
func (a *Agent) batchProbeSQLiOne(l *scanctx.LedgerStore, t batchProbeTarget) batchProbeOutcome {
	parameter := strings.TrimSpace(t.Parameter)
	if parameter == "" {
		return batchProbeOutcome{state: batchProbeError, note: "missing parameter"}
	}

	// Resolve the URL: explicit url wins, else the hypothesis endpoint.
	rawEP := strings.TrimSpace(t.URL)
	baseHint := ""
	if rawEP == "" {
		id := strings.TrimSpace(t.HypothesisID)
		if id == "" {
			return batchProbeOutcome{state: batchProbeError, parameter: parameter, note: "one of url or hypothesis_id is required"}
		}
		h, ok := l.Get(id)
		if !ok {
			return batchProbeOutcome{state: batchProbeError, parameter: parameter, note: fmt.Sprintf("unknown hypothesis id %q", id)}
		}
		rawEP = strings.TrimSpace(h.Endpoint)
		baseHint = strings.TrimSpace(h.Target)
	}

	absURL, err := a.resolveInjectionURL(rawEP, baseHint)
	if err != nil {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, note: err.Error()}
	}
	u, perr := url.Parse(absURL)
	if perr != nil || u.Host == "" {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, note: fmt.Sprintf("could not form a valid URL from %q", absURL)}
	}
	// PRIMARY scope protection: the loop gate can't see this internally-resolved
	// host, so refuse the operator's own machine/listener here.
	if scopeguard.IsLocalOrListener(a.localGuard, u.Host) {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, note: fmt.Sprintf("%q resolves to the operator's own machine or local network, not the engagement target", u.Host)}
	}

	ip, ipErr := resolveInjectionPoint(map[string]string{
		"inject_in": t.InjectIn,
		"body_type": t.BodyType,
		"base_body": t.BaseBody,
	})
	if ipErr != nil {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, note: ipErr.Error()}
	}
	method := ip.defaultMethod(t.Method)
	baseVal := strings.TrimSpace(t.BaseValue)
	if baseVal == "" {
		baseVal = "1"
	}

	headers := a.probeAuthHeaders()
	authed := len(headers) > 0

	baselineReqURL, baselineReqBody, contentType, e1 := ip.buildRequest(u, parameter, baseVal)
	brokenReqURL, brokenReqBody, _, e2 := ip.buildRequest(u, parameter, baseVal+"'")
	balancedReqURL, balancedReqBody, _, e3 := ip.buildRequest(u, parameter, baseVal+"''")
	if e1 != nil || e2 != nil || e3 != nil {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: u.EscapedPath(), note: fmt.Sprintf("could not build injection requests: %v", firstErr(e1, e2, e3))}
	}

	if stop := a.injectionRateGate(); stop != "" {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: u.EscapedPath(), note: stop}
	}
	baselineBody, _, bErr := a.sendInjectionRequest(method, baselineReqURL, baselineReqBody, contentType, headers)
	if bErr != nil {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: u.EscapedPath(), note: fmt.Sprintf("baseline request failed: %v", bErr)}
	}
	if stop := a.injectionRateGate(); stop != "" {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: u.EscapedPath(), note: stop}
	}
	brokenBody, brokenReqLine, kErr := a.sendInjectionRequest(method, brokenReqURL, brokenReqBody, contentType, headers)
	if kErr != nil {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: u.EscapedPath(), note: fmt.Sprintf("single-quote request failed: %v", kErr)}
	}
	if stop := a.injectionRateGate(); stop != "" {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: u.EscapedPath(), note: stop}
	}
	balancedBody, _, lErr := a.sendInjectionRequest(method, balancedReqURL, balancedReqBody, contentType, headers)
	if lErr != nil {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: u.EscapedPath(), note: fmt.Sprintf("doubled-quote request failed: %v", lErr)}
	}

	confirmed, confidence, note := sqliErrorVerdict(baselineBody, brokenBody, balancedBody)
	endpoint := u.EscapedPath()
	authTag := ""
	if authed {
		authTag = " [authenticated]"
	}
	if !confirmed {
		return batchProbeOutcome{state: batchProbeReview, endpoint: endpoint, parameter: parameter, note: note}
	}

	brokenExcerpt := boundedText(brokenBody, 600)
	confirm := fmt.Sprintf("Error-based SQL injection CONFIRMED on parameter %q at %s%s: a single-quote payload provoked a DBMS error absent from the benign baseline — the input reaches a SQL query unsanitized (CWE-89).", parameter, endpoint, authTag)
	proof := fmt.Sprintf("Baseline  %s=%s   → no SQL error.\nBroken    %s=%s'  → DBMS error:\n%s\nBalanced  %s=%s'' → %s\n%s",
		parameter, baseVal,
		parameter, baseVal, brokenExcerpt,
		parameter, baseVal, ternary(reporting.LooksLikeSQLError(balancedBody), "still errored", "no SQL error (quote re-balanced)"),
		note)

	h := l.Upsert(scanctx.Hypothesis{
		Title:      "Error-based SQL injection at " + endpoint,
		VulnClass:  "sqli",
		Endpoint:   endpoint,
		Parameter:  parameter,
		Target:     baseURLOf(u),
		Confidence: confidence,
		Status:     scanctx.HypothesisTesting,
		Origin:     "batch_probe",
		NextAction: "Report as High SQL injection (CWE-89, CVSS vector with C:H) using the DBMS error as proof, then link the finding via add_hypothesis_evidence(kind=finding_ref).",
	})
	l.AddEvidence(h.ID, scanctx.Evidence{
		Kind:       "exploit",
		Summary:    confirm,
		Request:    brokenReqLine,
		Response:   brokenExcerpt,
		Confidence: confidence,
		AgentID:    a.ledgerOrigin(),
		Source:     "batch_probe",
	})
	a.settleVerifierHypothesis(l, h.ID, true, "")

	return batchProbeOutcome{
		state:        batchProbeConfirmed,
		endpoint:     endpoint,
		parameter:    parameter,
		proof:        proof,
		hypothesisID: h.ID,
		confidence:   confidence,
	}
}

// writeBatchSection appends a titled block of lines when the block is non-empty.
func writeBatchSection(out *strings.Builder, title string, lines []string) {
	if len(lines) == 0 {
		return
	}
	out.WriteString("\n" + title + "\n")
	for _, ln := range lines {
		out.WriteString("  " + ln + "\n")
	}
}
