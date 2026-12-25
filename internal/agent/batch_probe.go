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
// Classes:
//   - sqli — error-based, mirrors verify_sqli (baseline/broken/balanced + sqliErrorVerdict).
//   - ssti — mirrors verify_ssti ({{a*b}}/${a*b} evaluates to its product + sstiEvalVerdict).
//   - lfi  — path traversal, mirrors verify_path_traversal (missing-file baseline + raw ../etc/passwd + pathTraversalLeakVerdict).
//   - xss  — a reflection SCREEN only. Reflection is not execution, so this never
//     "confirms": it flags parameters whose raw marker reflects unencoded as
//     candidates to confirm with the browser oracle (browser_action command=verify_xss).
//
// Safety: identical to the single-target confirmers. It resolves each target host
// internally and ALWAYS scope-checks it with scopeguard.IsLocalOrListener
// (refusing the operator's own machine/listener), honors the scan's request-rate
// policy and cancellation between every request, uses the scan session auth,
// never follows redirects, is disabled in passive mode, and is gated behind
// XALGORIX_BATCH_PROBE (default off) so it ships dark for an A/B on vulnerability
// count before use.
package agent

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools"
	"github.com/xalgord/xalgorix/v4/internal/tools/httpclient"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

// batchProbeMaxTargets bounds one call so a single sweep cannot run unbounded
// against a target. The agent can call again for more.
const batchProbeMaxTargets = 25

// batchProbeClasses lists the classes batch_probe dispatches. sqli/ssti/xss need
// a parameter; lfi needs a candidate directory url (no parameter).
var batchProbeClasses = map[string]bool{"sqli": true, "ssti": true, "lfi": true, "xss": true}

// batchProbeTarget is one item to test. It mirrors the per-parameter args of the
// single-target confirmers so a sweep item behaves identically to one verify_*
// call.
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
		Description: "Run one deterministic check across MANY targets in a SINGLE call, instead of one verify_* call per target. Pass a class and a JSON array of targets; it runs the same scope-gated, rate-limited probe sequence the matching verify_* tool uses for every target, records exploit-proven ledger evidence for each CONFIRMED hit, and returns a compact per-target verdict table (confirmed / review / clean / error) with proof for hits. Classes: sqli (error-based SQLi, CWE-89), ssti (CWE-1336), lfi (path traversal / local file read, CWE-22), xss (REFLECTION SCREEN ONLY — flags parameters that reflect a marker unencoded as candidates to confirm with browser_action command=verify_xss; it never proves execution). Use it to sweep a whole endpoint's parameters, or a candidate list, at once. Disabled in passive mode. Max 25 targets per call.",
		Parameters: []tools.Parameter{
			{Name: "class", Description: "What to run across the targets: sqli | ssti | lfi | xss. Required.", Required: true},
			{Name: "targets", Description: `JSON array of 1-25 targets. For sqli/ssti/xss each item is {"url":"https://host/path","parameter":"id", ...optional "method","base_value","inject_in":"query"|"body","body_type":"json"|"form","base_body"}; sqli supports body injection, ssti/xss screen the query string. For lfi each item is {"url":"https://host/dir/"} (a candidate file-serving DIRECTORY; no parameter). Instead of "url" you may pass "hypothesis_id":"H-7" to take the endpoint from a ledger hypothesis. Required.`, Required: true},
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
	case "path", "path_traversal", "traversal":
		class = "lfi"
	}
	if class == "" {
		return tools.Result{Error: "class is required — one of: sqli, ssti, lfi, xss."}, nil
	}
	if !batchProbeClasses[class] {
		return tools.Result{Error: fmt.Sprintf("unsupported class %q — batch_probe supports: sqli, ssti, lfi, xss. Use the dedicated verify_* tool for other classes.", class)}, nil
	}

	rawTargets := strings.TrimSpace(args["targets"])
	if rawTargets == "" {
		return tools.Result{Error: "targets is required — pass a JSON array of target objects."}, nil
	}
	var targets []batchProbeTarget
	if err := decodeToolListArg(rawTargets, &targets, "targets"); err != nil {
		return tools.Result{Error: fmt.Sprintf("targets must be a JSON array of objects: %v", err)}, nil
	}
	if len(targets) == 0 {
		return tools.Result{Error: "targets is an empty array — pass at least one target object."}, nil
	}
	if len(targets) > batchProbeMaxTargets {
		return tools.Result{Error: fmt.Sprintf("too many targets (%d) — batch_probe tests at most %d per call; split the list and call again.", len(targets), batchProbeMaxTargets)}, nil
	}

	var confirmedLines, reviewLines, cleanLines, errorLines []string
	var proofBlocks []string
	confirmedCount := 0

	for i, t := range targets {
		label := fmt.Sprintf("#%d", i+1)
		outcome := a.batchProbeOne(class, l, t)
		id := outcome.endpoint
		if outcome.parameter != "" {
			id += "  param=" + outcome.parameter
		}
		switch outcome.state {
		case batchProbeConfirmed:
			confirmedCount++
			confirmedLines = append(confirmedLines, fmt.Sprintf("✅ %s  %s  → CONFIRMED %s (%s, conf %.2f)", label, id, outcome.cwe, outcome.hypothesisID, outcome.confidence))
			proofBlocks = append(proofBlocks, fmt.Sprintf("── %s %s [%s]\n%s", label, id, outcome.hypothesisID, outcome.proof))
		case batchProbeReview:
			reviewLines = append(reviewLines, fmt.Sprintf("🔎 %s  %s  → %s", label, id, outcome.note))
		case batchProbeClean:
			cleanLines = append(cleanLines, fmt.Sprintf("•  %s  %s  → clean", label, id))
		default: // batchProbeError
			ident := id
			if strings.TrimSpace(ident) == "" {
				ident = "param=" + outcome.parameter
			}
			errorLines = append(errorLines, fmt.Sprintf("⚠️ %s  %s  → error: %s", label, ident, outcome.note))
		}
	}

	confirmHdr := "CONFIRMED (recorded in the ledger — report each and link the finding):"
	if class == "xss" {
		// xss never confirms; keep the section header honest if it is ever used.
		confirmHdr = "CONFIRMED:"
	}

	var out strings.Builder
	reviewWord := "need review"
	fmt.Fprintf(&out, "batch_probe class=%s — %d target(s): %d confirmed, %d %s, %d clean, %d error.\n",
		class, len(targets), confirmedCount, len(reviewLines), reviewWord, len(cleanLines), len(errorLines))
	if class == "xss" {
		out.WriteString("(xss is a reflection screen: 'review' = marker reflected UNENCODED — confirm execution with browser_action command=verify_xss. Reflection is not proof.)\n")
	}
	writeBatchSection(&out, confirmHdr, confirmedLines)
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
			"class":     class,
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
	cwe          string
	note         string
	proof        string
	hypothesisID string
	confidence   float64
}

// batchProbeOne dispatches a single target to the per-class runner.
func (a *Agent) batchProbeOne(class string, l *scanctx.LedgerStore, t batchProbeTarget) batchProbeOutcome {
	switch class {
	case "sqli":
		return a.batchProbeSQLiOne(l, t)
	case "ssti":
		return a.batchProbeSSTIOne(l, t)
	case "lfi":
		return a.batchProbePathTraversalOne(l, t)
	case "xss":
		return a.batchProbeXSSScreenOne(l, t)
	default:
		return batchProbeOutcome{state: batchProbeError, note: "unsupported class"}
	}
}

// resolveBatchTarget resolves a target's URL (explicit url or hypothesis
// endpoint) to an absolute, scope-checked *url.URL, mirroring the single-target
// confirmers' resolution and scope guard.
func (a *Agent) resolveBatchTarget(l *scanctx.LedgerStore, t batchProbeTarget) (*url.URL, batchProbeOutcome, bool) {
	rawEP := strings.TrimSpace(t.URL)
	baseHint := ""
	if rawEP == "" {
		id := strings.TrimSpace(t.HypothesisID)
		if id == "" {
			return nil, batchProbeOutcome{state: batchProbeError, parameter: t.Parameter, note: "one of url or hypothesis_id is required"}, false
		}
		h, ok := l.Get(id)
		if !ok {
			return nil, batchProbeOutcome{state: batchProbeError, parameter: t.Parameter, note: fmt.Sprintf("unknown hypothesis id %q", id)}, false
		}
		rawEP = strings.TrimSpace(h.Endpoint)
		baseHint = strings.TrimSpace(h.Target)
	}
	absURL, err := a.resolveInjectionURL(rawEP, baseHint)
	if err != nil {
		return nil, batchProbeOutcome{state: batchProbeError, parameter: t.Parameter, note: err.Error()}, false
	}
	u, perr := url.Parse(absURL)
	if perr != nil || u.Host == "" {
		return nil, batchProbeOutcome{state: batchProbeError, parameter: t.Parameter, note: fmt.Sprintf("could not form a valid URL from %q", absURL)}, false
	}
	if err := a.checkSessionRequest(absURL); err != nil {
		return nil, batchProbeOutcome{state: batchProbeError, parameter: t.Parameter, endpoint: u.EscapedPath(), note: err.Error()}, false
	}
	// PRIMARY scope protection: the loop gate can't see this internally-resolved
	// host, so refuse the operator's own machine/listener here.
	if scopeguard.IsLocalOrListener(a.localGuard, u.Host) {
		return nil, batchProbeOutcome{state: batchProbeError, parameter: t.Parameter, endpoint: u.EscapedPath(), note: fmt.Sprintf("%q resolves to the operator's own machine, not the engagement target", u.Host)}, false
	}
	return u, batchProbeOutcome{}, true
}

// batchProbeSQLiOne runs the verify_sqli baseline/broken/balanced sequence for a
// single target and records ledger evidence on confirmation.
func (a *Agent) batchProbeSQLiOne(l *scanctx.LedgerStore, t batchProbeTarget) batchProbeOutcome {
	parameter := strings.TrimSpace(t.Parameter)
	if parameter == "" {
		return batchProbeOutcome{state: batchProbeError, note: "missing parameter"}
	}
	u, fail, ok := a.resolveBatchTarget(l, t)
	if !ok {
		fail.parameter = parameter
		return fail
	}

	ip, ipErr := resolveInjectionPoint(map[string]string{"inject_in": t.InjectIn, "body_type": t.BodyType, "base_body": t.BaseBody})
	if ipErr != nil {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: u.EscapedPath(), note: ipErr.Error()}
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
	if !confirmed {
		return batchProbeOutcome{state: batchProbeReview, endpoint: endpoint, parameter: parameter, note: note}
	}
	authTag := ""
	if authed {
		authTag = " [authenticated]"
	}
	brokenExcerpt := boundedText(brokenBody, 600)
	confirm := fmt.Sprintf("Error-based SQL injection CONFIRMED on parameter %q at %s%s: a single-quote payload provoked a DBMS error absent from the benign baseline — the input reaches a SQL query unsanitized (CWE-89).", parameter, endpoint, authTag)
	proof := fmt.Sprintf("Baseline  %s=%s   → no SQL error.\nBroken    %s=%s'  → DBMS error:\n%s\nBalanced  %s=%s'' → %s\n%s",
		parameter, baseVal, parameter, baseVal, brokenExcerpt,
		parameter, baseVal, ternary(reporting.LooksLikeSQLError(balancedBody), "still errored", "no SQL error (quote re-balanced)"), note)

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
	l.AddEvidence(h.ID, scanctx.Evidence{Kind: "exploit", Summary: confirm, Request: brokenReqLine, Response: brokenExcerpt, Confidence: confidence, AgentID: a.ledgerOrigin(), Source: "batch_probe"})
	a.settleVerifierHypothesis(l, h.ID, true, "")

	return batchProbeOutcome{state: batchProbeConfirmed, endpoint: endpoint, parameter: parameter, cwe: "CWE-89", proof: proof, hypothesisID: h.ID, confidence: confidence}
}

// batchProbeSSTIOne runs the verify_ssti baseline + {{a*b}}/${a*b} probe sequence
// for one query parameter and records ledger evidence on confirmation.
func (a *Agent) batchProbeSSTIOne(l *scanctx.LedgerStore, t batchProbeTarget) batchProbeOutcome {
	parameter := strings.TrimSpace(t.Parameter)
	if parameter == "" {
		return batchProbeOutcome{state: batchProbeError, note: "missing parameter"}
	}
	u, fail, ok := a.resolveBatchTarget(l, t)
	if !ok {
		fail.parameter = parameter
		return fail
	}
	endpoint := u.EscapedPath()
	method := strings.ToUpper(strings.TrimSpace(t.Method))
	if method == "" {
		method = "GET"
	}
	baseVal := strings.TrimSpace(t.BaseValue)
	if baseVal == "" {
		// A neutral random marker, not a fixed "xalg", so the probe value in
		// the target's logs does not fingerprint the scanner.
		baseVal = randMarker()
	}
	headers := a.probeAuthHeaders()
	authed := len(headers) > 0

	opA := randRange(211, 989)
	opB := randRange(211, 989)
	product := strconv.Itoa(opA * opB)

	baselineURL, e0 := withQueryParam(u, parameter, baseVal)
	if e0 != nil {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: endpoint, note: "could not build baseline URL"}
	}
	if stop := a.injectionRateGate(); stop != "" {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: endpoint, note: stop}
	}
	baselineBody, _, bErr := a.sendInjectionRequest(method, baselineURL, "", "", headers)
	if bErr != nil {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: endpoint, note: fmt.Sprintf("baseline request failed: %v", bErr)}
	}

	probes := []struct{ family, payload string }{
		{"Jinja2/Twig/Nunjucks", fmt.Sprintf("{{%d*%d}}", opA, opB)},
		{"Freemarker/JSP-EL/Velocity", fmt.Sprintf("${%d*%d}", opA, opB)},
	}
	lastNote := ""
	for _, p := range probes {
		if stop := a.injectionRateGate(); stop != "" {
			return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: endpoint, note: stop}
		}
		probeURL, e := withQueryParam(u, parameter, p.payload)
		if e != nil {
			continue
		}
		probeBody, probeReqLine, pErr := a.sendInjectionRequest(method, probeURL, "", "", headers)
		if pErr != nil {
			return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: endpoint, note: fmt.Sprintf("%s probe failed: %v", p.family, pErr)}
		}
		confirmed, note := sstiEvalVerdict(baselineBody, probeBody, product)
		lastNote = note
		if !confirmed {
			continue
		}
		authTag := ""
		if authed {
			authTag = " [authenticated]"
		}
		excerpt := boundedText(probeBody, 600)
		confirm := fmt.Sprintf("Server-side template injection CONFIRMED on parameter %q at %s%s (%s engine): the payload %s was evaluated server-side to %s (CWE-1336).", parameter, endpoint, authTag, p.family, p.payload, product)
		proof := fmt.Sprintf("Baseline %s=%s → product %s absent.\nProbe    %s=%s → response contains the evaluated product %s:\n%s\n%s", parameter, baseVal, product, parameter, p.payload, product, excerpt, note)
		h := l.Upsert(scanctx.Hypothesis{
			Title:      "Server-side template injection at " + endpoint,
			VulnClass:  "ssti",
			Endpoint:   endpoint,
			Parameter:  parameter,
			Target:     baseURLOf(u),
			Confidence: 0.9,
			Status:     scanctx.HypothesisTesting,
			Origin:     "batch_probe",
			NextAction: "Report as High server-side template injection (CWE-1336) using the evaluated arithmetic as proof; link the finding via add_hypothesis_evidence(kind=finding_ref).",
		})
		l.AddEvidence(h.ID, scanctx.Evidence{Kind: "exploit", Summary: confirm, Request: probeReqLine, Response: excerpt, Confidence: 0.9, AgentID: a.ledgerOrigin(), Source: "batch_probe"})
		a.settleVerifierHypothesis(l, h.ID, true, "")
		return batchProbeOutcome{state: batchProbeConfirmed, endpoint: endpoint, parameter: parameter, cwe: "CWE-1336", proof: proof, hypothesisID: h.ID, confidence: 0.9}
	}
	if lastNote == "" {
		lastNote = "neither {{a*b}} nor ${a*b} evaluated to its product."
	}
	return batchProbeOutcome{state: batchProbeReview, endpoint: endpoint, parameter: parameter, note: lastNote}
}

// batchProbePathTraversalOne runs the verify_path_traversal missing-file baseline
// + raw depth-2/4/8 ../etc/passwd sequence for one candidate directory and
// records captured evidence on confirmation.
func (a *Agent) batchProbePathTraversalOne(l *scanctx.LedgerStore, t batchProbeTarget) batchProbeOutcome {
	u, fail, ok := a.resolveBatchTarget(l, t)
	if !ok {
		return fail
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return batchProbeOutcome{state: batchProbeError, endpoint: u.EscapedPath(), note: "a valid HTTP(S) candidate directory is required"}
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return batchProbeOutcome{state: batchProbeError, endpoint: u.EscapedPath(), note: "pass the candidate directory URL without a query or fragment"}
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
		u.RawPath = ""
	}
	endpoint := u.EscapedPath()
	baseURL := u.String()
	headers := a.probeAuthHeaders()

	if stop := a.injectionRateGate(); stop != "" {
		return batchProbeOutcome{state: batchProbeError, endpoint: endpoint, note: stop}
	}
	// A random, brand-free path segment that is certain to 404, so the baseline
	// request in the target's logs does not announce the scanner.
	baselineURL := baseURL + randMarker() + strconv.FormatInt(time.Now().UnixNano(), 36)
	baseline, err := a.sendRaw(httpclient.RawRequest{Method: "GET", URL: baselineURL, Headers: headers, FollowRedirects: false, TimeoutSec: 30})
	if err != nil {
		return batchProbeOutcome{state: batchProbeError, endpoint: endpoint, note: fmt.Sprintf("baseline request failed: %v", err)}
	}
	for _, depth := range []int{2, 4, 8} {
		if stop := a.injectionRateGate(); stop != "" {
			return batchProbeOutcome{state: batchProbeError, endpoint: endpoint, note: stop}
		}
		probeURL := baseURL + strings.Repeat("../", depth) + "etc/passwd"
		probe, probeErr := a.sendRaw(httpclient.RawRequest{Method: "GET", URL: probeURL, Headers: headers, FollowRedirects: false, TimeoutSec: 30})
		if probeErr != nil {
			return batchProbeOutcome{state: batchProbeError, endpoint: endpoint, note: fmt.Sprintf("depth-%d request failed: %v", depth, probeErr)}
		}
		if !pathTraversalLeakVerdict(string(baseline.Body), string(probe.Body)) {
			continue
		}
		excerpt := boundedText(string(probe.Body), 600)
		confirm := fmt.Sprintf("Path traversal/local file read CONFIRMED at %s (CWE-22): a raw depth-%d ../ request returned /etc/passwd-style content absent from the missing-file baseline.", endpoint, depth)
		proof := fmt.Sprintf("Baseline GET %s → HTTP %d; no passwd content.\nProbe GET %s → HTTP %d; response excerpt:\n%s", baselineURL, baseline.StatusCode, probeURL, probe.StatusCode, excerpt)
		h := l.Upsert(scanctx.Hypothesis{
			Title:      "Path traversal at " + endpoint,
			VulnClass:  "lfi",
			Endpoint:   endpoint,
			Target:     baseURLOf(u),
			Confidence: 0.95,
			Status:     scanctx.HypothesisTesting,
			Origin:     "batch_probe",
			NextAction: "Report the confirmed local file read as CWE-22 with the captured response as proof; link the finding via add_hypothesis_evidence(kind=finding_ref).",
		})
		l.AddEvidence(h.ID, scanctx.Evidence{Kind: "exploit", Summary: confirm, Request: "GET " + probeURL, Response: excerpt, Confidence: 0.95, AgentID: a.ledgerOrigin(), Source: "batch_probe"})
		l.SetStatus(h.ID, scanctx.HypothesisProven, "raw traversal request returned captured local-file content")
		return batchProbeOutcome{state: batchProbeConfirmed, endpoint: endpoint, cwe: "CWE-22", proof: proof, hypothesisID: h.ID, confidence: 0.95}
	}
	return batchProbeOutcome{state: batchProbeReview, endpoint: endpoint, note: "no raw depth-2/4/8 ../etc/passwd request returned recognizable /etc/passwd content absent from the baseline."}
}

// batchProbeXSSScreenOne is a reflection SCREEN, not a confirmer: reflection is
// not execution. It sends one marker with raw angle brackets in the query
// parameter and flags the target for browser confirmation only when the raw
// marker reflects unencoded in the response. It never records ledger evidence
// and never returns Confirmed.
func (a *Agent) batchProbeXSSScreenOne(l *scanctx.LedgerStore, t batchProbeTarget) batchProbeOutcome {
	parameter := strings.TrimSpace(t.Parameter)
	if parameter == "" {
		return batchProbeOutcome{state: batchProbeError, note: "missing parameter"}
	}
	u, fail, ok := a.resolveBatchTarget(l, t)
	if !ok {
		fail.parameter = parameter
		return fail
	}
	endpoint := u.EscapedPath()
	method := strings.ToUpper(strings.TrimSpace(t.Method))
	if method == "" {
		method = "GET"
	}
	headers := a.probeAuthHeaders()

	rawMarker, encodedMarker := xssScreenMarkers()

	if stop := a.injectionRateGate(); stop != "" {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: endpoint, note: stop}
	}
	probeURL, e := withQueryParam(u, parameter, rawMarker)
	if e != nil {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: endpoint, note: "could not build probe URL"}
	}
	body, _, pErr := a.sendInjectionRequest(method, probeURL, "", "", headers)
	if pErr != nil {
		return batchProbeOutcome{state: batchProbeError, parameter: parameter, endpoint: endpoint, note: fmt.Sprintf("probe request failed: %v", pErr)}
	}
	if strings.Contains(body, rawMarker) {
		return batchProbeOutcome{
			state:     batchProbeReview,
			endpoint:  endpoint,
			parameter: parameter,
			note:      "marker reflected UNENCODED (candidate) — confirm execution with browser_action command=verify_xss (reflection is not proof).",
		}
	}
	note := "marker not reflected — no XSS candidate here."
	if strings.Contains(body, encodedMarker) {
		note = "marker reflected but HTML-ENCODED — output encoding present, not a candidate."
	}
	return batchProbeOutcome{state: batchProbeClean, endpoint: endpoint, parameter: parameter, note: note}
}

// xssScreenMarkers returns a fresh tag-shaped reflection marker and its
// HTML-encoded form. The tag name is a random brand-free token (letter first,
// so it parses as a tag), so the probe value in the target's logs does not
// fingerprint the scanner.
func xssScreenMarkers() (raw, encoded string) {
	name := randMarker()
	return "<" + name + ">", "&lt;" + name + "&gt;"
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
