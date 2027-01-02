package reporting

import (
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// intake carries one report_vulnerability call through its checks.
type intake struct {
	contextID       string
	verifier        FindingVerifier
	engineProofOnly bool // see RegisterEngineProof
	args            map[string]string

	title, target, endpoint string
	severity                string
	originalSeverity        string // the first severity, once a check has changed it
	method                  string // verification method
	proof                   string
	class                   string // see reportVulnClass
	actionable              bool   // reported as more than "info": needs proof and verification
	cvssFix                 cvssReconciliation
	cvss                    float64
	cvssVector              string

	// What the caller gave, without what the engine added.
	statedMethod, statedProof string

	engineProven bool     // a verify_* check of the engine proved it on this route
	engineProved []string // the classes such a check has recorded proof of
	engineProof  string   // what that check recorded; empty for browser-confirmed XSS

	verifierRan         bool
	verifierConfirmed   bool
	confirmedWithoutRCE bool // confirmed as RCE, but without evidence of executed code
	onlyLookedUp        bool // an XSS whose callback address was only looked up
	exploitProven       bool
}

// reportVulnerability saves a finding. engineProofOnly is for callers outside
// the engine (see RegisterEngineProof).
func reportVulnerability(contextID string, verifier FindingVerifier, engineProofOnly bool, args map[string]string) (tools.Result, error) {
	r := newIntake(contextID, verifier, engineProofOnly, args)
	if result := r.validate(); result != nil {
		return *result, nil
	}
	if result := r.verify(); result != nil {
		return *result, nil
	}
	r.settleSeverity()
	r.settleProof()
	return r.save(), nil
}

// newIntake reads the arguments and fills in what models often leave out, so
// that a proven finding is not lost over a missing field.
func newIntake(contextID string, verifier FindingVerifier, engineProofOnly bool, args map[string]string) *intake {
	r := &intake{
		contextID: contextID, verifier: verifier, engineProofOnly: engineProofOnly, args: args,
		title:    strings.TrimSpace(args["title"]),
		target:   strings.TrimSpace(args["target"]),
		endpoint: strings.TrimSpace(args["endpoint"]),
		severity: strings.ToLower(strings.TrimSpace(args["severity"])),
		method:   strings.ToLower(strings.TrimSpace(args["verification_method"])),
		proof:    strings.TrimSpace(args["exploitation_proof"]),
	}
	if r.severity == "" {
		// From the CVSS score when given, else medium. This never INFLATES
		// severity, and the severity/proof gates still apply.
		r.severity = "medium"
		if cvss, err := strconv.ParseFloat(strings.TrimSpace(args["cvss"]), 64); err == nil && cvss > 0 {
			r.severity = severityFromCVSS(cvss)
		}
		args["severity"] = r.severity
	}
	if r.target == "" {
		if sc := scanctx.Get(contextID); sc != nil {
			if targets := sc.Targets(); len(targets) == 1 {
				r.setTarget(targets[0])
			}
		}
	}
	r.takeEndpointFrom(r.proof)

	if strings.TrimSpace(args["description"]) == "" {
		args["description"] = r.describe()
	}
	return r
}

// describe builds a description from the title and the strongest other field.
func (r *intake) describe() string {
	parts := make([]string, 0, 2)
	if r.title != "" {
		parts = append(parts, r.title)
	}
	for _, field := range []string{"technical_analysis", "impact", "poc_description", "exploitation_proof"} {
		if value := strings.TrimSpace(r.args[field]); value != "" {
			parts = append(parts, value)
			break
		}
	}
	return strings.Join(parts, "\n\n")
}

func (r *intake) setTarget(target string) {
	r.target = target
	r.args["target"] = target
}

func (r *intake) setProof(proof string) {
	r.proof = strings.TrimSpace(proof)
	r.args["exploitation_proof"] = r.proof
}

// setSeverity changes the severity and remembers the first one.
func (r *intake) setSeverity(severity string) {
	if severity == r.severity {
		return
	}
	if r.originalSeverity == "" {
		r.originalSeverity = r.severity
	}
	r.severity = severity
}

// takeEndpointFrom recovers a missing endpoint and HTTP method, but only from an
// explicitly labeled exploit/probe request on the declared target.
func (r *intake) takeEndpointFrom(text string) {
	if r.endpoint != "" {
		return
	}
	endpoint, method := endpointFromProvedRequest(text, r.target)
	if endpoint == "" {
		return
	}
	r.endpoint = endpoint
	r.args["endpoint"] = endpoint
	if strings.TrimSpace(r.args["method"]) == "" {
		r.args["method"] = method
	}
}

// takeMissingFrom fills in the hypothesis, target and endpoint of a report from
// the ledger entry that proves it. requestText holds the labeled request.
func (r *intake) takeMissingFrom(match ledgerMatch, requestText string) {
	if strings.TrimSpace(r.args["hypothesis_id"]) == "" {
		r.args["hypothesis_id"] = match.HypothesisID
	}
	if r.target == "" {
		if u, err := url.Parse(match.Request); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			r.setTarget(u.Scheme + "://" + u.Host)
		}
	}
	r.takeEndpointFrom(requestText)
}

// namesRoute reports whether the call names a hypothesis or an endpoint.
func (r *intake) namesRoute() bool {
	return strings.TrimSpace(r.args["hypothesis_id"]) != "" || r.endpoint != ""
}

func rejected(output string) *tools.Result {
	return &tools.Result{Output: output, Metadata: map[string]any{"report_outcome": "validation_rejected"}}
}

// validate runs every check that needs no further testing. It returns the
// answer for a duplicate or rejected report, or nil when the report may go on.
func (r *intake) validate() *tools.Result {
	// Before any effort goes into validation; repeated below, and once more
	// under the write lock just before the finding is added.
	if result := r.duplicate(); result != nil {
		return result
	}
	r.addBrowserProof()

	// The checks below only look at whether a proof is present and well-formed.
	// Two kinds of NON-vulnerability would pass them and even reach the
	// notifications: simulated or placeholder findings an agent invents to
	// complete a task, and an unreachable target dressed up as a vulnerability.
	if reason := checkFabricatedFinding(r.title, r.endpoint, r.args["description"], r.proof, r.severity); reason != "" {
		log.Printf("[reporting] fabricated/unreachable gate rejected finding: severity=%s title=%q", r.severity, r.title)
		return rejected(reason)
	}

	r.class = reportVulnClass(r.title, r.args["description"], r.args["cwe_id"])
	r.statedProof = r.proof
	r.addCheckProof()
	r.fillProof()
	r.statedMethod = r.method
	r.fillMethod()
	r.actionable = r.severity != "info"

	if result := r.checkMethodAndProof(); result != nil {
		return result
	}
	if reason := r.checkSSRFCallback(); reason != "" {
		return rejected(reason)
	}
	if reason := checkFalsePositiveClaim(r.claim()); reason != "" {
		// Recorded so the word lists can be tuned if a real finding is bounced.
		log.Printf("[reporting] false-positive gate rejected finding: severity=%s title=%q", r.severity, r.title)
		return rejected(reason)
	}

	// Does the evidence support the claimed CWE, method and CVSS impact? This
	// uses the severity from before the CVSS correction, so an inflated vector
	// cannot evade it because the correction lowered the score to informational.
	claimedSeverity := r.severity
	r.reconcileCVSS()
	if reason := checkClaimConsistency(r.title, r.args["cwe_id"], r.method, r.args["cvss_vector"], claimedSeverity, r.args["description"], r.proof); reason != "" {
		return rejected(reason)
	}
	return r.duplicate()
}

// claim is the report as the false-positive rules and the severity caps read it.
func (r *intake) claim() claim {
	return newClaim(r.title, r.args["description"], r.args["cwe_id"], r.severity, r.proof, r.engineProved...)
}

// duplicate returns the answer for a report of a finding that is already saved.
func (r *intake) duplicate() *tools.Result {
	attempt := Vulnerability{
		Title: r.title, Description: r.args["description"], CVE: r.args["cve"], CWE: r.args["cwe_id"],
		Target: r.target, Endpoint: r.endpoint, Method: r.args["method"],
	}
	store := getStoreByID(r.contextID)
	store.mu.RLock()
	existing, msg, found := findDuplicateFinding(store.vulns, attempt, true)
	store.mu.RUnlock()
	if !found {
		return nil
	}
	return r.answerDuplicate(existing, msg, attempt)
}

func (r *intake) answerDuplicate(existing Vulnerability, msg string, attempt Vulnerability) *tools.Result {
	recordDuplicateInput(r.contextID, existing.ID, attempt)
	result := duplicateResult(r.contextID, existing, msg, r.args["hypothesis_id"])
	return &result
}

// addBrowserProof adds what verify_xss recorded in the scan ledger: the proof
// that the payload ran in a browser, its URL and its hypothesis. Models often
// leave these out, and a real finding must not be rejected for that. With no
// endpoint or hypothesis given, it needs a single unambiguous match in the scan.
func (r *intake) addBrowserProof() {
	if !reportLooksLikeXSS(r.title, r.args["description"], r.args["cwe_id"]) {
		return
	}
	match := findLedgerBrowserXSSProof(r.contextID, r.args["hypothesis_id"], r.target, r.endpoint)
	if match.Proof == "" {
		return
	}
	r.engineProven = true
	r.engineProved = append(r.engineProved, "xss")
	if !strings.Contains(r.proof, match.Proof) {
		r.setProof(r.proof + "\n" + match.Proof)
	}
	r.takeMissingFrom(match, r.proof)
}

// addCheckProof adds what the other verify_* checks recorded. They write
// exploit evidence only after a control-versus-probe comparison succeeded, so a
// finding they prove needs no second opinion: the slower LLM verifier often
// cannot reproduce such a bug (CSRF and SSTI above all) and would only flag it
// for manual review. Every lookup is bound to the hypothesis or the exact route,
// so proof from one injection point cannot validate another.
func (r *intake) addCheckProof() {
	hypothesis := r.args["hypothesis_id"]
	recorded := ""
	switch {
	case r.class == "":
		return
	case r.class == "lfi":
		match := findLedgerPathTraversalProof(r.contextID, hypothesis, r.target, r.endpoint)
		if match.Proof != "" {
			r.takeMissingFrom(match, match.Proof)
		}
		recorded = match.Proof
	case r.class == "xss":
		// Browser evidence was matched above. Blind XSS runs in someone else's
		// browser, so verify_oob proves it.
		if !r.engineProven && r.namesRoute() {
			recorded = ledgerBlindXSSProof(r.contextID, hypothesis, r.target, r.endpoint)
		}
	case !r.engineProofOnly || r.namesRoute():
		recorded = ledgerVerifierProof(r.contextID, r.class, hypothesis, r.target, r.endpoint)
	}
	if recorded == "" {
		return
	}
	r.engineProven = true
	r.engineProved = append(r.engineProved, r.class)
	r.engineProof = recorded
	if !strings.Contains(strings.ToLower(r.proof), strings.ToLower(recorded)) {
		r.setProof(r.proof + "\n" + recorded)
	}
}

// fillProof uses another field as the proof when that field names an impact.
// Whether it also proves one is for settleProof to say.
func (r *intake) fillProof() {
	if r.proof != "" {
		return
	}
	for _, field := range []string{"description", "technical_analysis", "poc_description"} {
		if text := strings.TrimSpace(r.args[field]); len(text) >= 20 && namesImpact(text) {
			r.setProof(text)
			r.statedProof = text
			return
		}
	}
}

// fillMethod derives a missing verification method from the evidence.
func (r *intake) fillMethod() {
	if r.severity == "info" || r.method != "" {
		return
	}
	proof := strings.ToLower(r.proof)
	text := strings.ToLower(r.proof + " " + r.title + " " + r.args["description"])
	switch {
	case r.class == "lfi" && (r.engineProven || strings.Contains(proof, "root:x:0:0")):
		r.method = "data_extracted"
	case r.class == "xss" && strings.Contains(proof, "browser-confirmed xss"):
		// Seen running in a real browser, which is more than "reflected".
		r.method = "manual_verified"
	case r.engineProven:
		r.method = "exploited"
	case anyContains(text, "error", "sqlstate", "syntax"):
		r.method = "error_based"
	case anyContains(text, "sleep", "delay", "time"):
		r.method = "time_based"
	case anyContains(text, "callback", "oob", "dns"):
		r.method = "callback_received"
	case anyContains(text, "uid=", "secret"):
		r.method = "data_extracted"
	case anyContains(text, "reflect", "script"):
		r.method = "reflected"
	default:
		return
	}
	r.args["verification_method"] = r.method
}

// checkMethodAndProof requires a valid verification method and real proof for
// every finding except "info", which is advisory.
func (r *intake) checkMethodAndProof() *tools.Result {
	if r.actionable && r.method == "" {
		return rejected(fmt.Sprintf("❌ REJECTED: '%s' reported as %s but has NO verification_method — ⚠️ CRITICAL: You MUST re-call report_vulnerability IMMEDIATELY with 'verification_method' specified (one of: %s) and ALL other required parameters so this finding is saved to the dashboard. If it is not exploitable, downgrade severity to 'info'.",
			r.title, strings.ToUpper(r.severity), formatValidMethods()))
	}
	if r.method != "" && !validVerificationMethods[r.method] {
		return rejected(fmt.Sprintf("❌ REJECTED: Invalid verification_method '%s'. Must be one of: %s\n\nYou must EXPLOIT the vulnerability first, then report with the correct verification method.",
			r.method, formatValidMethods()))
	}
	if r.actionable && len(r.proof) < 20 {
		return rejected(fmt.Sprintf(`❌ REJECTED: '%s' reported as %s but has NO exploitation proof.

XALGORIX RULE: You MUST exploit the vulnerability BEFORE reporting it.

Required steps:
1. You found a potential %s → Good, but not enough to report.
2. Now EXPLOIT it safely — extract data, trigger the payload, confirm the behavior.
3. Paste the ACTUAL OUTPUT of exploitation into 'exploitation_proof'.
4. Then call report_vulnerability again with the proof.

If you cannot exploit it, downgrade severity to 'info' and report as informational.`,
			r.title, strings.ToUpper(r.severity), r.title))
	}
	return nil
}

// checkSSRFCallback checks where an SSRF callback came from, whatever method
// the caller names. Data read in the response needs no callback. It is about
// what the caller states: what verify_oob recorded has passed the same origin
// check. In a tool session that record settles it, because none of a session's
// requests can follow a redirect to the callback.
func (r *intake) checkSSRFCallback() string {
	description, token := r.args["description"], r.args["oob_token"]
	if (r.engineProofOnly && r.engineProven) ||
		!isSSRFClaim(r.title, description, r.args["cwe_id"]) ||
		!usesSSRFOOBEvidence(token, r.method, r.statedProof, description) {
		return ""
	}
	reason := validateSSRFOOBProof(token, r.statedProof)
	if reason == "" {
		// The callback server has the request of the target on record.
		r.engineProved = append(r.engineProved, "ssrf")
	}
	return reason
}

// reconcileCVSS drops CVSS impact the proof does not support and takes score
// and severity from the vector. A proven finding must not be lost because the
// agent over-claimed I:H/A:H or forgot to update the score with the vector.
func (r *intake) reconcileCVSS() {
	r.cvssFix = reconcileCVSS(r.args["cvss_vector"], r.args["cvss"], r.severity, r.title, r.proof)
	if !r.cvssFix.Valid {
		return
	}
	r.args["cvss_vector"] = r.cvssFix.Vector
	r.args["cvss"] = fmt.Sprintf("%.1f", r.cvssFix.Score)
	if r.cvssFix.Severity != r.severity {
		r.setSeverity(r.cvssFix.Severity)
		r.args["severity"] = r.severity
	}
}

// isXSS also looks at the title alone, because a description may go on about
// what the XSS leads to.
func (r *intake) isXSS() bool {
	return r.class == "xss" || reportVulnClass(r.title, "", r.args["cwe_id"]) == "xss"
}

// verify hands a finding that no engine check has proven to the independent
// verifier, which re-tests it from scratch. That goes for every severity but
// "info": a low-severity claim is still a claim. Only an explicit disproof
// rejects the finding. When the verifier could not reproduce it (out of time, an
// LLM error, or a class that needs state, timing or callbacks it lacks), the
// finding is kept for manual review. No lock is held here: this is slow.
func (r *intake) verify() *tools.Result {
	verifier := r.verifier
	if verifier == nil {
		verifier = getFindingVerifier(r.contextID)
	}
	if !r.actionable || r.engineProven || verifier == nil {
		return nil
	}
	r.verifierRan = true
	verdict := verifier(VerificationRequest{
		Title:              r.title,
		Severity:           r.severity,
		CWE:                strings.TrimSpace(r.args["cwe_id"]),
		VerificationMethod: r.method,
		CVSSVector:         strings.TrimSpace(r.args["cvss_vector"]),
		Target:             r.target,
		Endpoint:           r.endpoint,
		HTTPMethod:         r.args["method"],
		Description:        r.args["description"],
		Proof:              r.proof,
	})
	switch {
	case verdict.Confirmed:
		// Keep the evidence of the re-test, not only the verdict: it makes the
		// report auditable and the checks below can see what was demonstrated.
		if evidence := strings.TrimSpace(verdict.Evidence); evidence != "" && !strings.Contains(r.proof, evidence) {
			r.setProof(r.proof + "\nIndependent verifier evidence:\n" + evidence)
		}
		// A false RCE is especially costly, and a verifier may confirm SQL
		// evaluation, an outbound fetch or a plausible chain without running any
		// code. Without command output, an execution callback or a repeated
		// timing difference it stays a candidate.
		switch {
		case r.class == "rce" && !hasConcreteRCEExecutionProof(r.proof):
			r.confirmedWithoutRCE = true
		case r.isXSS() && callbackOnlyLookedUp("", "", verdict.Evidence):
			r.onlyLookedUp = true
		default:
			r.verifierConfirmed = true
		}
	case !verdict.Inconclusive:
		return &tools.Result{
			Output: fmt.Sprintf("❌ REJECTED by independent verifier: %s\n\n%s\n\nThe finding could NOT be independently reproduced. Re-test with a control/baseline and only report again if it genuinely holds. If it is by-design or unexploitable, drop it.",
				strings.TrimSpace(verdict.Reason), strings.TrimSpace(verdict.Evidence)),
			Metadata: map[string]any{"verifier_rejected": true},
		}
	}
	return nil
}

// oneLevelLower is the severity for a claim whose proof is weak.
var oneLevelLower = map[string]string{"critical": "high", "high": "medium", "medium": "low"}

// defaultCVSS is the score for a finding without one.
var defaultCVSS = map[string]float64{"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5}

// settleSeverity brings severity and CVSS in line with each other and with what
// this kind of finding can be.
func (r *intake) settleSeverity() {
	severityCap := func() string {
		capped, _ := capSeverity(r.claim())
		return capped
	}
	r.setSeverity(severityCap())

	if lower := oneLevelLower[r.severity]; lower != "" && r.originalSeverity == "" && !hasStrongEvidence(r.severity, r.proof, r.args["description"]) {
		r.setSeverity(lower)
	}

	// A given CVSS score is authoritative and overrides the steps above.
	_, _ = fmt.Sscanf(r.args["cvss"], "%f", &r.cvss)
	r.cvssVector = strings.TrimSpace(r.args["cvss_vector"])
	if r.cvss > 0 {
		r.setSeverity(severityFromCVSS(r.cvss))
	}

	// The caps per type are a ceiling, so they apply once more: the score could
	// have raised a capped severity again. A vector that claims more than this
	// kind of finding can be is dropped, so score and severity agree.
	if capped := severityCap(); capped != r.severity {
		r.setSeverity(capped)
		r.cvss = 0
		r.cvssVector = ""
	}
	if r.cvss == 0 {
		r.cvss = defaultCVSS[r.severity]
	}
}

// settleProof decides whether the finding's own proof shows a concrete outcome:
// command output, extracted rows, a callback that was fetched, or a check of the
// engine. This is the STRICT bar (HasConcreteImpact), not hasStrongEvidence.
func (r *intake) settleProof() {
	r.exploitProven = r.engineProven || HasConcreteImpact(r.proof)
	if r.class == "rce" {
		// The impact words are broad for other classes, but "RCE", localhost or
		// an outbound fetch do not prove that the attacker's code ran.
		r.exploitProven = hasConcreteRCEExecutionProof(r.proof)
	}
	if !r.engineProven && r.isXSS() && callbackOnlyLookedUp(r.statedMethod, r.args["oob_token"], r.proof) {
		// The impact words match the callback address itself, so a payload that
		// carries one would prove itself.
		r.exploitProven, r.onlyLookedUp = false, true
	}
	if r.engineProofOnly {
		r.exploitProven = r.engineProven && (r.class != "rce" || hasConcreteRCEExecutionProof(r.engineProof))
	}
}

// finding builds the record. It carries exactly one tag, which shows its
// confidence: reproduced by the verifier, proven by its own evidence, or still
// to be checked by a person. The first two count as verified.
func (r *intake) finding() Vulnerability {
	tag := TagManualReview
	switch {
	case r.verifierConfirmed:
		tag = TagVerified
	case r.exploitProven:
		tag = TagExploitProven
	}
	ensureCurlPoC(r.args, r.target, r.endpoint)
	return Vulnerability{
		Title:              r.title,
		Severity:           r.severity,
		OriginalSeverity:   r.originalSeverity,
		Description:        r.args["description"],
		Impact:             r.args["impact"],
		Target:             r.target,
		Endpoint:           r.endpoint,
		Method:             r.args["method"],
		CVE:                r.args["cve"],
		CWE:                strings.TrimSpace(r.args["cwe_id"]),
		OWASP:              strings.TrimSpace(r.args["owasp"]),
		CVSS:               r.cvss,
		CVSSVector:         r.cvssVector,
		TechnicalAnalysis:  r.args["technical_analysis"],
		PoCDescription:     r.args["poc_description"],
		PoCScript:          r.args["poc_script_code"],
		ExploitationProof:  r.proof,
		VerificationMethod: r.method,
		Verified:           r.verifierConfirmed || r.exploitProven,
		Tags:               []string{tag},
		Remediation:        r.args["remediation_steps"],
		Fix:                strings.TrimSpace(r.args["fix"]),
		Timestamp:          time.Now().Format(time.RFC3339),
	}
}

// save adds the finding, or replaces an unverified version of it, and links it
// to the scan ledger.
func (r *intake) save() tools.Result {
	vuln := r.finding()
	store := getStoreByID(r.contextID)
	store.mu.Lock()
	previous := append([]Vulnerability(nil), store.vulns...)
	upgraded, upgradeFrom := false, ""
	if idx := findUpgradeableVulnerabilityIndex(store.vulns, vuln); idx >= 0 {
		old := store.vulns[idx]
		upgraded, upgradeFrom = true, old.Title
		vuln.ID = old.ID
		vuln.Replaces = IdentityForFinding(old)
		vuln.InputEntry = identifyBug(old).entry
		store.vulns[idx] = vuln
	} else {
		if existing, msg, found := findDuplicateFinding(store.vulns, vuln, false); found {
			store.mu.Unlock()
			return *r.answerDuplicate(existing, msg, vuln)
		}
		vuln.ID = nextFindingIDLocked(store)
		store.vulns = append(store.vulns, vuln)
	}
	if err := store.persistLocked(); err != nil {
		store.vulns = previous
		store.mu.Unlock()
		return tools.Result{Error: "Finding could not be saved durably; preserve its evidence and retry after storage recovers."}
	}
	store.mu.Unlock()

	// A finding of a wildcard's sub-scan goes to the parent at once, so a panic
	// before the session ends does not lose it.
	promoteIfChildOfWildcard(r.contextID, vuln.ID)

	msg := fmt.Sprintf("✅ Vulnerability reported: [%s] %s (%s | CVSS %.1f) — Verified: %v", vuln.ID, vuln.Title, strings.ToUpper(vuln.Severity), vuln.CVSS, vuln.Verified)
	metadata := map[string]any{"vuln_id": vuln.ID, "verified": vuln.Verified}
	if upgraded {
		msg = fmt.Sprintf("✅ Vulnerability reported: upgraded with verified evidence: [%s] %s (%s | CVSS %.1f) — replaced unverified candidate %q", vuln.ID, vuln.Title, strings.ToUpper(vuln.Severity), vuln.CVSS, upgradeFrom)
		metadata["upgraded"] = true
	}
	// Mark the named hypothesis, and open ones on the same class and endpoint,
	// as reported, so the finish gate does not ask for work that is done.
	for _, note := range []string{
		linkFindingToLedger(r.contextID, vuln.ID, strings.TrimSpace(r.args["hypothesis_id"])),
		autoLinkFindingToLedgerHypotheses(r.contextID, vuln, r.class),
		r.confidenceNote(),
		r.severityNote(),
	} {
		if note != "" {
			msg += "\n" + note
		}
	}
	if r.cvssFix.Valid && r.cvssFix.Changed {
		msg += "\n" + r.cvssFix.Message()
		metadata["cvss_adjusted"] = true
		metadata["original_cvss"] = r.cvssFix.OriginalScore
		metadata["original_cvss_vector"] = r.cvssFix.OriginalVector
		metadata["cvss_vector"] = r.cvssFix.Vector
	}
	return tools.Result{Output: msg, Metadata: metadata}
}

// confidenceNote tells the agent how far the finding counts as proven.
func (r *intake) confidenceNote() string {
	var notes []string
	switch {
	case r.verifierConfirmed:
		notes = append(notes, "✅ Independently CONFIRMED by the verifier.")
	case r.exploitProven && r.verifierRan:
		notes = append(notes, "✅ RECORDED as EXPLOIT-PROVEN: the independent verifier could not re-confirm it within its budget, but your first-party proof shows a concrete exploitation outcome, so it stands as proven (NOT flagged for manual review). Do NOT re-report this — it is already saved.")
	case r.exploitProven && r.engineProven:
		notes = append(notes, "✅ RECORDED as EXPLOIT-PROVEN: a check of the engine recorded concrete proof. Do NOT re-report this — it is already saved.")
	case r.exploitProven:
		notes = append(notes, "✅ RECORDED as EXPLOIT-PROVEN: your proof shows a concrete exploitation outcome. Do NOT re-report this — it is already saved.")
	case r.onlyLookedUp && !r.engineProofOnly:
		notes = append(notes, "⚠️ RECORDED as UNVERIFIED (flagged for manual review): no HTTP request to the callback address is on record. A DNS lookup shows that something read the address, not that the script ran. Do NOT re-report this as it is — it is already saved. If the address is fetched later, confirm that with verify_oob, or confirm the XSS with verify_xss, and report it again with the hypothesis_id.")
	case r.confirmedWithoutRCE:
		notes = append(notes, "⚠️ RECORDED as UNVERIFIED (flagged for manual review): the verifier labeled the RCE candidate confirmed, but supplied no concrete code-execution evidence. SQL evaluation, an outbound staging fetch, reachability, or a hypothetical exploit chain is not RCE proof. Re-test the exact sink with command output, verify_oob, or verify_timing before treating it as RCE. Do NOT duplicate this saved candidate.")
	case r.verifierRan:
		notes = append(notes, "⚠️ RECORDED as UNVERIFIED (flagged for manual review): the independent verifier could not re-confirm it within its budget, and your proof does not yet show a concrete exploitation outcome, so the finding is preserved rather than dropped. Do NOT re-report this — it is already saved. If you can strengthen the proof (e.g. an OOB callback hit or extracted data), add it via add_note.")
	}
	if r.engineProofOnly && !r.exploitProven && r.actionable {
		notes = append(notes, "⚠️ RECORDED as UNVERIFIED (flagged for manual review): none of the checks here has proven it at this endpoint. It is saved, so do not report it again as it is. To verify it, run the matching verify_ tool or authz_matrix on that endpoint, then report it once more with the hypothesis_id that check returns. If you have done that, the result left room for doubt: leave the finding to the person's review.")
	}
	return strings.Join(notes, "\n")
}

func (r *intake) severityNote() string {
	if r.originalSeverity == "" {
		return ""
	}
	note := fmt.Sprintf("⚠️ SEVERITY ADJUSTED from %s → %s", strings.ToUpper(r.originalSeverity), strings.ToUpper(r.severity))
	if r.cvss > 0 {
		note += fmt.Sprintf(" (CVSS %.1f = %s per HackerOne standards)", r.cvss, strings.ToUpper(severityFromCVSS(r.cvss)))
	}
	return note
}
