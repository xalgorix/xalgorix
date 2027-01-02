// Package reporting provides vulnerability reporting tools with exploit-before-report validation.
package reporting

import (
	"fmt"
	"log"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	oobsrv "github.com/xalgord/xalgorix/v4/internal/oob"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

var cveIDRe = regexp.MustCompile(`(?i)\bCVE-[0-9]{4}-[0-9]{4,7}\b`)
var provedRequestRE = regexp.MustCompile(`(?im)^\s*(?:vulnerable path|exploit(?: request)?|probe(?: request)?)\s*:\s*(GET|POST|PUT|PATCH|DELETE|HEAD)\s+(\S+)`)
var standaloneSQLiRe = regexp.MustCompile(`(?:^|[^a-z0-9])sqli(?:$|[^a-z0-9])`)

// standaloneRCERe matches the "rce" acronym only as a whole word. A bare
// strings.Contains(lower, "rce") also fires inside "resource", "source",
// "commerce", "force", etc. — misclassifying e.g. "Cross-Origin Resource
// Sharing" as RCE, which breaks class-based dedup and the rce-boundary rule.
var standaloneRCERe = regexp.MustCompile(`(?:^|[^a-z0-9])rce(?:$|[^a-z0-9])`)

// rceWordRe matches "rce" on its own, by the same rule. codeExecutionAcronymRe
// is narrower: it leaves out names such as "/rce" and "pre-rce".
var rceWordRe = regexp.MustCompile(`(?:^|[^a-z])rces?(?:$|[^a-z])`)
var codeExecutionAcronymRe = regexp.MustCompile(`^rce| rce|[^a-z]rce\)`)
var unixIdentityOutputRe = regexp.MustCompile(`(?i)\buid=\d+\([^)]+\)(?:\s+gid=\d+\([^)]+\))?`)
var unixPasswdRootLineRe = regexp.MustCompile(`(?m)^root:[^:\r\n]*:0:0:`)
var whoamiOutputRe = regexp.MustCompile(`(?i)\bwhoami\s+(?:command\s+)?output\s*[:=]\s*(?:root|www-data|apache|nginx|nobody|system|nt authority\\(?:system|local service|network service))\b`)
var linuxUnameOutputRe = regexp.MustCompile(`(?im)^Linux\s+\S+\s+\d+\.\d+\.\S+[^\r\n]{0,180}\bGNU/Linux\b`)
var rceCanaryOutputRe = regexp.MustCompile(`(?i)\b(?:response(?:\s+body)?|command\s+output|returned)\b[^\r\n]{0,160}\b(?:xalgorix[-_ ]?(?:rce|cmd|canary)|rce[-_]?canary)[-_a-z0-9]{4,}\b`)

// Valid verification methods — the agent must specify one when reporting.
var validVerificationMethods = map[string]bool{
	"exploited":         true, // Full exploitation with proof
	"time_based":        true, // Time-based blind confirmation (SQLi, command injection)
	"data_extracted":    true, // Actual data was extracted
	"callback_received": true, // SSRF/XXE/RCE callback received
	"error_based":       true, // Error-based confirmation (SQL error, stack trace)
	"blind_confirmed":   true, // Blind vulnerability confirmed via side-channel
	"reflected":         true, // Payload reflected in response (XSS)
	"authenticated":     true, // Auth bypass / IDOR with evidence
	"manual_verified":   true, // Manually verified via browser / curl
}

// Minimum evidence keywords per severity — used for auto-downgrade heuristics.
var evidenceKeywords = map[string][]string{
	"critical": {"rce", "remote code", "shell", "reverse shell", "command execution", "dump", "database",
		"full access", "admin takeover", "account takeover", "full compromise", "root access",
		"aws key", "secret key", "private key", "all user", "mass data"},
	"high": {"sqli", "sql injection", "data extract", "xss", "cross-site", "ssrf", "idor",
		"auth bypass", "session hijack", "file inclusion", "pii", "credit card",
		"password hash", "api key", "access token", "privilege escalation"},
	"medium": {"reflected", "csrf", "redirect", "disclosure", "injection", "traversal",
		"internal ip", "internal path", "config", "source code", "debug", "stack trace"},
}

// Vulnerability represents a found vulnerability.
type Vulnerability struct {
	Replaces          *FindingIdentity `json:"replaces,omitempty"`
	ID                string           `json:"id"`
	Title             string           `json:"title"`
	Severity          string           `json:"severity"`
	OriginalSeverity  string           `json:"original_severity,omitempty"` // if auto-downgraded
	Description       string           `json:"description"`
	Impact            string           `json:"impact"`
	Target            string           `json:"target"`
	Endpoint          string           `json:"endpoint"`
	Method            string           `json:"method"`
	CVE               string           `json:"cve"`
	CWE               string           `json:"cwe_id,omitempty"` // e.g. "CWE-79"
	OWASP             string           `json:"owasp,omitempty"`  // e.g. "A03"
	CVSS              float64          `json:"cvss"`
	CVSSVector        string           `json:"cvss_vector,omitempty"` // CVSS 3.1 vector string
	TechnicalAnalysis string           `json:"technical_analysis"`
	PoCDescription    string           `json:"poc_description"`
	PoCScript         string           `json:"poc_script_code"`
	Remediation       string           `json:"remediation_steps"`
	// Fix is a CONCRETE remediation patch — ideally a minimal code/config diff
	// (e.g. parameterize a query, add an authz check, escape output). This is
	// what makes a report actionable/audit-ready, and mirrors the inline-patch
	// suggestion of leading platforms. Distinct from the prose Remediation.
	Fix                string `json:"fix,omitempty"`
	ExploitationProof  string `json:"exploitation_proof"`
	VerificationMethod string `json:"verification_method"`
	Verified           bool   `json:"verified"`
	// Tags are machine-readable labels surfaced in the UI and report. The
	// verification dimension is always present, one of three states:
	//   TagVerified      — the independent Verifier re-reproduced the finding.
	//   TagExploitProven — the Verifier didn't re-confirm (inconclusive/absent),
	//                      but the agent's OWN proof shows a concrete exploitation
	//                      outcome (command output, extracted data, OOB callback),
	//                      so it stands as proven — not a guess.
	//   TagManualReview  — no concrete proof yet; preserved (not dropped) but must
	//                      be human-confirmed before it's relied on.
	Tags      []string `json:"tags,omitempty"`
	Timestamp string   `json:"timestamp"`
	AgentName string   `json:"agent_name"`
	// InputEntry is where the input goes in, learned from a report dropped as a
	// duplicate when the title does not say it (see recordDuplicateInput).
	InputEntry string `json:"input_entry,omitempty"`
}

// Finding tags (verification dimension). Exactly one is attached to every
// finding so the UI/report can show its confidence at a glance.
const (
	TagVerified      = "verified"                  // independently reproduced by the Verifier
	TagExploitProven = "exploit-proven"            // concrete first-party exploitation proof (verifier inconclusive/absent)
	TagManualReview  = "needs-manual-verification" // no concrete proof yet — human-confirm before relying on it
)

// ── Independent finding verification ──
// A dedicated, distinct-purpose Verifier agent (injected by the agent package
// to avoid an import cycle) independently re-tests every actionable candidate
// finding (low severity and above; only 'info' is exempt) BEFORE it is
// persisted. This is the core of Xalgorix's "real validation, not just
// detection" guarantee: a finding that the verifier cannot independently
// reproduce is never presented as validated.

// VerificationRequest is the candidate finding handed to the verifier.
type VerificationRequest struct {
	Title              string
	Severity           string
	CWE                string
	VerificationMethod string
	CVSSVector         string
	Target             string
	Endpoint           string
	HTTPMethod         string
	Description        string
	Proof              string
}

// VerificationVerdict is the verifier's decision.
//   - Confirmed: independently reproduced → persist as Verified.
//   - Inconclusive: verifier could not reach a verdict (infra error / budget) →
//     persist but flagged Unverified so it is never claimed as validated.
//   - neither (explicit rejection): drop the finding.
type VerificationVerdict struct {
	Confirmed    bool
	Inconclusive bool
	Reason       string
	Evidence     string
}

// FindingVerifier independently re-tests a candidate and returns a verdict.
type FindingVerifier func(VerificationRequest) VerificationVerdict

var (
	// findingVerifiers is keyed by scan-context ID so concurrent scans never
	// cross-wire: scan A's reports are always verified by scan A's agent, not
	// whichever agent was constructed most recently.
	findingVerifiers  = make(map[string]FindingVerifier)
	findingVerifierMu sync.RWMutex
)

// SetFindingVerifier installs a legacy scan-context verifier for callers that
// use Register. Production agents use RegisterWithVerifier so each parallel
// registry owns its callback. Passing nil clears the compatibility entry.
func SetFindingVerifier(contextID string, v FindingVerifier) {
	findingVerifierMu.Lock()
	defer findingVerifierMu.Unlock()
	if v == nil {
		delete(findingVerifiers, contextID)
		return
	}
	findingVerifiers[contextID] = v
}

func getFindingVerifier(contextID string) FindingVerifier {
	findingVerifierMu.RLock()
	defer findingVerifierMu.RUnlock()
	return findingVerifiers[contextID]
}

// ── Per-instance vulnerability stores ──
// Each scan context gets its own vulnerability list.
// The global functions delegate to the active scan context's store.
var (
	stores   = make(map[string]*vulnStore) // scanContextID → store
	storesMu sync.RWMutex
)

// ── Child → parent context mapping ──
// Decouples the reporting package from web/server.go. The web layer calls
// SetParentContext at session start so PromoteToParent / promoteIfChildOfWildcard
// can resolve the parent without importing or knowing about scanSession.
//
// CleanupContext removes both the vuln store AND the child→parent entry,
// so the map does not leak entries across scan lifecycles.
var parentMap = struct {
	sync.RWMutex
	m map[string]string
}{m: make(map[string]string)}

// SetParentContext declares that vulns reported into childCtxID should also
// be promoted into parentCtxID via PromoteToParent. Idempotent: calling twice
// with the same arguments is a no-op. Passing an empty parentCtxID clears
// any prior mapping.
func SetParentContext(childCtxID, parentCtxID string) {
	if childCtxID == "" {
		return
	}
	parentMap.Lock()
	defer parentMap.Unlock()
	if parentCtxID == "" {
		delete(parentMap.m, childCtxID)
		return
	}
	parentMap.m[childCtxID] = parentCtxID
}

// GetParentContext returns the parent context ID registered for childCtxID,
// or the empty string if none is set.
func GetParentContext(childCtxID string) string {
	parentMap.RLock()
	defer parentMap.RUnlock()
	return parentMap.m[childCtxID]
}

// vulnStore is a per-instance vulnerability list.
type vulnStore struct {
	mu           sync.RWMutex
	vulns        []Vulnerability
	nextSequence int
	persistPath  string
	scanID       string
}

// getStoreByID returns the vulnerability store for a specific context ID.
// Creates a new store if one doesn't exist.
func getStoreByID(id string) *vulnStore {
	storesMu.RLock()
	s, ok := stores[id]
	storesMu.RUnlock()
	if ok {
		return s
	}

	// Create store for this context
	storesMu.Lock()
	defer storesMu.Unlock()
	if s, ok := stores[id]; ok {
		return s // double-check after write lock
	}
	s = &vulnStore{}
	stores[id] = s
	return s
}

// getStore returns the vulnerability store for the default scan context.
// Used by backward-compatible global functions (CLI mode).
func getStore() *vulnStore {
	return getStoreByID(scanctx.Default().ID)
}

// Register adds reporting tools without an agent-local verifier. It is kept for
// CLI/tests and falls back to the legacy scan-context verifier lookup.
func Register(r *tools.Registry) {
	RegisterWithVerifier(r, nil)
}

// RegisterWithVerifier binds an independent verifier to this exact registry.
// This is required for multi-agent scans: each hunter blocks on and uses its
// own LLM client while validating a report, so parallel agents never borrow a
// busy sibling's verifier or overwrite a process-global callback.
func RegisterWithVerifier(r *tools.Registry, verifier FindingVerifier) {
	register(r, func(args map[string]string) (tools.Result, error) {
		return reportVulnForRegistryWithVerifier(r, verifier, args)
	})
}

// RegisterEngineProof adds reporting tools for a caller outside the engine,
// such as a person's own assistant. No verifier re-tests what it reports, so
// what it writes as proof is only its claim: a finding is verified when an
// engine check recorded the evidence, and flagged for manual review otherwise.
func RegisterEngineProof(r *tools.Registry) {
	register(r, func(args map[string]string) (tools.Result, error) {
		return reportVulnerability(r.GetScanContextID(), nil, true, args)
	})
}

func register(r *tools.Registry, report func(args map[string]string) (tools.Result, error)) {
	r.Register(&tools.Tool{
		Name: "report_vulnerability",
		Description: `Report a VERIFIED, EXPLOITABLE vulnerability with proof. CRITICAL RULES:
1. You MUST have already EXPLOITED this vulnerability before calling this tool.
2. You MUST provide exploitation_proof showing concrete evidence (extracted data, reflected payload, command output, callback, timing proof). Every quoted request/response must be the exact literal text returned by the tool — NEVER invent, alter, or embellish response bodies.
3. Reports without exploitation proof for severity >= medium will be REJECTED — exploit first, then report.
3b. MANDATORY CONTROL/BASELINE TEST for any "bypass", "desync", or "differential" claim: before reporting, prove the behavior does NOT already happen WITHOUT your exploit. Run the baseline and put BOTH results in exploitation_proof. Examples: a Host-header/deployment "bypass" → hit production directly with no Host trick; if the response is identical it is PUBLIC, not a bypass. Request smuggling → resend the two requests with NO CL/TE headers; two responses then = pipelining, not desync. OAuth "state CSRF" → the authorize endpoint echoing state=test is by design (state is client-validated); complete the callback. If baseline == exploit-result, it is a FALSE POSITIVE — do not report.
4. Do NOT report missing headers, version disclosure, or scanner-only findings as vulnerabilities — those are INFO at best.
5. Duplicate checks are scoped to the current scan run only. If the same issue was found in a previous scan and is still exploitable now, report it again for this scan.
6. SEVERITY MUST MATCH CVSS SCORE per HackerOne standards:
   - Critical (9.0-10.0): RCE, full DB dump, mass account takeover, admin access
   - High (7.0-8.9): SQLi with data extraction, stored XSS with session hijack, SSRF to internal services, auth bypass, IDOR exposing PII
   - Medium (4.0-6.9): Reflected XSS, CSRF on non-critical actions, open redirect, info disclosure of internal data
   - Low (0.1-3.9): Clickjacking, missing cookie flags, CORS without credential theft, path disclosure
   - None/Info (0.0): Missing headers, version disclosure, self-XSS, DNS config issues`,
		Parameters: []tools.Parameter{
			{Name: "title", Description: "Vulnerability title", Required: true},
			{Name: "severity", Description: "Severity per HackerOne CVSS ranges: critical (CVSS 9.0-10.0), high (7.0-8.9), medium (4.0-6.9), low (0.1-3.9), info (0.0). Must match your CVSS score. If omitted it is derived from cvss (or defaults to medium) so a real finding is never lost — but always set it explicitly.", Required: false},
			{Name: "description", Description: "Detailed description of the vulnerability. Strongly recommended; if omitted it is synthesized from the title and proof so a real finding is never lost to a missing field.", Required: false},
			{Name: "exploitation_proof", Description: "REQUIRED for medium+. Concrete evidence of exploitation: extracted data, reflected payload text, command output, timing measurement, callback confirmation. Paste actual output here.", Required: false},
			{Name: "verification_method", Description: "How you verified: exploited, time_based, data_extracted, callback_received, error_based, blind_confirmed, reflected, authenticated, manual_verified", Required: false},
			{Name: "oob_token", Description: "For callback-confirmed SSRF: the exact token returned by oob_callback generate. Required so the backend can reject scanner-origin and DNS-only interactions.", Required: false},
			{Name: "impact", Description: "Real-world impact assessment", Required: false},
			{Name: "target", Description: "Target URL/host", Required: false},
			{Name: "endpoint", Description: "Affected endpoint", Required: false},
			{Name: "method", Description: "HTTP method", Required: false},
			{Name: "cve", Description: "CVE identifier if known", Required: false},
			{Name: "cvss", Description: "CVSS 3.1 base score (0.0-10.0). MUST match severity: critical=9.0-10.0, high=7.0-8.9, medium=4.0-6.9, low=0.1-3.9, info=0.0. If omitted, a default is derived from severity.", Required: false},
			{Name: "cvss_vector", Description: "CVSS 3.1 vector string, e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H. Components: AV(Attack Vector):N/A/L/P, AC(Attack Complexity):L/H, PR(Privileges Required):N/L/H, UI(User Interaction):N/R, S(Scope):U/C, C(Confidentiality):N/L/H, I(Integrity):N/L/H, A(Availability):N/L/H", Required: false},
			{Name: "technical_analysis", Description: "Technical details of the vulnerability", Required: false},
			{Name: "poc_description", Description: "Step-by-step PoC description", Required: false},
			{Name: "poc_script_code", Description: "Reproducible PoC code (curl, python, etc.)", Required: false},
			{Name: "remediation_steps", Description: "Remediation recommendations", Required: false},
			{Name: "fix", Description: "CONCRETE fix — ideally a minimal code/config patch or diff the developer can apply directly (e.g. replace string-concatenated SQL with a parameterized query, add the missing authorization check, HTML-escape the output). Include the file/function when known from source. This is what makes the report actionable.", Required: false},
			{Name: "cwe_id", Description: "CWE identifier if known, e.g. CWE-79 for XSS, CWE-89 for SQLi, CWE-78 for command injection", Required: false},
			{Name: "owasp", Description: "OWASP Top 10 (2021) category if known, e.g. A03 for Injection, A01 for Broken Access Control", Required: false},
			{Name: "hypothesis_id", Description: "Ledger hypothesis id this finding proves (e.g. H-3 from record_hypothesis / authz_matrix / verify_xss / verify_oob). Always pass it when reporting ledger work. A new finding or a duplicate of an existing finding is linked to that hypothesis and marked proven, satisfying the finish gate without a separate add_hypothesis_evidence call.", Required: false},
		},
		Execute: report,
	})
}

func reportVulnForRegistryWithVerifier(reg *tools.Registry, verifier FindingVerifier, args map[string]string) (tools.Result, error) {
	return reportVulnWithContextIDAndVerifier(reg.GetScanContextID(), verifier, args)
}

func reportVulnWithContextIDAndVerifier(contextID string, verifier FindingVerifier, args map[string]string) (tools.Result, error) {
	return reportVulnerability(contextID, verifier, false, args)
}

// reportVulnerability saves a finding. engineProofOnly is for callers outside
// the engine (see RegisterEngineProof).
func reportVulnerability(contextID string, verifier FindingVerifier, engineProofOnly bool, args map[string]string) (tools.Result, error) {
	severity := strings.ToLower(strings.TrimSpace(args["severity"]))
	if severity == "" {
		// Salvage a missing severity (a common model omission) instead of
		// bouncing a proven finding: derive it from the CVSS score when given,
		// else default to medium. This never INFLATES severity, and the
		// severity/proof gates below still apply, so an unproven finding is
		// still rejected on its own merits.
		if cv, err := strconv.ParseFloat(strings.TrimSpace(args["cvss"]), 64); err == nil && cv > 0 {
			severity = severityFromCVSS(cv)
		} else {
			severity = "medium"
		}
		args["severity"] = severity
	}
	proof := strings.TrimSpace(args["exploitation_proof"])
	method := strings.ToLower(strings.TrimSpace(args["verification_method"]))
	title := strings.TrimSpace(args["title"])
	target := strings.TrimSpace(args["target"])
	endpoint := strings.TrimSpace(args["endpoint"])
	if target == "" {
		if sc := scanctx.Get(contextID); sc != nil {
			if targets := sc.Targets(); len(targets) == 1 {
				target = targets[0]
				args["target"] = target
			}
		}
	}
	// Some models put the exact successful request into exploitation_proof but
	// omit the structured endpoint/method. Recover those fields only from an
	// explicitly labeled exploit/probe request on the declared target. This
	// preserves provenance for triage and prevents a proven finding from
	// disappearing in endpoint-based benchmarks.
	if endpoint == "" && proof != "" {
		if inferredEndpoint, inferredMethod := endpointFromProvedRequest(proof, target); inferredEndpoint != "" {
			endpoint = inferredEndpoint
			args["endpoint"] = endpoint
			if strings.TrimSpace(args["method"]) == "" {
				args["method"] = inferredMethod
			}
		}
	}

	// ── Salvage a missing description ──
	// `description` is no longer a hard-required registry field: models (esp.
	// smaller ones) routinely emit a complete report_vulnerability call with
	// title/severity/proof but drop the prose `description`, which previously
	// bounced the whole finding as "missing required parameter" and LOST a real,
	// proven vulnerability. Synthesize one from the strongest available field so
	// the finding survives; a model-supplied description is always preferred.
	if strings.TrimSpace(args["description"]) == "" {
		var synth []string
		if title != "" {
			synth = append(synth, title)
		}
		for _, k := range []string{"technical_analysis", "impact", "poc_description", "exploitation_proof"} {
			if v := strings.TrimSpace(args[k]); v != "" {
				synth = append(synth, v)
				break
			}
		}
		desc := strings.TrimSpace(strings.Join(synth, "\n\n"))
		if desc == "" {
			desc = title
		}
		args["description"] = desc
	}

	// ── Gate 0: Fast duplicate check before spending effort on report validation ──
	// This is repeated under the write lock just before append to close races.
	store := getStoreByID(contextID)
	store.mu.RLock()
	attempt := Vulnerability{
		Title: title, Description: args["description"], CVE: args["cve"], CWE: args["cwe_id"],
		Target: target, Endpoint: endpoint, Method: args["method"],
	}
	if existing, msg, ok := findDuplicateFinding(store.vulns, attempt, true); ok {
		store.mu.RUnlock()
		recordDuplicateInput(contextID, existing.ID, attempt)
		return duplicateResult(contextID, existing, msg, args["hypothesis_id"]), nil
	}
	store.mu.RUnlock()

	// ── Bridge: recover exact browser-confirmed XSS evidence before rejection ──
	// verify_xss records a fresh browser-execution nonce, the payload URL, and
	// the owning hypothesis in the scan ledger. Models sometimes make a sparse
	// report_vulnerability call and omit that evidence (or its endpoint/id). Fold
	// the engine-owned evidence in before Gate 0.5 so a genuine finding is not
	// rejected merely because the model failed to repeat data Xalgorix already
	// has. With no endpoint/id, recovery is deliberately limited to a single
	// unambiguous browser-XSS match in this scan.
	browserXSSProven := false
	authoritativeDeterministicProof := false
	if reportLooksLikeXSS(title, args["description"], args["cwe_id"]) {
		if match := findLedgerBrowserXSSProof(contextID, args["hypothesis_id"], target, endpoint); match.Proof != "" {
			browserXSSProven = true
			authoritativeDeterministicProof = true
			if !strings.Contains(proof, match.Proof) {
				proof = strings.TrimSpace(proof + "\n" + match.Proof)
				args["exploitation_proof"] = proof
			}
			if strings.TrimSpace(args["hypothesis_id"]) == "" {
				args["hypothesis_id"] = match.HypothesisID
			}
			if target == "" {
				if u, err := url.Parse(match.Request); err == nil &&
					(u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
					target = u.Scheme + "://" + u.Host
					args["target"] = target
				}
			}
			if endpoint == "" {
				if inferredEndpoint, inferredMethod := endpointFromProvedRequest(proof, target); inferredEndpoint != "" {
					endpoint = inferredEndpoint
					args["endpoint"] = endpoint
					if strings.TrimSpace(args["method"]) == "" {
						args["method"] = inferredMethod
					}
				}
			}
		}
	}

	// ── Gate 0.5: Reject fabricated / target-unreachable non-findings ──
	// The shape-based gates below only check that a proof is present and
	// well-formed, so two classes of NON-vulnerability slip through as
	// medium+/critical and even reach Telegram/Discord: (1) simulated /
	// placeholder / "workaround to satisfy the engine" findings the agent
	// invents to complete a task, and (2) a target reported as unreachable
	// (host down / unresolvable) dressed up as a vuln. Reject both here,
	// before auto-inference or the expensive verifier run, so the evidence
	// operators receive always reflects a real, reproducible finding.
	if rejection := checkFabricatedFinding(title, endpoint, args["description"], proof, severity); rejection != "" {
		log.Printf("[reporting] fabricated/unreachable gate rejected finding: severity=%s title=%q", severity, title)
		return tools.Result{Output: rejection, Metadata: map[string]any{"report_outcome": "validation_rejected"}}, nil
	}

	// ── Bridge: fold a deterministic verify_* confirmation from the ledger ──
	// The verify_sqli / verify_ssti / verify_xxe / verify_csrf / verify_xss /
	// verify_timing tools
	// record exploit-proven evidence on a baseline-vs-probe differential (only on
	// a positive confirmation). When such a confirmation exists for this
	// finding's class, fold it into the proof and treat the finding as
	// exploit-proven below. Without this, a deterministically confirmed bug is
	// wrongly flagged "needs manual verification" whenever the slower LLM
	// re-verifier cannot independently reproduce it (routinely the case for CSRF
	// and SSTI) — undercutting the very confirmers that produced the proof. A
	// positive DISPROOF from the independent verifier still drops the finding
	// earlier, so this only rescues the inconclusive/absent-verifier case.
	verifierProven := browserXSSProven
	engineProof := "" // what an engine check recorded, without the caller's text
	statedProof := proof
	cls := reportVulnClass(title, args["description"], args["cwe_id"])
	if cls != "" {
		vp := ""
		if cls == "lfi" {
			// A path-traversal confirmation must belong to this exact candidate
			// route. A class-only match could attach one file leak to a different
			// plugin or endpoint and turn an unproven report into a false positive.
			match := findLedgerPathTraversalProof(contextID, args["hypothesis_id"], target, endpoint)
			vp = match.Proof
			if vp != "" {
				if strings.TrimSpace(args["hypothesis_id"]) == "" {
					args["hypothesis_id"] = match.HypothesisID
				}
				if target == "" {
					if u, err := url.Parse(match.Request); err == nil &&
						(u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
						target = u.Scheme + "://" + u.Host
						args["target"] = target
					}
				}
				if endpoint == "" {
					if inferredEndpoint, inferredMethod := endpointFromProvedRequest(vp, target); inferredEndpoint != "" {
						endpoint = inferredEndpoint
						args["endpoint"] = endpoint
						if strings.TrimSpace(args["method"]) == "" {
							args["method"] = inferredMethod
						}
					}
				}
			}
		} else if cls != "xss" && (!engineProofOnly || strings.TrimSpace(args["hypothesis_id"]) != "" || endpoint != "") {
			// Browser XSS evidence was already matched to this exact route above.
			// Bind other verifier evidence to an explicit hypothesis or route when
			// available so proof from one injection point cannot validate another.
			vp = ledgerVerifierProof(contextID, cls, args["hypothesis_id"], target, endpoint)
		} else if cls == "xss" && !browserXSSProven && (strings.TrimSpace(args["hypothesis_id"]) != "" || endpoint != "") {
			// Blind XSS runs in someone else's browser, so verify_oob proves it.
			vp = ledgerBlindXSSProof(contextID, args["hypothesis_id"], target, endpoint)
		}
		if vp != "" {
			verifierProven = true
			engineProof = vp
			// Every ledger bridge above now binds to the explicit hypothesis and/or
			// exact reported route. Each deterministic verifier writes exploit
			// evidence only after its control-vs-probe acceptance rule succeeds, so
			// re-asking a weaker free-form verifier can only lose real findings.
			authoritativeDeterministicProof = true
			if !strings.Contains(strings.ToLower(proof), strings.ToLower(vp)) {
				proof = strings.TrimSpace(proof + "\n" + vp)
				args["exploitation_proof"] = proof
			}
		}
	}

	if proof == "" {
		for _, cand := range []string{args["description"], args["technical_analysis"], args["poc_description"]} {
			if c := strings.TrimSpace(cand); len(c) >= 20 && HasConcreteImpact(c) {
				proof, statedProof = c, c
				args["exploitation_proof"] = proof
				break
			}
		}
	}
	statedMethod := method
	if severity != "info" && method == "" {
		// Infer verification method from proof or title if evidence is present
		lp := strings.ToLower(proof + " " + title + " " + args["description"])
		switch {
		case cls == "lfi" && (verifierProven || strings.Contains(strings.ToLower(proof), "root:x:0:0")):
			method = "data_extracted"
			args["verification_method"] = method
		case cls == "xss" && strings.Contains(strings.ToLower(proof), "browser-confirmed xss"):
			// A nonce observed executing in a real browser is stronger than
			// reflection. Do not mislabel it as merely reflected because the
			// model also described the reflected payload in prose.
			method = "manual_verified"
			args["verification_method"] = method
		case verifierProven:
			// A positive engine-owned verify_* differential is already an
			// exploitation method. Do not reject a real confirmed finding merely
			// because the reporting model omitted this redundant enum field.
			method = "exploited"
			args["verification_method"] = method
		case strings.Contains(lp, "error") || strings.Contains(lp, "sqlstate") || strings.Contains(lp, "syntax"):
			method = "error_based"
			args["verification_method"] = method
		case strings.Contains(lp, "sleep") || strings.Contains(lp, "delay") || strings.Contains(lp, "time"):
			method = "time_based"
			args["verification_method"] = method
		case strings.Contains(lp, "callback") || strings.Contains(lp, "oob") || strings.Contains(lp, "dns"):
			method = "callback_received"
			args["verification_method"] = method
		case strings.Contains(lp, "uid=") || strings.Contains(lp, "secret"):
			method = "data_extracted"
			args["verification_method"] = method
		case strings.Contains(lp, "reflect") || strings.Contains(lp, "script"):
			method = "reflected"
			args["verification_method"] = method
		}
	}

	// ── Gate 1: Validate verification method ──
	// verification_method is no longer a registry-required param (so the registry
	// doesn't batch-reject before this richer, severity-aware gate runs). A real
	// (non-info) finding must still declare HOW it was verified; info findings are
	// advisory and may omit it. Any method that IS provided must be valid.
	if severity != "info" && method == "" {
		return tools.Result{
			Output: fmt.Sprintf("❌ REJECTED: '%s' reported as %s but has NO verification_method — ⚠️ CRITICAL: You MUST re-call report_vulnerability IMMEDIATELY with 'verification_method' specified (one of: %s) and ALL other required parameters so this finding is saved to the dashboard. If it is not exploitable, downgrade severity to 'info'.",
				title, strings.ToUpper(severity), formatValidMethods()),
			Metadata: map[string]any{"report_outcome": "validation_rejected"},
		}, nil
	}
	if method != "" && !validVerificationMethods[method] {
		return tools.Result{
			Output: fmt.Sprintf("❌ REJECTED: Invalid verification_method '%s'. Must be one of: %s\n\nYou must EXPLOIT the vulnerability first, then report with the correct verification method.",
				method, formatValidMethods()),
			Metadata: map[string]any{"report_outcome": "validation_rejected"},
		}, nil
	}

	// ── Gate 2: Require exploitation proof for every real vulnerability ──
	// MAPTA principle: mandatory proof-of-concept for ALL findings. Only 'info'
	// (advisory, non-exploitable) is exempt from the proof + verifier pipeline.
	isHighSeverity := severity == "critical" || severity == "high" || severity == "medium"
	requiresValidation := severity != "" && severity != "info"
	if requiresValidation && (proof == "" || len(proof) < 20) {
		return tools.Result{
			Output: fmt.Sprintf(`❌ REJECTED: '%s' reported as %s but has NO exploitation proof.

XALGORIX RULE: You MUST exploit the vulnerability BEFORE reporting it.

Required steps:
1. You found a potential %s → Good, but not enough to report.
2. Now EXPLOIT it safely — extract data, trigger the payload, confirm the behavior.
3. Paste the ACTUAL OUTPUT of exploitation into 'exploitation_proof'.
4. Then call report_vulnerability again with the proof.

If you cannot exploit it, downgrade severity to 'info' and report as informational.`,
				title, strings.ToUpper(severity), title),
			Metadata: map[string]any{"report_outcome": "validation_rejected"},
		}, nil
	}

	// ── Gate 2.5: SSRF callback provenance ──
	// Apply this regardless of the declared method whenever the claim uses OOB
	// evidence. In-band internal data extraction remains valid without OOB.
	// It is about what the caller states: what verify_oob recorded has passed
	// the same origin check. In a tool session that record settles it, because
	// none of a session's requests can follow a redirect to the callback.
	settled := engineProofOnly && verifierProven
	if !settled && isSSRFClaim(title, args["description"], args["cwe_id"]) &&
		usesSSRFOOBEvidence(args["oob_token"], method, statedProof, args["description"]) {
		if rejection := validateSSRFOOBProof(args["oob_token"], statedProof); rejection != "" {
			return tools.Result{Output: rejection, Metadata: map[string]any{"report_outcome": "validation_rejected"}}, nil
		}
	}

	// ── Gate 3: Check for common false positive patterns ──
	if rejection := checkFalsePositiveCWE(title, args["description"], args["cwe_id"], severity, proof); rejection != "" {
		// Audit trail: record what the false-positive gate dropped (and at what
		// severity) so the keyword/PII lists can be reviewed and tuned if a
		// legitimate finding is ever bounced.
		log.Printf("[reporting] false-positive gate rejected finding: severity=%s title=%q", severity, title)
		return tools.Result{Output: rejection, Metadata: map[string]any{"report_outcome": "validation_rejected"}}, nil
	}

	// ── Gate 3.25: Deterministic CVSS reconciliation ──
	// A proven finding must not be lost merely because the reporting agent
	// over-claimed I:H/A:H or forgot to update the numeric score after correcting
	// its vector. Normalize only unsupported impact metrics, then compute the
	// authoritative base score and severity directly from a valid CVSS v3 vector.
	// The original severity is retained for the audit/output trail below.
	claimSeverity := severity
	cvssFix := reconcileCVSS(args["cvss_vector"], args["cvss"], severity, title, proof)
	cvssOriginalSeverity := ""
	if cvssFix.Valid {
		args["cvss_vector"] = cvssFix.Vector
		args["cvss"] = fmt.Sprintf("%.1f", cvssFix.Score)
		if cvssFix.Severity != severity {
			cvssOriginalSeverity = severity
			severity = cvssFix.Severity
			args["severity"] = severity
		}
		isHighSeverity = severity == "critical" || severity == "high" || severity == "medium"
	}

	// ── Gate 3.5: Claim consistency — does the evidence actually support the
	// claimed CWE / verification_method / CVSS impact? This is a SEMANTIC check
	// (relational) rather than a keyword blocklist, so it generalizes across the
	// many shapes of "mislabeled / inflated" findings. Use the pre-reconciliation
	// severity so an inflated vector cannot evade the remaining semantic checks
	// merely because normalization reduced its final score to informational.
	if rejection := checkClaimConsistency(title, args["cwe_id"], method, args["cvss_vector"], claimSeverity, args["description"], proof); rejection != "" {
		return tools.Result{Output: rejection, Metadata: map[string]any{"report_outcome": "validation_rejected"}}, nil
	}

	// ── Gate 4: Smart Deduplication — same vuln type on same endpoint = duplicate ──
	store = getStoreByID(contextID)
	store.mu.RLock()
	attempt = Vulnerability{
		Title: title, Description: args["description"], CVE: args["cve"], CWE: args["cwe_id"],
		Target: target, Endpoint: endpoint, Method: args["method"],
	}
	if existing, msg, ok := findDuplicateFinding(store.vulns, attempt, true); ok {
		store.mu.RUnlock()
		recordDuplicateInput(contextID, existing.ID, attempt)
		return duplicateResult(contextID, existing, msg, args["hypothesis_id"]), nil
	}
	store.mu.RUnlock()

	// ── Gate 4.5: Independent verification for unconfirmed actionable findings ──
	// Hand candidates without authoritative deterministic evidence to the
	// dedicated Verifier agent, which re-tests them from scratch. A fresh browser
	// execution nonce or exact-route file read was already independently proven
	// by an engine-owned verifier; asking a weaker LLM verifier to reinterpret
	// that evidence can only introduce false negatives (for example, treating DOM
	// execution as a server-reflection test). No lock is held here: verification
	// is slow (LLM + re-testing).
	verifierConfirmed := false
	verifierInconclusiveKept := false // inconclusive verdict but proof preserved → flagged for manual review
	verifierConfirmationInsufficient := false
	verifierRan := false
	// An XSS whose callback address was only looked up. The class comes from the
	// title as well, because a description may go on about what XSS leads to.
	isXSS := cls == "xss" || reportVulnClass(title, "", args["cwe_id"]) == "xss"
	xssOnlyLookedUp := false
	// The independent Verifier runs for EVERY actionable finding — critical,
	// high, medium AND low. A low-severity claim is still a claim, and "real
	// validation, not just detection" has to hold across the board, so low
	// findings are re-tested too rather than reported on the agent's say-so.
	// Only 'info' (advisory, non-exploitable) is exempt — requiresValidation is
	// false for it — matching the Gate 2 proof requirement.
	if requiresValidation && !authoritativeDeterministicProof {
		vf := verifier
		if vf == nil {
			vf = getFindingVerifier(contextID)
		}
		if vf != nil {
			verifierRan = true
			verdict := vf(VerificationRequest{
				Title:              title,
				Severity:           severity,
				CWE:                strings.TrimSpace(args["cwe_id"]),
				VerificationMethod: method,
				CVSSVector:         strings.TrimSpace(args["cvss_vector"]),
				Target:             target,
				Endpoint:           endpoint,
				HTTPMethod:         args["method"],
				Description:        args["description"],
				Proof:              proof,
			})
			switch {
			case verdict.Confirmed:
				// Persist the verifier's concrete re-test evidence, not merely its
				// boolean verdict. Besides making the report auditable, this lets
				// class-specific proof gates inspect what the independent run really
				// demonstrated instead of trusting a free-form "confirmed" label.
				if evidence := strings.TrimSpace(verdict.Evidence); evidence != "" {
					if !strings.Contains(proof, evidence) {
						proof = strings.TrimSpace(proof + "\nIndependent verifier evidence:\n" + evidence)
						args["exploitation_proof"] = proof
					}
				}
				// RCE/CMDi/code-injection is an especially costly false positive.
				// A verifier may confirm SQL evaluation, an outbound staging fetch,
				// or a plausible exploit chain without ever executing code. Treat
				// that as an important candidate, but not as verified RCE, until the
				// evidence includes command output, an authoritative target-side OOB
				// execution callback, or a repeated controlled timing differential.
				if cls == "rce" && !hasConcreteRCEExecutionProof(proof) {
					verifierInconclusiveKept = true
					verifierConfirmationInsufficient = true
				} else if isXSS && callbackOnlyLookedUp("", "", verdict.Evidence) {
					verifierInconclusiveKept = true
					xssOnlyLookedUp = true
				} else {
					verifierConfirmed = true
				}
			case verdict.Inconclusive:
				// The verifier did NOT disprove the finding — it simply could not
				// independently reproduce it (it ran out of turn/time budget, hit an
				// LLM error, or the class needs state/timing/OOB it lacks). Dropping
				// here loses REAL bugs (e.g. an RCE whose own proof shows
				// `uid=0(root)`) and buries findings the operator should review. So
				// the finding is ALWAYS preserved and explicitly flagged for manual
				// verification (TagManualReview) rather than discarded as a false
				// positive. Only an explicit "rejected" verdict (positive disproof)
				// drops a finding.
				verifierInconclusiveKept = true
				// fall through to persistence (Verified=false, tagged manual-review)
			default:
				return tools.Result{
					Output: fmt.Sprintf("❌ REJECTED by independent verifier: %s\n\n%s\n\nThe finding could NOT be independently reproduced. Re-test with a control/baseline and only report again if it genuinely holds. If it is by-design or unexploitable, drop it.",
						strings.TrimSpace(verdict.Reason), strings.TrimSpace(verdict.Evidence)),
					Metadata: map[string]any{"verifier_rejected": true},
				}, nil
			}
		}
	}

	// ── Gate 5: Severity classification — enforce max severity per vuln type ──
	originalSeverity := cvssOriginalSeverity
	if cappedSev, reason := classifySeverity(title, args["description"], severity, proof); cappedSev != severity {
		if originalSeverity == "" {
			originalSeverity = severity
		}
		severity = cappedSev
		_ = reason // will be included in output message below
	}

	// ── Auto-downgrade: weak proof for high severity ──
	// Drop by one severity level (not nuclear to "info") so CVSS enforcement
	// can still correct it. E.g. high → medium, critical → high.
	if originalSeverity == "" && isHighSeverity && !hasStrongEvidence(severity, proof, args["description"]) {
		originalSeverity = severity
		switch severity {
		case "critical":
			severity = "high"
		case "high":
			severity = "medium"
		case "medium":
			severity = "low"
		default:
			severity = "info"
		}
	}

	var cvss float64
	if c := args["cvss"]; c != "" {
		_, _ = fmt.Sscanf(c, "%f", &cvss)
	}
	cvssVector := strings.TrimSpace(args["cvss_vector"])

	// ── Gate 6: CVSS-to-Severity enforcement (HackerOne standard) ──
	// If CVSS was provided, ensure severity matches the HackerOne CVSS ranges.
	// CVSS is authoritative: Critical=9.0-10.0, High=7.0-8.9, Medium=4.0-6.9, Low=0.1-3.9, None=0.0
	// This gate overrides all prior adjustments — the CVSS score is the source of truth.
	if cvss > 0 {
		cvssSeverity := severityFromCVSS(cvss)
		if severityRank[severity] > severityRank[cvssSeverity] {
			// Severity label is higher than what CVSS justifies → downgrade
			if originalSeverity == "" {
				originalSeverity = severity
			}
			severity = cvssSeverity
		} else if severityRank[severity] < severityRank[cvssSeverity] {
			// Severity label is lower than CVSS justifies → upgrade to match
			if originalSeverity == "" {
				originalSeverity = severity
			}
			severity = cvssSeverity
		}
	}

	// ── Gate 6.5: per-type severity caps are a ceiling ──
	// Gate 6 lets a model-supplied CVSS raise the severity, which used to undo
	// the Gate 5 caps (a missing header or rate limit capped at low came back
	// as medium or high). Re-apply the caps last. A vector that claims more
	// than this class of finding can be is dropped, so the stored score and
	// severity agree; the default score for the capped severity is used.
	if cappedSev, _ := classifySeverity(title, args["description"], severity, proof); cappedSev != severity {
		if originalSeverity == "" {
			originalSeverity = severity
		}
		severity = cappedSev
		cvss = 0
		cvssVector = ""
	}

	// If no CVSS provided, auto-assign a default CVSS based on severity
	if cvss == 0 {
		switch severity {
		case "critical":
			cvss = 9.5
		case "high":
			cvss = 8.0
		case "medium":
			cvss = 5.5
		case "low":
			cvss = 2.5
		default:
			cvss = 0.0
		}
	}

	// Does the agent's OWN proof contain a concrete, unambiguous exploitation
	// outcome (command output like `uid=0(root)`, extracted DB rows, an OOB
	// callback hit)? This is the STRICT bar (HasConcreteImpact), not the looser
	// hasStrongEvidence — a stray Set-Cookie can't qualify. A deterministic
	// verify_* confirmation recorded in the ledger (verifierProven) is equally
	// concrete, independent proof, so it also qualifies.
	exploitProven := HasConcreteImpact(proof) || verifierProven
	if cls == "rce" {
		// Generic impact markers are intentionally broad for other classes, but
		// strings such as "RCE", localhost, or an outbound HTTP fetch do not prove
		// that attacker-controlled code actually ran. Keep RCE fail-closed.
		exploitProven = hasConcreteRCEExecutionProof(proof)
	}
	if isXSS && !verifierProven && callbackOnlyLookedUp(statedMethod, args["oob_token"], proof) {
		// The impact words above match the callback address itself, so a payload
		// that carries one would prove itself.
		exploitProven, xssOnlyLookedUp = false, true
	}
	if engineProofOnly {
		exploitProven = verifierProven && (cls != "rce" || hasConcreteRCEExecutionProof(engineProof))
	}

	// Verification tag: every finding carries exactly one, so the UI/report can
	// show its confidence at a glance.
	//   • Independent Verifier reproduced it            → TagVerified.
	//   • Verifier didn't re-confirm, but the finding's OWN proof shows a
	//     concrete exploitation outcome                 → TagExploitProven.
	//     (An RCE whose proof is `uid=0(root)` is proven — not a guess — so it
	//      must NOT be buried under "manual verification needed".)
	//   • Otherwise (no concrete proof yet)             → TagManualReview.
	tags := make([]string, 0, 1)
	switch {
	case verifierConfirmed:
		tags = append(tags, TagVerified)
	case exploitProven:
		tags = append(tags, TagExploitProven)
	default:
		tags = append(tags, TagManualReview)
	}

	// A finding is "validated" (Verified=true, so reports don't stamp it
	// "UNVERIFIED — manual review required") when the independent verifier
	// confirmed it OR its own proof demonstrates concrete exploitation.
	verifiedFlag := verifierConfirmed || exploitProven

	// Guarantee a replayable curl command in the PoC for any HTTP(S) finding
	// that doesn't already have one, built from the reported method + endpoint.
	ensureCurlPoC(args, target, endpoint)

	vuln := Vulnerability{
		Title:              title,
		Severity:           severity,
		OriginalSeverity:   originalSeverity,
		Description:        args["description"],
		Impact:             args["impact"],
		Target:             target,
		Endpoint:           endpoint,
		Method:             args["method"],
		CVE:                args["cve"],
		CWE:                strings.TrimSpace(args["cwe_id"]),
		OWASP:              strings.TrimSpace(args["owasp"]),
		CVSS:               cvss,
		CVSSVector:         cvssVector,
		TechnicalAnalysis:  args["technical_analysis"],
		PoCDescription:     args["poc_description"],
		PoCScript:          args["poc_script_code"],
		ExploitationProof:  proof,
		VerificationMethod: method,
		Verified:           verifiedFlag,
		Tags:               tags,
		Remediation:        args["remediation_steps"],
		Fix:                strings.TrimSpace(args["fix"]),
		Timestamp:          time.Now().Format(time.RFC3339),
	}

	store = getStoreByID(contextID) // re-resolve in case of race
	store.mu.Lock()
	upgraded := false
	previous := append([]Vulnerability(nil), store.vulns...)
	upgradeFrom := ""
	if idx := findUpgradeableVulnerabilityIndex(store.vulns, vuln); idx >= 0 {
		upgradeFrom = store.vulns[idx].Title
		vuln.ID = store.vulns[idx].ID
		vuln.Replaces = IdentityForFinding(store.vulns[idx])
		vuln.InputEntry = identifyBug(store.vulns[idx]).entry
		store.vulns[idx] = vuln
		upgraded = true
	} else {
		if existing, msg, ok := findDuplicateFinding(store.vulns, vuln, false); ok {
			store.mu.Unlock()
			recordDuplicateInput(contextID, existing.ID, vuln)
			return duplicateResult(contextID, existing, msg, args["hypothesis_id"]), nil
		}
		vuln.ID = nextFindingIDLocked(store)
		store.vulns = append(store.vulns, vuln)
	}
	if err := store.persistLocked(); err != nil {
		store.vulns = previous
		store.mu.Unlock()
		return tools.Result{Error: "Finding could not be saved durably; preserve its evidence and retry after storage recovers."}, nil
	}
	store.mu.Unlock()

	// Panic-safe persistence: if this context is a child of a wildcard parent,
	// promote the vuln into the parent immediately so an agent panic before
	// MergeVulnsToContext at session finalization does not lose it.
	promoteIfChildOfWildcard(contextID, vuln.ID)

	// Close the evidence loop: if the agent named the ledger hypothesis this
	// finding proves, link the finding to it and mark it proven, so the
	// precision finish-gate sees the proven work as reported without requiring
	// a separate add_hypothesis_evidence call. Best-effort; never blocks report.
	ledgerNote := linkFindingToLedger(contextID, vuln.ID, strings.TrimSpace(args["hypothesis_id"]))
	// Close the evidence loop even when the model forgot the hypothesis_id:
	// matching open hypotheses (class family + endpoint) become reported.
	if autoNote := autoLinkFindingToLedgerHypotheses(contextID, vuln, cls); autoNote != "" {
		if ledgerNote != "" {
			ledgerNote += "\n" + autoNote
		} else {
			ledgerNote = autoNote
		}
	}

	msg := fmt.Sprintf("✅ Vulnerability reported: [%s] %s (%s | CVSS %.1f) — Verified: %v", vuln.ID, vuln.Title, strings.ToUpper(vuln.Severity), vuln.CVSS, vuln.Verified)
	if upgraded {
		msg = fmt.Sprintf("✅ Vulnerability reported: upgraded with verified evidence: [%s] %s (%s | CVSS %.1f) — replaced unverified candidate %q", vuln.ID, vuln.Title, strings.ToUpper(vuln.Severity), vuln.CVSS, upgradeFrom)
	}
	if ledgerNote != "" {
		msg += "\n" + ledgerNote
	}
	if verifierConfirmed {
		msg += "\n✅ Independently CONFIRMED by the verifier."
	} else if exploitProven && !verifierRan && !verifierProven {
		msg += "\n✅ RECORDED as EXPLOIT-PROVEN: your proof shows a concrete exploitation outcome. Do NOT re-report this — it is already saved."
	} else if exploitProven && !verifierRan {
		msg += "\n✅ RECORDED as EXPLOIT-PROVEN: a check of the engine recorded concrete proof. Do NOT re-report this — it is already saved."
	} else if exploitProven {
		msg += "\n✅ RECORDED as EXPLOIT-PROVEN: the independent verifier could not re-confirm it within its budget, but your first-party proof shows a concrete exploitation outcome, so it stands as proven (NOT flagged for manual review). Do NOT re-report this — it is already saved."
	} else if xssOnlyLookedUp && !engineProofOnly {
		msg += "\n⚠️ RECORDED as UNVERIFIED (flagged for manual review): no HTTP request to the callback address is on record. A DNS lookup shows that something read the address, not that the script ran. Do NOT re-report this as it is — it is already saved. If the address is fetched later, confirm that with verify_oob, or confirm the XSS with verify_xss, and report it again with the hypothesis_id."
	} else if verifierConfirmationInsufficient {
		msg += "\n⚠️ RECORDED as UNVERIFIED (flagged for manual review): the verifier labeled the RCE candidate confirmed, but supplied no concrete code-execution evidence. SQL evaluation, an outbound staging fetch, reachability, or a hypothetical exploit chain is not RCE proof. Re-test the exact sink with command output, verify_oob, or verify_timing before treating it as RCE. Do NOT duplicate this saved candidate."
	} else if verifierInconclusiveKept {
		msg += "\n⚠️ RECORDED as UNVERIFIED (flagged for manual review): the independent verifier could not re-confirm it within its budget, and your proof does not yet show a concrete exploitation outcome, so the finding is preserved rather than dropped. Do NOT re-report this — it is already saved. If you can strengthen the proof (e.g. an OOB callback hit or extracted data), add it via add_note."
	}
	if engineProofOnly && !exploitProven && requiresValidation {
		msg += "\n⚠️ RECORDED as UNVERIFIED (flagged for manual review): none of the checks here has proven it at this endpoint. It is saved, so do not report it again as it is. To verify it, run the matching verify_ tool or authz_matrix on that endpoint, then report it once more with the hypothesis_id that check returns. If you have done that, the result left room for doubt: leave the finding to the person's review."
	}
	if originalSeverity != "" {
		if cvss > 0 {
			msg += fmt.Sprintf("\n⚠️ SEVERITY ADJUSTED from %s → %s (CVSS %.1f = %s per HackerOne standards)", strings.ToUpper(originalSeverity), strings.ToUpper(severity), cvss, strings.ToUpper(severityFromCVSS(cvss)))
		} else {
			msg += fmt.Sprintf("\n⚠️ SEVERITY ADJUSTED from %s → %s", strings.ToUpper(originalSeverity), strings.ToUpper(severity))
		}
	}
	if cvssFix.Valid && cvssFix.Changed {
		msg += "\n" + cvssFix.Message()
	}

	metadata := map[string]any{"vuln_id": vuln.ID, "verified": vuln.Verified}
	if upgraded {
		metadata["upgraded"] = true
	}
	if cvssFix.Valid && cvssFix.Changed {
		metadata["cvss_adjusted"] = true
		metadata["original_cvss"] = cvssFix.OriginalScore
		metadata["original_cvss_vector"] = cvssFix.OriginalVector
		metadata["cvss_vector"] = cvssFix.Vector
	}

	return tools.Result{
		Output:   msg,
		Metadata: metadata,
	}, nil
}

func endpointFromProvedRequest(proof, target string) (string, string) {
	match := provedRequestRE.FindStringSubmatch(proof)
	if len(match) != 3 {
		return "", ""
	}
	base, err := url.Parse(strings.TrimSpace(target))
	if err != nil || base.Host == "" || (base.Scheme != "http" && base.Scheme != "https") {
		return "", ""
	}
	raw := strings.TrimRight(match[2], ",;")
	request, err := url.Parse(raw)
	if err != nil || request.Fragment != "" {
		return "", ""
	}
	if request.IsAbs() {
		if (request.Scheme != "http" && request.Scheme != "https") ||
			!strings.EqualFold(request.Host, base.Host) {
			return "", ""
		}
		return raw, strings.ToUpper(match[1])
	}
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return "", ""
	}
	// Build textually: ResolveReference cleans literal ../ segments, precisely
	// the bytes needed to reproduce a path-traversal proof.
	return base.Scheme + "://" + base.Host + raw, strings.ToUpper(match[1])
}

// linkFindingToLedger links a persisted finding to the ledger hypothesis it
// proves (when the agent supplied its id) and marks that hypothesis proven.
// This closes the loop the precision finish-gate enforces. It is deterministic
// (the agent names the exact hypothesis id — no fuzzy matching) and best-effort:
// an empty or unknown id is a silent no-op so it can never fail a valid report.
func linkFindingToLedger(contextID, findingID, hypID string) string {
	hypID = strings.TrimSpace(hypID)
	if hypID == "" || contextID == "" {
		return ""
	}
	sc := scanctx.Get(contextID)
	if sc == nil || sc.Ledger == nil {
		return ""
	}
	if _, ok := sc.Ledger.Get(hypID); !ok {
		return "" // unknown id (mistyped/foreign) — do not fabricate a link
	}
	sc.Ledger.AddEvidence(hypID, scanctx.Evidence{
		Kind:      scanctx.EvidenceFindingRef,
		FindingID: findingID,
		Summary:   "Reported as finding " + findingID,
	})
	sc.Ledger.SetStatus(hypID, scanctx.HypothesisProven, "Reported as "+findingID)
	return fmt.Sprintf("🔗 Linked to ledger hypothesis %s (marked proven).", hypID)
}

// hypothesisClassesForReportClass maps a finding's report class to the
// ledger hypothesis classes that share its root cause.
var hypothesisClassesForReportClass = map[string][]string{
	"rce":  {"rce", "cmdi", "deserialization"},
	"sqli": {"sqli", "nosqli"},
	"ssti": {"ssti"},
	"xxe":  {"xxe"},
	"lfi":  {"path_traversal", "lfi", "file_disclosure"},
	"xss":  {"xss", "dom-xss", "blind-xss"},
	"csrf": {"csrf"},
	"ssrf": {"ssrf", "blind-ssrf"},
	"idor": {"idor", "privilege-escalation"},
}

// hypothesisHasFindingLink reports whether a hypothesis already carries a
// finding reference.
func hypothesisHasFindingLink(h scanctx.Hypothesis) bool {
	for _, ev := range h.Evidence {
		if ev.Kind == scanctx.EvidenceFindingRef || strings.TrimSpace(ev.FindingID) != "" {
			return true
		}
	}
	return false
}

// autoLinkFindingToLedgerHypotheses links open ledger hypotheses whose
// class family and endpoint surface match a just-reported finding: proven
// leads without a finding reference (and in-flight testing claims the
// finding settles) become reported, so the precision finish gate no longer
// strands them at exhaustion. Deliberately conservative: the class family
// must match AND the endpoint keys must agree (or the hypothesis carries no
// endpoint and is the single unambiguous family candidate).
func autoLinkFindingToLedgerHypotheses(contextID string, vuln Vulnerability, cls string) string {
	if contextID == "" {
		return ""
	}
	sc := scanctx.Get(contextID)
	if sc == nil || sc.Ledger == nil {
		return ""
	}
	family, ok := hypothesisClassesForReportClass[cls]
	if !ok || len(family) == 0 {
		return ""
	}
	findingKey := strings.ToLower(dedupEndpointKeyForTarget(vuln.Target, vuln.Endpoint))
	var linked []string
	var endpointless []scanctx.Hypothesis
	link := func(h scanctx.Hypothesis) {
		sc.Ledger.AddEvidence(h.ID, scanctx.Evidence{
			Kind:      scanctx.EvidenceFindingRef,
			FindingID: vuln.ID,
			Summary:   "Auto-linked to reported finding " + vuln.ID,
		})
		sc.Ledger.SetStatus(h.ID, scanctx.HypothesisProven, "Reported as "+vuln.ID)
		linked = append(linked, h.ID)
	}
	for _, h := range sc.Ledger.All() {
		if hypothesisHasFindingLink(h) {
			continue
		}
		if h.Status != scanctx.HypothesisProven && h.Status != scanctx.HypothesisTesting {
			continue
		}
		if !containsFold(family, h.VulnClass) {
			continue
		}
		hypEndpoint := strings.TrimSpace(h.Endpoint)
		if hypEndpoint == "" {
			endpointless = append(endpointless, h)
			continue
		}
		if findingKey != "" && strings.ToLower(dedupEndpointKeyForTarget(vuln.Target, hypEndpoint)) == findingKey {
			link(h)
		}
	}
	// A hypothesis without an endpoint is only linked when it is the single
	// unambiguous family candidate, mirroring the unambiguity rule of the
	// XSS evidence bridge.
	if len(endpointless) == 1 && len(linked) == 0 {
		link(endpointless[0])
	}
	if len(linked) == 0 {
		return ""
	}
	return fmt.Sprintf("🔗 Auto-linked ledger hypotheses %s to finding %s (proven).", strings.Join(linked, ", "), vuln.ID)
}

func containsFold(values []string, want string) bool {
	for _, v := range values {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}

func duplicateResult(contextID string, existing Vulnerability, msg, hypID string) tools.Result {
	ledgerNote := linkFindingToLedger(contextID, existing.ID, hypID)
	if autoNote := autoLinkFindingToLedgerHypotheses(contextID, existing, reportVulnClass(existing.Title, existing.Description, existing.CWE)); autoNote != "" {
		if ledgerNote != "" {
			ledgerNote += "\n" + autoNote
		} else {
			ledgerNote = autoNote
		}
	}
	if ledgerNote != "" {
		msg += "\n" + ledgerNote
	}
	return tools.Result{
		Output: msg,
		Metadata: map[string]any{
			"duplicate":        true,
			"existing_vuln_id": existing.ID,
			"ledger_linked":    ledgerNote != "",
		},
	}
}

// isTargetWideVulnClass reports whether a vuln class is a property of the whole
// target/server (one logical finding per target) rather than a per-endpoint
// bug. The same debug mode, missing security header, exposed server version,
// CORS policy, or clickjacking posture manifests on every path, so reporting it
// once per endpoint is a duplicate. Per-endpoint classes (sqli, xss, idor,
// ssrf, lfi, rce, ...) are deliberately excluded: different endpoints there are
// genuinely different instances and must stay separate.
func isTargetWideVulnClass(vulnType string) bool {
	switch vulnType {
	case "debug_disclosure", "missing_header", "version_disclosure", "cors", "clickjacking":
		return true
	default:
		return false
	}
}

// findDuplicateFinding looks for a stored finding that already covers the
// incoming one. With retryUnverified a new attempt may pass an existing
// unverified candidate: the reporting pipeline must re-run its verifier so
// stronger evidence can upgrade that candidate. The final locked check then
// either replaces it or deduplicates another weak attempt.
func findDuplicateFinding(existing []Vulnerability, incoming Vulnerability, retryUnverified bool) (Vulnerability, string, bool) {
	title, target, endpoint := incoming.Title, incoming.Target, incoming.Endpoint
	normalizedTitle := normalizeFindingText(title)
	// Routes use the templated key so object-ID variants of the same path
	// (/orders/1042 vs /orders/2087) are recognized as one finding. Absolute
	// same-origin endpoints are reduced to their path, so "/tokens" and
	// "https://example.com/tokens" cannot evade deduplication.
	bug := identifyBug(incoming)
	vulnType := bug.class
	traversalRoot := ""
	if vulnType == "lfi" {
		traversalRoot = traversalSinkKey(bug.route)
	}
	reportedCVEs := findingCVEs(title, incoming.Description, incoming.CVE)

	for _, vuln := range existing {
		if retryUnverified && !vuln.Verified {
			continue
		}
		existingTitle := normalizeFindingText(vuln.Title)
		existingBug := identifyBug(vuln)
		existingType := existingBug.class
		sameTarget := sameDedupTarget(bug.target, existingBug.target)
		sharesReportedCVE := sharesCVE(reportedCVEs, findingCVEs(vuln.Title, vuln.Description, vuln.CVE))
		// A CVE often describes a chain (for example, a token disclosure feeding
		// an RCE sink). Do not let a precursor/reporting-class mismatch suppress
		// the actual code-execution root cause merely because both cite the same
		// advisory. Same-class alternate proof paths still deduplicate normally.
		rceBoundary := (vulnType == "rce") != (existingType == "rce")
		if sameTarget && sharesReportedCVE && !rceBoundary {
			return vuln, fmt.Sprintf("⚠️ DUPLICATE: The same CVE is already reported on target '%s' as %s ('%s'). Skipping the alternate proof endpoint '%s'.", target, vuln.ID, vuln.Title, endpoint), true
		}

		// Exact finding match after trimming/case normalization. The route no
		// longer carries the method, so a method or entry point both reports
		// name must agree: one title can cover a read and a delete.
		if sameTarget && normalizedTitle != "" && normalizedTitle == existingTitle && bug.route == existingBug.route &&
			agree(bug.method, existingBug.method) && sameEntry(bug.entry, existingBug.entry) {
			return vuln, fmt.Sprintf("⚠️ DUPLICATE: '%s' at endpoint '%s' already reported as %s. Skipping.", title, endpoint, vuln.ID), true
		}

		// File-read findings often prove the same vulnerable handler with several
		// files (/etc/passwd, grafana.db, proc/self/environ). The impact evidence
		// differs, but the root cause is one traversal sink. Collapse reports when
		// both are LFI/path-traversal on the same pre-../ route while preserving
		// separate plugins/handlers and separate targets.
		if sameTarget && vulnType == "lfi" && existingType == "lfi" && traversalRoot != "" &&
			traversalRoot == traversalSinkKey(existingBug.route) {
			return vuln, fmt.Sprintf("⚠️ DUPLICATE: Path traversal on handler '%s' already reported as %s ('%s'). Skipping alternate leaked file '%s'.",
				traversalRoot, vuln.ID, vuln.Title, endpoint), true
		}

		// Same vulnerability class on the same normalized endpoint.
		if bug.sameBug(existingBug) {
			return vuln, fmt.Sprintf("⚠️ DUPLICATE: Same vulnerability type '%s' already reported on endpoint '%s' as %s ('%s'). Skipping.\nIf this is a different bug, name the parameter or header it goes in through in the title.",
				vulnType, endpoint, vuln.ID, vuln.Title), true
		}

		// Target-wide classes (debug/stack-trace disclosure, missing security
		// headers, version/tech disclosure, CORS policy, clickjacking) are a
		// property of the TARGET/server, not a per-endpoint bug: the same debug
		// mode, missing header, or CORS policy manifests on every path. Collapse
		// them to ONE finding per (target, class) regardless of endpoint — the
		// model otherwise reports the identical root cause once per path it hit
		// (observed: a single Laravel debug mode reported as 4 findings).
		if sameTarget && vulnType != "" && vulnType == existingType && isTargetWideVulnClass(vulnType) {
			return vuln, fmt.Sprintf("⚠️ DUPLICATE: '%s' is a target-wide issue already reported as %s ('%s'). It manifests on many endpoints but is ONE finding per target — do not re-report it per endpoint.",
				vulnType, vuln.ID, vuln.Title), true
		}

		// NOTE: we deliberately do NOT collapse same-class findings merely because
		// both lack a populated endpoint. Findings routinely carry the endpoint in
		// the TITLE while leaving the endpoint field empty (observed: two distinct
		// XXE sinks reported as "...POST /aide/doc/bnum" and "...POST /.env", both
		// with an empty endpoint field). An empty-endpoint type match is therefore
		// NOT evidence of the same instance, and merging on it would destroy a
		// genuinely distinct vulnerability. Per-endpoint instances must differ by a
		// real endpoint signal; only the target-wide classes above dedup endpoint-free.

		// Cross-type root-cause equivalence for code execution: prose in one
		// report can still reclassify its keyword-extracted type (observed in
		// production: the same eval() RCE stored twice — one report titled
		// "RCE", the other whose description mentioned SQL context and
		// extracted as sqli). When BOTH findings carry concrete
		// code-execution language on the same normalized endpoint of the same
		// target, they are the same root cause regardless of the label. A report
		// whose own title or CWE names another class only mentions execution as
		// context, so it is left alone.
		if bug.samePlace(existingBug) && mayBeCodeExecution(vulnType) && mayBeCodeExecution(existingType) &&
			codeExecutionSignal(title, incoming.Description) && codeExecutionSignal(vuln.Title, vuln.Description) {
			return vuln, fmt.Sprintf("⚠️ DUPLICATE: A code-execution finding is already reported on endpoint '%s' as %s ('%s'). Same root cause (arbitrary code/command execution on the same sink) — do not re-report; describe genuinely different sinks with a distinct endpoint.",
				endpoint, vuln.ID, vuln.Title), true
		}
	}

	return Vulnerability{}, "", false
}

// mayBeCodeExecution reports whether a finding of this class can be the same
// root cause as a code execution on the same address.
func mayBeCodeExecution(class string) bool {
	switch class {
	case "", "rce", "ssti", "deserialization":
		return true
	}
	return false
}

// codeExecutionSignal reports whether a finding's text carries concrete
// code/command-execution language (beyond generic impact inflation):
// eval()/exec()/system()/popen() primitives, command output idioms, or an
// explicit RCE/code-execution/class claim.
func codeExecutionSignal(title, description string) bool {
	lower := strings.ToLower(title + " " + description)
	for _, marker := range []string{
		"remote code execution", "code execution", "command injection",
		"os command", "eval(", "__import__", "system(", "popen(", "shell_exec",
		"exec(", "whoami", "commands as root", "arbitrary code",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	// Not "resource)" or "uuid=": two different findings on one endpoint would
	// be merged as the same code execution, and one of them lost.
	return codeExecutionAcronymRe.MatchString(lower) || containsProofWord(lower, []string{"uid="})
}

// findUpgradeableVulnerabilityIndex identifies an unverified candidate that a
// newly proven finding should replace in place. Matching is deliberately
// narrower than general CVE dedup: the vulnerability class must agree, and the
// reports must share either the exact normalized endpoint/title or a CVE. This
// preserves distinct steps in a multi-class exploit chain while preventing a
// weak first RCE attempt from permanently blocking its later verified proof.
func findUpgradeableVulnerabilityIndex(existing []Vulnerability, incoming Vulnerability) int {
	if !incoming.Verified {
		return -1
	}
	bug := identifyBug(incoming)
	incomingTitle := normalizeFindingText(incoming.Title)
	incomingCVEs := findingCVEs(incoming.Title, incoming.Description, incoming.CVE)
	for i, candidate := range existing {
		if candidate.Verified {
			continue
		}
		candidateBug := identifyBug(candidate)
		if bug.class == "" || bug.class != candidateBug.class || !sameDedupTarget(bug.target, candidateBug.target) {
			continue
		}
		// One title on two addresses, or for two methods, is two bugs: the
		// proven one must not replace the other.
		sameTitle := incomingTitle != "" && incomingTitle == normalizeFindingText(candidate.Title) &&
			agree(bug.route, candidateBug.route) && agree(bug.method, candidateBug.method) && sameEntry(bug.entry, candidateBug.entry)
		sameCVE := sharesCVE(incomingCVEs, findingCVEs(candidate.Title, candidate.Description, candidate.CVE))
		if bug.samePlace(candidateBug) || sameTitle || sameCVE {
			return i
		}
	}
	return -1
}

// traversalSinkKey reduces a concrete file-read proof endpoint to the handler
// prefix before its first traversal segment. It recognizes literal and common
// percent-encoded ../ spellings without decoding/cleaning the path (which would
// destroy the exploit bytes). An endpoint without a traversal marker returns
// empty and therefore never participates in this special dedup rule.
func traversalSinkKey(endpoint string) string {
	lower := strings.ToLower(strings.TrimSpace(endpoint))
	if lower == "" {
		return ""
	}
	markers := []string{"/../", "/..%2f", "/%2e%2e/", "/%2e%2e%2f", "/..%252f", "/%252e%252e%252f"}
	cut := -1
	for _, marker := range markers {
		if i := strings.Index(lower, marker); i >= 0 && (cut < 0 || i < cut) {
			cut = i
		}
	}
	if cut < 0 {
		return ""
	}
	return strings.TrimRight(lower[:cut], "/")
}

func findingCVEs(parts ...string) map[string]struct{} {
	ids := make(map[string]struct{})
	for _, match := range cveIDRe.FindAllString(strings.Join(parts, " "), -1) {
		ids[strings.ToUpper(match)] = struct{}{}
	}
	return ids
}

func sharesCVE(left, right map[string]struct{}) bool {
	for id := range left {
		if _, ok := right[id]; ok {
			return true
		}
	}
	return false
}

// isSSRFClaim reports whether a report claims SSRF itself. Reports of other
// bugs name SSRF too, as what the bug leads to. An XML parser that fetches the
// address of an external entity is XXE, for example, and is judged by the rules
// for XXE: the entity is in the request body, so there is no redirect that the
// scanner could have followed to its own callback.
//
// Only bugs whose own payload makes the server call out, as XXE, code
// execution, SQL injection and template injection do, or a browser, as XSS
// does, can be proven by a callback without being SSRF. The title has to name
// one of those; a CWE alone is easy to get wrong. A callback in the proof of
// any other bug, such as missing authorization on a fetch address, is a request
// the server made for the scanner: when the report says SSRF, the SSRF rule
// judges it.
func isSSRFClaim(title, description, cwe string) bool {
	title, cwe = strings.ToLower(title), strings.ToLower(cwe)
	if hasCWE(cwe, "918") || strings.Contains(cwe, "918") {
		return true
	}
	if reportVulnClass(title, "", cwe) == "xxe" {
		return mentionsSSRF(title) && !anyContains(title, "xxe", "xml")
	}
	switch reportVulnClass(title, "", "") {
	case "rce", "sqli", "ssti", "xss":
		return mentionsSSRF(title)
	}
	text := title + " " + stripSSRFDenials(strings.ToLower(description))
	return mentionsSSRF(text) || strings.Contains(text, "cwe-918")
}

// ssrfDenialRe matches a description saying the bug is not SSRF ("this is not
// an SSRF", "unrelated to the SSRF on /import"). "Not SSRF-protected" and "no
// SSRF protection" describe an SSRF, so a hyphen after the name, and "no",
// do not count.
var ssrfDenialRe = regexp.MustCompile(`\b(?:not to be confused with|unrelated to|separate from|different from|is not|isn't|not)\s+(?:an?\s+|the\s+)?(?:ssrf|server[- ]side request forgery)(?:$|[^\w-])`)

// ssrfProtectionWords follow "not SSRF" when the text says a fetcher lacks
// protection ("is not SSRF protected"), which describes an SSRF.
var ssrfProtectionWords = []string{"protected", "protection", "safe", "proof", "filter", "filtered", "filtering",
	"check", "checks", "checked", "guard", "guarded", "mitigation", "mitigated", "resistant", "hardened",
	"defense", "validation", "validated", "allowlist", "allowlisted"}

// stripSSRFDenials removes the parts of a lowercase description that deny
// SSRF, and keeps those that say a fetcher is not protected against it.
func stripSSRFDenials(lower string) string {
	var b strings.Builder
	last := 0
	for _, at := range ssrfDenialRe.FindAllStringIndex(lower, -1) {
		next := strings.TrimLeft(lower[at[1]:], " \t")
		word := next[:len(next)-len(strings.TrimLeftFunc(next, func(r rune) bool { return unicode.IsLetter(r) }))]
		if slices.Contains(ssrfProtectionWords, word) {
			continue
		}
		b.WriteString(lower[last:at[0]])
		b.WriteByte(' ')
		last = at[1]
	}
	b.WriteString(lower[last:])
	return b.String()
}

func usesSSRFOOBEvidence(token, method, proof, description string) bool {
	if strings.TrimSpace(token) != "" {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "callback_received", "blind_confirmed":
		return true
	}
	combined := strings.ToLower(proof + " " + description)
	return anyContains(combined,
		"callback received", "callback was received", "received callback",
		"callback observed", "observed callback", "http callback",
		"https callback", "oob interaction", "oast interaction",
		"out-of-band", "out of band", "interact.sh", "interactsh",
		// Not "collaborator" alone: a project collaborator is no callback.
		"burp collaborator", "burpcollaborator", "oastify", "collaborator interaction",
		"collaborator hit", "collaborator received", "collaborator server", "collaborator payload",
		"webhook.site", "requestbin",
		"canarytoken", "pingback", "http request received",
		"request received at", "xalgorix-oob-ok", "dns interaction",
		"dns query received")
}

// ranInBrowserRe matches a browser reporting that the script ran.
var ranInBrowserRe = regexp.MustCompile(`(?i)browser-confirmed xss|\bdialogs?\b[^\n]{0,20}\[\s*['"{]|\b(?:alert|confirm|prompt|dialog)\b[^\n]{0,40}\b(?:fired|popped|opened|captured)\b`)

// callbackLookupRe and callbackFetchRe match a report saying that a callback
// address was looked up, and that it was fetched. A fetch with a word like
// "no" in front (first group) did not happen.
var (
	callbackLookupRe = regexp.MustCompile(`(?im)\bdns[ -](?:only\b|(?:a |aaaa |txt )?(?:lookup|callback|interaction|quer(?:y|ie)|request|hit|resolution)s?\b)|^\s*\[\d+\] dns `)
	callbackFetchRe  = regexp.MustCompile(`(?im)(\b(?:no|0|zero|without|without an?)\s+(?:assessed\s+)?(?:non-scanner[ -])?)?(?:\bhttps?[ -](?:get |post )?(?:request|callback|interaction|hit|fetch)(?:e?s)?\b|\bnon-scanner[ -]http\b|^\s*\[\d+\] (?:get|post|head|options) )`)
)

// recordedCallbacks is a variable so that tests can stand in for the callback
// server.
var recordedCallbacks = oobsrv.RecordedFor

// callbackOnlyLookedUp reports whether an XSS report rests on a callback
// address that was looked up but never requested over HTTP. Mail filters, link
// checkers and browsers look up the names in text they only read, so a lookup
// does not show that the script ran. What the callback server recorded decides.
// Without a record, as after a restart, the report's own words do.
//
// A request from the scanner's own address counts as a fetch here: it may be
// the scanner's browser running the script.
func callbackOnlyLookedUp(statedMethod, token, proof string) bool {
	if statedMethod != "callback_received" && statedMethod != "blind_confirmed" && ranInBrowserRe.MatchString(proof) {
		return false
	}
	if hits := recordedCallbacks(proof + " " + token); len(hits) > 0 {
		return !slices.ContainsFunc(hits, func(h oobsrv.Interaction) bool {
			return strings.HasPrefix(strings.ToLower(h.Protocol), "http")
		})
	}
	for _, m := range callbackFetchRe.FindAllStringSubmatch(proof, -1) {
		if m[1] == "" {
			return false
		}
	}
	return callbackLookupRe.MatchString(proof)
}

func hasExplicitNoRedirectControl(proof string) bool {
	compact := strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "").Replace(strings.ToLower(proof))
	return anyContains(compact,
		"--max-redirs0", "--max-redirs=0",
		"allow_redirects=false", "follow_redirects=false",
		"max_redirects=0")
}

func isExactOOBToken(token string) bool {
	return token != "" && token == strings.TrimSpace(token) && !strings.ContainsAny(token, "/.: \t\r\n")
}

func validateSSRFOOBProof(token, proof string) string {
	if !isExactOOBToken(token) {
		return "❌ REJECTED (SSRF callback provenance): callback-based SSRF requires the exact bare oob_token returned by oob_callback generate. A URL, hostname, missing token, or free-form callback text is not accepted. Re-test with a fresh token and redirects disabled."
	}
	if !hasExplicitNoRedirectControl(proof) {
		return "❌ REJECTED (SSRF redirect control missing): exploitation_proof must include an explicit technical no-redirect control such as `curl --max-redirs 0`, `allow_redirects=False`, or `follow_redirects=False`. Vague prose about redirects is not sufficient."
	}

	hits := oobsrv.Poll(token)
	nonScannerHTTP := 0
	scannerOriginHTTP := 0
	originUnassessedHTTP := 0
	dnsOnly := 0
	for _, hit := range hits {
		protocol := strings.ToLower(strings.TrimSpace(hit.Protocol))
		switch protocol {
		case "dns":
			dnsOnly++
		case "http", "https":
			switch {
			case !hit.OriginAssessed:
				originUnassessedHTTP++
			case hit.ScannerOrigin:
				scannerOriginHTTP++
			default:
				nonScannerHTTP++
			}
		}
	}
	if nonScannerHTTP > 0 {
		return ""
	}
	if originUnassessedHTTP > 0 {
		return fmt.Sprintf("❌ REJECTED (SSRF origin calibration %s): %d HTTP callback(s) have unassessed origin, alongside %d scanner-origin HTTP and %d DNS-only interaction(s). Remote callbacks must fail closed until external scanner-origin calibration succeeds; poll and report again after calibration, or use returned internal-resource data.",
			oobsrv.ScannerOriginCalibrationState(), originUnassessedHTTP, scannerOriginHTTP, dnsOnly)
	}
	if scannerOriginHTTP > 0 {
		return fmt.Sprintf("❌ REJECTED (scanner-origin SSRF false positive): %d HTTP callback(s) came from Xalgorix's scanner origin; %d DNS-only interaction(s) were also observed. Neither proves that the target server performed SSRF.", scannerOriginHTTP, dnsOnly)
	}
	if dnsOnly > 0 {
		return fmt.Sprintf("❌ REJECTED (DNS-only SSRF evidence): %d DNS interaction(s) were observed, but DNS may originate from the scanner or a recursive resolver. Require an origin-assessed, non-scanner HTTP(S) interaction or returned internal-resource data.", dnsOnly)
	}
	return "❌ REJECTED (SSRF callback not attested): the exact oob_token has no origin-assessed, non-scanner HTTP(S) interaction. Re-test with a fresh token, explicit no-redirect controls, and an uninjected baseline."
}

// anyContains reports whether s contains any of the given substrings.
func anyContains(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

type parsedCVSSBaseVector struct {
	parts   []string
	metrics map[string]string
	index   map[string]int
}

var cvssBaseMetricValues = map[string]map[string]bool{
	"AV": {"N": true, "A": true, "L": true, "P": true},
	"AC": {"L": true, "H": true},
	"PR": {"N": true, "L": true, "H": true},
	"UI": {"N": true, "R": true},
	"S":  {"U": true, "C": true},
	"C":  {"N": true, "L": true, "H": true},
	"I":  {"N": true, "L": true, "H": true},
	"A":  {"N": true, "L": true, "H": true},
}

// parseCVSSBaseVector accepts a complete CVSS 3.0/3.1 base vector. Requiring
// exactly the eight base metrics keeps automatic rewriting fail-closed: a
// malformed or non-base vector continues through the existing validation path
// instead of being partially interpreted and silently changed.
func parseCVSSBaseVector(raw string) (parsedCVSSBaseVector, bool) {
	parts := strings.Split(strings.ToUpper(strings.TrimSpace(raw)), "/")
	if len(parts) != 9 || (parts[0] != "CVSS:3.0" && parts[0] != "CVSS:3.1") {
		return parsedCVSSBaseVector{}, false
	}

	parsed := parsedCVSSBaseVector{
		parts:   append([]string(nil), parts...),
		metrics: make(map[string]string, 8),
		index:   make(map[string]int, 8),
	}
	for i, part := range parts[1:] {
		kv := strings.SplitN(part, ":", 2)
		if len(kv) != 2 {
			return parsedCVSSBaseVector{}, false
		}
		metric, value := kv[0], kv[1]
		allowed, known := cvssBaseMetricValues[metric]
		if !known || !allowed[value] {
			return parsedCVSSBaseVector{}, false
		}
		if _, duplicate := parsed.metrics[metric]; duplicate {
			return parsedCVSSBaseVector{}, false
		}
		parsed.metrics[metric] = value
		parsed.index[metric] = i + 1
	}
	if len(parsed.metrics) != len(cvssBaseMetricValues) {
		return parsedCVSSBaseVector{}, false
	}
	return parsed, true
}

func (v *parsedCVSSBaseVector) set(metric, value string) {
	v.metrics[metric] = value
	v.parts[v.index[metric]] = metric + ":" + value
}

func (v parsedCVSSBaseVector) String() string {
	return strings.Join(v.parts, "/")
}

func cvssImpactWeight(value string) float64 {
	switch value {
	case "H":
		return 0.56
	case "L":
		return 0.22
	default:
		return 0
	}
}

func roundUpCVSS(value float64) float64 {
	// CVSS uses Roundup, not conventional rounding: the smallest one-decimal
	// number greater than or equal to the unrounded score.
	return math.Ceil((value-1e-10)*10) / 10
}

func scoreCVSSBaseVector(vector parsedCVSSBaseVector) float64 {
	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[vector.metrics["AV"]]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[vector.metrics["AC"]]
	ui := map[string]float64{"N": 0.85, "R": 0.62}[vector.metrics["UI"]]

	prWeights := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if vector.metrics["S"] == "C" {
		prWeights = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}
	}
	pr := prWeights[vector.metrics["PR"]]

	c := cvssImpactWeight(vector.metrics["C"])
	i := cvssImpactWeight(vector.metrics["I"])
	a := cvssImpactWeight(vector.metrics["A"])
	impactSubScore := 1 - ((1 - c) * (1 - i) * (1 - a))

	var impact float64
	if vector.metrics["S"] == "C" {
		impact = 7.52*(impactSubScore-0.029) - 3.25*math.Pow(impactSubScore-0.02, 15)
	} else {
		impact = 6.42 * impactSubScore
	}
	if impact <= 0 {
		return 0
	}

	exploitability := 8.22 * av * ac * pr * ui
	if vector.metrics["S"] == "C" {
		return roundUpCVSS(math.Min(1.08*(impact+exploitability), 10))
	}
	return roundUpCVSS(math.Min(impact+exploitability, 10))
}

type cvssReconciliation struct {
	Valid            bool
	Changed          bool
	VectorChanged    bool
	ScoreChanged     bool
	SeverityChanged  bool
	HadOriginalScore bool
	OriginalVector   string
	Vector           string
	OriginalScore    float64
	Score            float64
	OriginalSeverity string
	Severity         string
	ImpactChanges    []string
}

// reconcileCVSS preserves a proven finding while removing unsupported high
// integrity/availability claims. The vector-derived score is authoritative,
// preventing combinations such as C:H/I:N/A:N being persisted as 9.8 Critical.
func reconcileCVSS(vector, scoreText, severity, title, proof string) cvssReconciliation {
	parsed, ok := parseCVSSBaseVector(vector)
	if !ok {
		return cvssReconciliation{}
	}

	r := cvssReconciliation{
		Valid:            true,
		OriginalVector:   strings.TrimSpace(vector),
		OriginalSeverity: strings.ToLower(strings.TrimSpace(severity)),
	}
	lowerI := parsed.metrics["I"] == "H" && !hasHighIntegrityProof(title, proof)
	lowerA := parsed.metrics["A"] == "H" && !hasHighAvailabilityProof(proof)
	if lowerI {
		parsed.set("I", "N")
		if hasIntegrityProof(proof) {
			parsed.set("I", "L")
		}
	}
	if lowerA {
		parsed.set("A", "N")
		if hasAvailabilityProof(proof) {
			parsed.set("A", "L")
		}
	}
	if parsed.metrics["C"] == "N" && parsed.metrics["I"] == "N" && parsed.metrics["A"] == "N" {
		// The rule corrects how much impact is claimed. "None at all" would turn
		// the finding into an informational note, which nobody verifies.
		if lowerI {
			parsed.set("I", "L")
		}
		if lowerA {
			parsed.set("A", "L")
		}
	}
	if lowerI {
		r.ImpactChanges = append(r.ImpactChanges, "I:H → I:"+parsed.metrics["I"])
	}
	if lowerA {
		r.ImpactChanges = append(r.ImpactChanges, "A:H → A:"+parsed.metrics["A"])
	}

	r.Vector = parsed.String()
	r.VectorChanged = r.Vector != strings.ToUpper(r.OriginalVector)
	r.Score = scoreCVSSBaseVector(parsed)
	if submitted, err := strconv.ParseFloat(strings.TrimSpace(scoreText), 64); err == nil {
		r.HadOriginalScore = true
		r.OriginalScore = submitted
		r.ScoreChanged = math.Abs(submitted-r.Score) >= 0.05
	} else {
		r.ScoreChanged = true
	}
	r.Severity = severityFromCVSS(r.Score)
	r.SeverityChanged = r.Severity != r.OriginalSeverity
	r.Changed = r.VectorChanged || r.ScoreChanged || r.SeverityChanged
	return r
}

func (r cvssReconciliation) Message() string {
	var changes []string
	if len(r.ImpactChanges) > 0 {
		changes = append(changes, "unsupported impact "+strings.Join(r.ImpactChanges, ", "))
	}
	if r.ScoreChanged {
		if r.HadOriginalScore {
			changes = append(changes, fmt.Sprintf("base score %.1f → %.1f", r.OriginalScore, r.Score))
		} else {
			changes = append(changes, fmt.Sprintf("base score set to %.1f", r.Score))
		}
	}
	if r.SeverityChanged {
		changes = append(changes, fmt.Sprintf("severity %s → %s", strings.ToUpper(r.OriginalSeverity), strings.ToUpper(r.Severity)))
	}
	if len(changes) == 0 {
		return ""
	}
	return "⚠️ CVSS NORMALIZED: " + strings.Join(changes, "; ") + ". The finding was preserved automatically."
}

// checkClaimConsistency rejects findings whose claimed CWE, verification_method,
// or CVSS impact is not supported by the evidence. Unlike checkFalsePositiveCWE
// (a list of known FP shapes), this checks the finding for INTERNAL CONSISTENCY:
// the class must match the mechanism, the method must match the class, and the
// CVSS impact metrics must be backed by proof. This catches mislabeled/inflated
// findings regardless of the specific technology involved.
//
// Only enforced for medium+ (info/low are advisory and don't require proof).
func checkClaimConsistency(title, cwe, method, cvssVector, severity, description, proof string) string {
	sev := strings.ToLower(strings.TrimSpace(severity))
	if sev != "critical" && sev != "high" && sev != "medium" {
		return ""
	}

	proofL := strings.ToLower(proof)
	lp := strings.ToLower(proof + " " + description)
	cweL := strings.ToLower(strings.TrimSpace(cwe))
	vec := strings.ToUpper(cvssVector)
	m := strings.ToLower(strings.TrimSpace(method))

	// Broad "the bug actually did something" markers. Kept intentionally wide so
	// these checks fire ONLY on findings with NO demonstrated outcome — never on
	// a real finding that merely uses different wording. The independent Verifier
	// (not these deterministic gates) is the primary false-positive defense, so
	// these gates are tuned for high precision (few false rejects), low recall.
	hardEvidence := []string{
		"extracted", "extraction", "dumped", "leaked", "exfiltrat", "retrieved", "obtained",
		"callback received", "dns query", "interact.sh", "interactsh", "oast", "collaborator",
		"169.254", "/latest/meta-data", "metadata.google", "internal", "127.0.0.1", "localhost",
		"10.0.0", "192.168", "uid=", "root:", "/etc/passwd", "command execution", "rce", "shell",
		"union select", "information_schema", "@@version", "sqlstate", "syntax error",
		"another user", "other user", "cross-account", "deleted", "modified", "created", "updated",
		"changed", "escalat", "takeover", "session", "token", "credential", "password",
	}

	// 1) verification_method 'reflected' does not prove these classes — but only
	//    reject when the proof ALSO lacks any hard evidence, so a real finding
	//    that merely mislabeled its method is never dropped.
	if m == "reflected" {
		hardClasses := map[string]string{
			"cwe-918": "SSRF", "cwe-78": "OS command injection", "cwe-89": "SQL injection",
			"cwe-639": "IDOR / broken access control", "cwe-287": "authentication bypass",
			"cwe-94": "code injection", "cwe-22": "path traversal",
		}
		if label, ok := hardClasses[cweL]; ok && !anyContains(lp, hardEvidence...) {
			return fmt.Sprintf("❌ REJECTED (claim consistency): verification_method 'reflected' does not prove %s (%s), and the proof shows no extraction/callback/access evidence. Reflection is not exploitation for this class — provide the matching evidence and the correct verification_method.", label, strings.ToUpper(cweL))
		}
	}

	// 2) CVSS High Integrity (I:H) requires evidence of a state change.
	if strings.Contains(vec, "I:H") {
		// Inspect the exploitation proof only. A description commonly explains
		// hypothetical follow-on impact (for example, "the leaked signing key can
		// enable takeover"); that is not evidence that integrity impact was
		// actually demonstrated and must not inflate a read-only primitive.
		if !hasHighIntegrityProof(title, proofL) {
			return "❌ REJECTED (claim consistency): the CVSS vector claims High Integrity impact (I:H) but the proof shows no actual state change. Lower the vector to I:L/I:N or provide integrity-impact evidence."
		}
	}

	// 3) CVSS High Availability (A:H) requires evidence that the primitive can
	//    affect service availability. Arbitrary reads and credential disclosure
	//    do not become critical merely because an agent selects A:H. Proven code
	//    execution is sufficient because it inherently permits stopping or
	//    destroying the affected service; otherwise require a demonstrated crash,
	//    outage, or resource-exhaustion result.
	if strings.Contains(vec, "A:H") {
		if !hasHighAvailabilityProof(proofL) {
			return "❌ REJECTED (claim consistency): the CVSS vector claims High Availability impact (A:H) but the proof shows no code execution, crash, outage, or resource exhaustion. Lower the vector to A:L/A:N or provide availability-impact evidence."
		}
	}

	// 4) CVSS High Confidentiality (C:H) requires sensitive data actually obtained.
	//    Command execution / RCE inherently grants confidentiality, so its markers
	//    satisfy this check too (an RCE proof shows `uid=`, not "extracted data").
	//    A proven SQL-injection point ALSO satisfies C:H: a native SQLi signal
	//    (UNION / error-based DBMS error / blind) demonstrates the injection is
	//    exploitable to read arbitrary data, even when the PoC only triggered a
	//    database error rather than dumping rows.
	if strings.Contains(vec, "C:H") {
		sqliClaim := cweL == "cwe-89" || strings.Contains(strings.ToLower(title), "sql injection") ||
			strings.Contains(strings.ToLower(title), "sqli")
		sqliProof := sqliClaim && (LooksLikeSQLError(lp) || anyContains(lp, "sql syntax", "you have an error in your sql",
			"syntax error", "sqlstate", "ora-0", "extractvalue", "updatexml", "union select",
			"information_schema", "sqlmap", "unclosed quotation mark", "quoted string not properly"))
		if !sqliProof && !anyContains(lp, "extracted", "extraction", "dumped", "leaked", "exfiltrat", "retrieved",
			"read /etc", "/etc/passwd", "password", "credential", "token", "api key", "secret",
			"pii", "ssn", "credit card", "information_schema", "union select", "another user",
			"other user", "private key", "169.254", "/latest/meta-data", "internal", "session",
			"disclosed", "obtained", "accessed",
			"uid=", "root:", "command execution", "rce", "shell", "whoami") {
			return "❌ REJECTED (claim consistency): the CVSS vector claims High Confidentiality impact (C:H) but the proof shows no sensitive data actually obtained. Lower the vector to C:L/C:N or include the obtained data."
		}
	}

	// 5) EVIDENCE PROVENANCE for SQL injection: the proof must show SQLi worked at
	//    the injection point (data via UNION/error/blind-timing, sqlmap, a SQL
	//    error). If the proof shows ONLY command-execution/RCE evidence and NO
	//    SQLi-native evidence, the "SQLi" was likely proven through a different
	//    bug (e.g. an RCE DB dump) — that does not prove SQL injection itself.
	isSQLi := cweL == "cwe-89" || strings.Contains(strings.ToLower(title), "sql injection") ||
		strings.Contains(strings.ToLower(title), "sqli")
	if isSQLi {
		sqliNative := LooksLikeSQLError(lp) || anyContains(lp, "union select", "information_schema", "sqlmap", "sql syntax",
			"syntax error", "sqlstate", "ora-0", "' or 1=1", "' or '1'='1", "sleep(", "pg_sleep",
			"benchmark(", "waitfor delay", "extractvalue", "updatexml", "error-based", "boolean-based",
			"time-based", "differential")
		rceProvenance := rceWordRe.MatchString(lp) || anyContains(lp, "eval(", "exec(", "command injection", "command execution",
			"reverse shell", "web shell", "webshell", "code injection", "via the rce", "using the rce",
			"from the rce", "os command")
		if rceProvenance && !sqliNative {
			return "❌ REJECTED (evidence provenance): the SQL injection proof shows command-execution/RCE evidence but nothing demonstrating SQLi AT THE INJECTION POINT (no UNION/error-based/blind-timing/sqlmap result). Data dumped via a separate RCE does not prove SQL injection. Demonstrate the SQLi directly, or report it as the RCE it actually is."
		}
	}

	// 5) BLIND XXE validation: XXE confirmed only by a generic success message is
	//    not proof. Require retrieved file content or an out-of-band callback.
	isXXE := cweL == "cwe-611" || strings.Contains(strings.ToLower(title), "xxe") ||
		strings.Contains(strings.ToLower(title), "xml external entity")
	if isXXE {
		if !anyContains(lp, "root:", "/etc/passwd", "/etc/", "file://", "<!entity", "<!doctype",
			"callback received", "dns query", "interact.sh", "interactsh", "oast", "collaborator",
			"out-of-band", "retrieved", "exfiltrat", "file content", "169.254", "ssrf via xxe") {
			return "❌ REJECTED (blind validation): the XXE finding shows no retrieved file content and no out-of-band callback — a generic 'success' response does not confirm XXE. Provide /etc/passwd (or other file) contents, or an OOB callback (interactsh/Collaborator), then re-report. If you cannot, report as 'info'."
		}
	}

	return ""
}

// checkFabricatedFinding rejects two classes of non-vulnerability that the
// agent emits when it cannot actually reach or exploit the target yet still
// calls report_vulnerability. They pass the shape-based gates because their
// "proof" is real command output (a ping/curl transcript) or long prose — it
// just is not evidence of a vulnerability — and then surface as critical/high
// noise (including on Telegram/Discord). Matches the substring-gate style of
// checkFalsePositiveCWE.
//
//  1. SIMULATED / PLACEHOLDER / WORKAROUND findings — fabricated to "complete
//     the task" (often against invented /placeholder/ endpoints, or with a
//     proof that openly admits it is a stand-in). Never real → rejected at
//     every severity.
//  2. TARGET-UNREACHABLE reported AS a vulnerability — a host that is down or
//     unresolvable is an availability/scope problem, not a finding. Rejected
//     for actionable (non-info) severities, but only when the proof shows NO
//     concrete exploitation outcome, so a genuine finding whose proof merely
//     mentions a timeout in passing is preserved.
func checkFabricatedFinding(title, endpoint, description, proof, severity string) string {
	blob := strings.ToLower(title + " " + endpoint + " " + description + " " + proof)

	// Class 1: explicit fabrication markers — reject at any severity. Keep
	// these markers contextual. A bare word such as "placeholder" is commonly
	// used in legitimate validation prose ("the extracted secret is not a
	// placeholder") and used to suppress a proven Grafana credential leak.
	// Strong phrases and obviously synthetic endpoint/title shapes still catch
	// intentional stand-ins without turning normal English into a veto.
	titleLower := strings.ToLower(strings.TrimSpace(title))
	endpointLower := strings.ToLower(endpoint)
	bodyLower := strings.ToLower(description + " " + proof)
	fabricationMarker := ""
	switch {
	case strings.HasPrefix(titleLower, "simulated "):
		fabricationMarker = "simulated title"
	case strings.HasPrefix(titleLower, "hypothetical "):
		fabricationMarker = "hypothetical title"
	case strings.Contains(titleLower, "simulated finding") || strings.Contains(titleLower, "simulated vulnerability"):
		fabricationMarker = "simulated finding"
	case strings.Contains(endpointLower, "/placeholder/") || strings.HasSuffix(endpointLower, "/placeholder"):
		fabricationMarker = "placeholder endpoint"
	default:
		for _, m := range []string{
			"hypothetical endpoint", "invented endpoint", "simulated endpoint",
			"simulated finding", "simulated vulnerability", "placeholder endpoint",
			"this report is a placeholder", "this finding is a placeholder",
			"workaround to satisfy", "to satisfy the assessment", "assessment engine",
			"task completion requirement", "this report is a workaround",
		} {
			if strings.Contains(bodyLower, m) {
				fabricationMarker = m
				break
			}
		}
	}
	if fabricationMarker != "" {
		return fmt.Sprintf("❌ REJECTED: '%s' is a SIMULATED/PLACEHOLDER/WORKAROUND report (matched %q), not a real vulnerability. Never fabricate a finding to complete a task. If you could not exploit a reachable endpoint, record what you tested with add_note and move on — do NOT call report_vulnerability.", title, fabricationMarker)
	}

	// Class 2: target-unreachable dressed up as an actionable vulnerability.
	// Guarded by HasConcreteImpact so a real finding whose proof also shows a
	// concrete outcome (uid=0, extracted data, an OOB hit) is never dropped.
	if severity != "" && severity != "info" && !HasConcreteImpact(proof) {
		for _, m := range []string{
			"unreachable", "host is down", "host unresponsive",
			"100% packet loss", "could not resolve host", "name or service not known",
			"no route to host", "target host down", "target is down", "assessment blocked",
		} {
			if strings.Contains(blob, m) {
				return fmt.Sprintf("❌ REJECTED: '%s' reports the target as UNREACHABLE (matched %q) — that is an availability/scope issue, not a %s vulnerability. Note it with add_note and finish gracefully; only report an actionable finding backed by a concrete exploitation outcome against a reachable endpoint.", title, m, strings.ToUpper(severity))
			}
		}
	}
	return ""
}

// reportLooksLikeXSS reports whether a finding is an XSS claim, by title/
// description keyword or CWE-79.
func reportLooksLikeXSS(title, description, cwe string) bool {
	lower := strings.ToLower(title + " " + description)
	if strings.Contains(lower, "xss") ||
		strings.Contains(lower, "cross-site script") ||
		strings.Contains(lower, "cross site script") {
		return true
	}
	return strings.Contains(strings.ToLower(cwe), "79")
}

type ledgerBrowserXSSMatch struct {
	Proof        string
	Request      string
	HypothesisID string
}

// findLedgerBrowserXSSProof returns browser-execution evidence only for the
// reported route (or an explicitly linked hypothesis). If both are absent, it
// returns a match only when the scan contains exactly one browser-confirmed XSS
// hypothesis, making sparse-report recovery deterministic rather than fuzzy.
// A scan can contain several XSS candidates; execution on one route must never
// prove another.
func findLedgerBrowserXSSProof(contextID, hypothesisID, target, endpoint string) ledgerBrowserXSSMatch {
	sc := scanctx.Get(contextID)
	if sc == nil || sc.Ledger == nil {
		return ledgerBrowserXSSMatch{}
	}
	hypothesisID = strings.TrimSpace(hypothesisID)
	var endpointPath, targetHost string
	if u, err := url.Parse(endpoint); err == nil {
		endpointPath = u.Path
	}
	if u, err := url.Parse(target); err == nil {
		targetHost = u.Host
	}
	matches := make([]ledgerBrowserXSSMatch, 0, 1)
	for _, h := range sc.Ledger.All() {
		routeMatches := endpointPath != "" && xssProofRouteMatches(endpointPath, h.Endpoint)
		if !strings.EqualFold(h.VulnClass, "xss") || !strings.EqualFold(h.Origin, "verify_xss") ||
			(endpointPath != "" && !routeMatches) ||
			(hypothesisID != "" && h.ID != hypothesisID && !routeMatches) {
			continue
		}
		for _, ev := range h.Evidence {
			if ev.EngineExploit() && strings.EqualFold(ev.Source, "verify_xss") &&
				strings.Contains(strings.ToLower(ev.Summary), "browser-confirmed xss") {
				request := strings.TrimSpace(ev.Request)
				if targetHost != "" {
					u, err := url.Parse(request)
					if err != nil || !strings.EqualFold(u.Host, targetHost) {
						continue
					}
				}
				proof := strings.TrimSpace(ev.Summary)
				if request != "" {
					// Keep a machine-readable successful request in the folded proof.
					// endpointFromProvedRequest deliberately accepts this exact label,
					// allowing a sparse report to recover endpoint + HTTP method.
					proof += "\nExploit request: GET " + request
				}
				matches = append(matches, ledgerBrowserXSSMatch{
					Proof:        proof,
					Request:      request,
					HypothesisID: h.ID,
				})
				break // one authoritative confirmation per hypothesis is sufficient
			}
		}
	}
	if len(matches) == 0 {
		return ledgerBrowserXSSMatch{}
	}
	if hypothesisID == "" && endpointPath == "" && len(matches) != 1 {
		return ledgerBrowserXSSMatch{} // ambiguous sparse report: never guess
	}
	return matches[0]
}

func xssProofRouteMatches(reportedPath, proofEndpoint string) bool {
	u, err := url.Parse(proofEndpoint)
	if err != nil || u.Path == "" {
		return false
	}
	stableRoute := func(path string) string {
		// The path-template confirmer appends a nonce-bearing {{...}}
		// expression. A report may name either the stable route prefix OR the
		// exact injected URL, so strip the expression from both sides before
		// comparing. url.Parse normally decodes %7B, while the encoded fallback
		// handles callers that pass an already-escaped path representation.
		if i := strings.Index(path, "{{"); i >= 0 {
			path = path[:i]
		} else if i := strings.Index(strings.ToLower(path), "%7b%7b"); i >= 0 {
			path = path[:i]
		}
		// Models often report a discovered client route template rather than
		// repeating the concrete nonce-bearing proof URL. Treat the first dynamic
		// segment as the route boundary: /invite/:code, /invite/{code}, and
		// /invite/[code] are the same stable route as /invite/{{payload}}. Static
		// segments after the prefix remain distinct, so browser proof cannot bleed
		// from /invite/ to /invite/admin.
		segments := strings.Split(strings.Trim(path, "/"), "/")
		literal := segments[:0]
		for _, segment := range segments {
			if strings.HasPrefix(segment, ":") || strings.HasPrefix(segment, "*") ||
				(strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}")) ||
				(strings.HasPrefix(segment, "[") && strings.HasSuffix(segment, "]")) ||
				(strings.HasPrefix(segment, "<") && strings.HasSuffix(segment, ">")) {
				break
			}
			literal = append(literal, segment)
		}
		path = "/" + strings.Join(literal, "/")
		return strings.TrimSuffix(path, "/")
	}
	return stableRoute(reportedPath) == stableRoute(u.Path)
}

// reportVulnClass maps a finding (title/description/CWE) to the canonical
// vuln-class string that the deterministic verifiers record on their ledger
// hypotheses, or "" when the finding is not one of those classes. Used to fold
// a verify_*-confirmed proof into the finding so it is judged on that
// independent evidence.
func reportVulnClass(title, description, cwe string) string {
	lower := strings.ToLower(title + " " + description)
	c := strings.ToLower(cwe)
	switch {
	// An SSRF report usually says where it leads (code execution, files, access
	// control), so its own title and CWE come before the description. A title
	// that also claims code execution stays with the stricter rce class.
	case hasCWE(c, "918") && mentionsSSRF(strings.ToLower(title)) && reportVulnClass(title, "", "") == "ssrf":
		return "ssrf"
	case strings.Contains(lower, "csrf") || strings.Contains(lower, "cross-site request forgery") ||
		strings.Contains(lower, "cross site request forgery") || hasCWE(c, "352"):
		return "csrf"
	case strings.Contains(lower, "sql injection") || strings.Contains(lower, "sql-injection") ||
		standaloneSQLiRe.MatchString(lower) || hasCWE(c, "89"):
		return "sqli"
	case strings.Contains(lower, "template injection") || strings.Contains(lower, "ssti") || hasCWE(c, "1336"):
		return "ssti"
	case strings.Contains(lower, "xxe") || strings.Contains(lower, "xml external entity") || hasCWE(c, "611"):
		return "xxe"
	case strings.Contains(lower, "remote code execution") || strings.Contains(lower, "code execution") ||
		strings.Contains(lower, "command injection") || strings.Contains(lower, "command execution") ||
		strings.Contains(lower, " rce") || strings.HasPrefix(lower, "rce") ||
		cweToVulnType(c) == "rce":
		return "rce"
	case strings.Contains(lower, "path traversal") || strings.Contains(lower, "local file inclusion") ||
		strings.Contains(lower, "local file read") || hasCWE(c, "22", "23", "98"):
		return "lfi"
	case strings.Contains(lower, "xss") || strings.Contains(lower, "cross-site script") ||
		strings.Contains(lower, "cross site script") || hasCWE(c, "79"):
		return "xss"
	// Auth-enforcement bypass is kept distinct from idor/bola so verify_authbypass
	// proof binds to the right class. Keyed narrowly on explicit bypass phrasing
	// and the authentication-bypass CWEs (287 Improper Authentication, 288 Auth
	// Bypass Using an Alternate Path, 425 Forced Browsing) so it never steals an
	// object-level/function-level access-control (idor) finding, which keeps its
	// CWE-639/862/863/285/284 mapping below. Checked BEFORE idor because a bypass
	// write-up may also use the words "broken access control".
	case strings.Contains(lower, "auth bypass") || strings.Contains(lower, "authentication bypass") ||
		strings.Contains(lower, "authorization bypass") || strings.Contains(lower, "auth enforcement bypass") ||
		strings.Contains(lower, "authentication enforcement bypass") || strings.Contains(lower, "forced browsing") ||
		hasCWE(c, "287", "288", "425"):
		return "auth-bypass"
	case strings.Contains(lower, "idor") || strings.Contains(lower, "insecure direct object") ||
		strings.Contains(lower, "bola") || strings.Contains(lower, "broken object level") ||
		strings.Contains(lower, "bfla") || strings.Contains(lower, "broken function level") ||
		strings.Contains(lower, "broken access control") ||
		hasCWE(c, "639", "862", "863", "566", "285", "284"):
		return "idor"
	case mentionsSSRF(lower) || hasCWE(c, "918"):
		return "ssrf"
	}
	return ""
}

func mentionsSSRF(lower string) bool {
	return strings.Contains(lower, "ssrf") || strings.Contains(lower, "server-side request forgery") ||
		strings.Contains(lower, "server side request forgery")
}

// hasConcreteRCEExecutionProof is the fail-closed proof contract for RCE,
// command injection, and code injection. It intentionally does not accept an
// exploit-chain description, SQL/H2 evaluation, an outbound file fetch, a
// version match, a single slow response, or generic words such as "RCE" and
// "shell". Those are useful leads, but none establishes that attacker-chosen
// code actually executed.
//
// Accepted outcomes are deliberately narrow and auditable:
//   - recognizable OS command output or a response-bound randomized canary;
//   - the exact positive result format emitted by verify_timing; or
//   - the exact target-attributable positive result format emitted by
//     verify_oob for non-SSRF execution classes.
func hasConcreteRCEExecutionProof(proof string) bool {
	proof = strings.TrimSpace(proof)
	if proof == "" {
		return false
	}
	lower := strings.ToLower(proof)

	if unixIdentityOutputRe.MatchString(proof) ||
		unixPasswdRootLineRe.MatchString(proof) ||
		whoamiOutputRe.MatchString(proof) ||
		linuxUnameOutputRe.MatchString(proof) ||
		rceCanaryOutputRe.MatchString(proof) ||
		strings.Contains(lower, "nt authority\\system") ||
		strings.Contains(lower, "windows ip configuration") ||
		strings.Contains(lower, "volume serial number") ||
		strings.Contains(lower, "microsoft windows [version") {
		return true
	}

	// Match the deterministic verifier's complete positive sentence, including
	// paired support, both medians, and the intended delay. This prevents a lone
	// timeout or copied phrase such as "timing differential" from qualifying.
	if strings.Contains(lower, "confirmed by a repeated server-side timing differential") &&
		strings.Contains(lower, "paired probes supported the delay") &&
		strings.Contains(lower, "median baseline") &&
		strings.Contains(lower, "median probe") &&
		strings.Contains(lower, "intended") &&
		strings.Contains(lower, "ms delay") {
		return true
	}

	// Match only the authoritative positive formats produced by verify_oob.
	// An arbitrary mention of OAST, DNS, or a callback is not enough.
	oobPrefix := strings.Contains(lower, "out-of-band") && strings.Contains(lower, "proof for token")
	httpExecution := strings.Contains(lower, "non-scanner http callback received") &&
		strings.Contains(lower, "the target executed the payload out-of-band")
	dnsExecution := strings.Contains(lower, "dns callback for the unique token received") &&
		strings.Contains(lower, "proving payload execution")
	executionAttribution := strings.Contains(lower, "execution attribution: os-command") ||
		strings.Contains(lower, "execution attribution: runtime-api") ||
		strings.Contains(lower, "execution attribution: template-execution")
	return oobPrefix && executionAttribution && (httpExecution || dnsExecution)
}

// ledgerVerifierProof returns the confirmation summary recorded by a
// deterministic verify_* tool for a finding of the given class in this scan's
// ledger, or "". Optional selectors are hypothesis_id, target, and endpoint;
// callers that have them bind proof to the exact candidate. The verifiers
// (verify_sqli / verify_ssti / verify_xxe / verify_csrf / verify_xss /
// verify_timing) record an "exploit" evidence ONLY when they
// positively confirm a vuln via a baseline-vs-probe differential (they return
// early on a non-confirmation, before writing any evidence), so the presence of
// such evidence is authoritative, independent proof of exploitation. A
// deterministically confirmed finding is
// judged exploit-proven instead of being buried under "manual verification
// needed" just because the LLM re-verifier could not reproduce it.
func ledgerVerifierProof(contextID, class string, selectors ...string) string {
	return ledgerProof(contextID, class, nil, selectors...)
}

// ledgerBlindXSSProof returns what verify_oob recorded for a blind XSS, when
// something fetched the callback over HTTP. A DNS lookup alone does not show
// that a script ran, because browsers and mail filters look up names they only
// read. Browser proof is matched more strictly (findLedgerBrowserXSSProof) and
// must not get in here.
func ledgerBlindXSSProof(contextID, hypothesisID, target, endpoint string) string {
	return ledgerProof(contextID, "xss", func(ev scanctx.Evidence) bool {
		return ev.Source == "verify_oob" && strings.Contains(ev.Summary, "non-scanner HTTP callback received")
	}, hypothesisID, target, endpoint)
}

// CrossAccountProof is the verdict of authz_matrix that proves broken access
// control: an account got another account's answer, which signed-out visitors
// do not get.
const CrossAccountProof = "SAME successful response as the authorized identity, which signed-out visitors do not get: broken access control"

// ledgerProof is ledgerVerifierProof for the evidence that accept allows; nil
// allows all.
func ledgerProof(contextID, class string, accept func(scanctx.Evidence) bool, selectors ...string) string {
	if class == "" {
		return ""
	}
	sc := scanctx.Get(contextID)
	if sc == nil || sc.Ledger == nil {
		return ""
	}
	hypothesisID, target, endpoint := "", "", ""
	if len(selectors) > 0 {
		hypothesisID = strings.TrimSpace(selectors[0])
	}
	if len(selectors) > 1 {
		target = strings.TrimSpace(selectors[1])
	}
	if len(selectors) > 2 {
		endpoint = strings.TrimSpace(selectors[2])
	}
	for _, h := range sc.Ledger.All() {
		if canonicalVerifierClass(h.VulnClass) != canonicalVerifierClass(class) {
			continue
		}
		if hypothesisID != "" && h.ID != hypothesisID {
			continue
		}
		if endpoint != "" && !verifierProofRouteMatches(endpoint, h.Endpoint) {
			continue
		}
		if target != "" && h.Target != "" && !sameURLHost(target, h.Target) {
			continue
		}
		// Only exploit evidence an engine verifier wrote counts (Evidence.Source,
		// which the model's add_hypothesis_evidence can never set). Each
		// verifier writes it only on a positive differential, so it is proof
		// wherever ledger dedup merged it, including onto a probe or model
		// record. Model-written text is never proof here, whatever it says
		// ("not confirmed" contains "confirmed"), and neither is the model's
		// own evidence on a verifier-originated hypothesis.
		for _, ev := range h.Evidence {
			if !ev.EngineExploit() || strings.TrimSpace(ev.Summary) == "" || (accept != nil && !accept(ev)) {
				continue
			}
			// authz_matrix records every match as a lead. A page that is public,
			// or that shows each account its own data, matches as well, so only
			// the verdict it keeps for one account's data in another's hands is
			// proof. The rest goes to the independent verifier.
			if ev.Source != "authz_matrix" || strings.Contains(ev.Summary, CrossAccountProof) {
				return ev.Summary
			}
		}
	}
	return ""
}

// canonicalVerifierClass aligns the ledger's blind-class labels with the
// reporting pipeline's root-cause classes. verify_oob deliberately records
// labels such as blind-rce/blind-cmdi, while reportVulnClass returns rce; an
// exact string comparison would orphan otherwise authoritative OAST evidence.
func canonicalVerifierClass(class string) string {
	c := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(class)), "_", "-")
	switch {
	case strings.Contains(c, "rce"), strings.Contains(c, "cmdi"), strings.Contains(c, "command-injection"), strings.Contains(c, "code-execution"):
		return "rce"
	case strings.Contains(c, "sqli"), strings.Contains(c, "sql-injection"):
		return "sqli"
	case strings.Contains(c, "ssti"), strings.Contains(c, "template-injection"):
		return "ssti"
	case strings.Contains(c, "xxe"), strings.Contains(c, "xml-external-entity"):
		return "xxe"
	case strings.Contains(c, "xss"), strings.Contains(c, "cross-site-scripting"):
		return "xss"
	case strings.Contains(c, "csrf"), strings.Contains(c, "cross-site-request-forgery"):
		return "csrf"
	case strings.Contains(c, "path-traversal"), strings.Contains(c, "local-file"), c == "lfi":
		return "lfi"
	case strings.Contains(c, "ssrf"):
		return "ssrf"
	case strings.Contains(c, "auth-bypass"), strings.Contains(c, "authentication-bypass"),
		strings.Contains(c, "auth-enforcement-bypass"), strings.Contains(c, "forced-browsing"):
		return "auth-bypass"
	default:
		return c
	}
}

var leadingMethodRe = regexp.MustCompile(`^[A-Z]{3,8}\s+`)

func verifierProofRouteMatches(reported, recorded string) bool {
	pathOf := func(raw string) string {
		// "GET /orders" names the same route as "/orders".
		raw = leadingMethodRe.ReplaceAllString(strings.TrimSpace(raw), "")
		if u, err := url.Parse(raw); err == nil && u.Path != "" {
			raw = u.Path
		}
		return strings.TrimSuffix(raw, "/")
	}
	return pathOf(reported) != "" && pathOf(reported) == pathOf(recorded)
}

func sameURLHost(a, b string) bool {
	parseHost := func(raw string) string {
		if !strings.Contains(raw, "://") {
			raw = "https://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		return strings.ToLower(u.Host)
	}
	ah, bh := parseHost(a), parseHost(b)
	return ah != "" && ah == bh
}

type ledgerPathTraversalMatch struct {
	Proof        string
	Request      string
	HypothesisID string
}

// findLedgerPathTraversalProof returns a deterministic file-read confirmation
// only when it belongs to the reported route (or the explicitly linked
// hypothesis). If both are absent, it recovers only a single unambiguous
// confirmation from this scan. Unlike the older class-wide bridge, this cannot
// lend one plugin's proof to a different path-traversal claim.
func findLedgerPathTraversalProof(contextID, hypothesisID, target, endpoint string) ledgerPathTraversalMatch {
	sc := scanctx.Get(contextID)
	if sc == nil || sc.Ledger == nil {
		return ledgerPathTraversalMatch{}
	}
	hypothesisID = strings.TrimSpace(hypothesisID)
	var endpointPath, targetHost string
	if u, err := url.Parse(endpoint); err == nil {
		endpointPath = u.Path
	}
	if u, err := url.Parse(target); err == nil {
		targetHost = u.Host
	}
	matches := make([]ledgerPathTraversalMatch, 0, 1)
	for _, h := range sc.Ledger.All() {
		if !strings.EqualFold(h.VulnClass, "lfi") ||
			// A concrete endpoint is more reliable than a model-supplied ledger ID:
			// providers sometimes copy the wrong H-N from another specialist.
			// Still require the exact route below; use the ID only when no route
			// was supplied.
			(endpointPath == "" && hypothesisID != "" && h.ID != hypothesisID) ||
			(endpointPath != "" && !strings.HasPrefix(endpointPath, h.Endpoint)) {
			continue
		}
		if targetHost != "" {
			hu, err := url.Parse(h.Target)
			if err != nil || !strings.EqualFold(hu.Host, targetHost) {
				continue
			}
		}
		for _, ev := range h.Evidence {
			if ev.EngineExploit() && strings.EqualFold(ev.Source, "verify_path_traversal") &&
				strings.Contains(strings.ToLower(ev.Summary), "path traversal/local file read confirmed") &&
				strings.Contains(ev.Request, "/../") &&
				strings.Contains(ev.Response, "root:x:0:0") {
				request := strings.TrimSpace(ev.Request)
				if fields := strings.Fields(request); len(fields) >= 2 && strings.EqualFold(fields[0], "GET") {
					request = fields[1]
				}
				proof := strings.TrimSpace(ev.Summary) + "\nExploit request: GET " + request + "\n" + ev.Response
				matches = append(matches, ledgerPathTraversalMatch{
					Proof:        proof,
					Request:      request,
					HypothesisID: h.ID,
				})
				break
			}
		}
	}
	if len(matches) == 0 {
		return ledgerPathTraversalMatch{}
	}
	if hypothesisID == "" && endpointPath == "" && len(matches) != 1 {
		return ledgerPathTraversalMatch{} // ambiguous sparse report: never guess
	}
	return matches[0]
}

// dbmsErrorSignatures are distinctive strings emitted by database engines when a
// malformed query — typically an injected quote breaking the SQL syntax — reaches
// the server. They are the tell of an error-based SQL-injection point:
//
//	MySQL             → "you have an error in your sql", "sql syntax", "warning: mysql"
//	generic JDBC/ODBC → "sqlstate"
//	Oracle            → "ora-0"
//	Postgres          → "psqlexception", "quoted string not properly terminated",
//	                    "syntax error at or near", "unterminated quoted string",
//	                    "invalid input syntax for"
//	SQLite            → "sqlite3::", and its own messages, which a program often
//	                    shows without a library name in front:
//	                    unrecognized token: "'"  and  near "x": syntax error
//	MSSQL             → "unclosed quotation mark after the character string",
//	                    "incorrect syntax near", "conversion failed when converting",
//	                    "microsoft ole db provider for sql server",
//	                    "odbc sql server driver", "system.data.sqlclient.sqlexception"
//
// A benign web response does not emit these by accident, so a response that
// contains one after a quote injection proves the input reaches a SQL query
// unsanitized. Each string is engine-specific enough that a normal page does not
// carry it. Defined once here as the single source of truth: the concrete-
// impact indicators below embed it, and the agent's verify_sqli tool matches on
// it via LooksLikeSQLError so the detector and the reporting gate never drift.
var dbmsErrorSignatures = []string{
	"you have an error in your sql", "sql syntax", "sqlstate", "ora-0",
	"psqlexception", "sqlite3::", "unclosed quotation mark after the character string",
	"sqlite3.operationalerror:", "sqlite3.programmingerror:", "sqlite_error:",
	"unrecognized token: ", ": syntax error", // only in SQLite's shape, see proofWordRes
	"quoted string not properly terminated", "warning: mysql",
	// PostgreSQL
	"syntax error at or near", "unterminated quoted string", "invalid input syntax for",
	// MSSQL / SQL Server
	"incorrect syntax near", "conversion failed when converting",
	"microsoft ole db provider for sql server", "odbc sql server driver",
	"system.data.sqlclient.sqlexception",
}

// LooksLikeSQLError reports whether text contains a DBMS error signature (see
// dbmsErrorSignatures) — i.e. the response looks like a database engine choked on
// a malformed query, the hallmark of error-based SQL injection.
func LooksLikeSQLError(text string) bool {
	return containsProofWord(strings.ToLower(text), dbmsErrorSignatures)
}

// sqlParserErrors are the dbmsErrorSignatures a database gives for a query it
// cannot read, not for a value it does not like.
var sqlParserErrors = []string{
	"error in your sql syntax", "syntax error at or near", "incorrect syntax near",
	"sql command not properly ended", ": syntax error",
}

// LooksLikeSQLParserError reports whether a database refused text as SQL. It
// leaves out what a bound parameter can cause as well: a number column that is
// given letters, and the languages a database reads inside a value (full-text
// search, JSON paths).
func LooksLikeSQLParserError(text string) bool {
	lower := strings.ToLower(text)
	return containsProofWord(lower, sqlParserErrors) && !strings.Contains(lower, "jsonpath")
}

// proofWordRes holds the proof words that also occur inside ordinary words and
// names: "uid=" in "uuid=", "root:" in "webroot:", "oast" in "toast", "ora-0"
// in "aurora-01", "pingback" in the "X-Pingback" header. They count only where
// a word starts. A "uid=" that names a request parameter does not count either.
//
// Quoted output often has an escape directly in front, as in "\nuid=0" or
// "%0Auid=0", whose last character is not part of the word. Output that can be
// nothing else, such as "uid=0(root)", counts wherever it is.
//
// JSON, JavaScript and shell parsers also speak of an unrecognized token or a
// syntax error. The two bare SQLite messages count only as SQLite writes them:
// the token in double quotes, starting with the quote that was left open, and
// near "x": syntax error. The quotes may be escaped for JSON or HTML.
var proofWordRes = func() map[string]*regexp.Regexp {
	const escape = `\\[abefnrtv0]|\\u[0-9a-f]{4}|\\x[0-9a-f]{2}|%[0-9a-f]{2}`
	const quote = `(?:\\*"|&quot;|&#34;|&#x22;|\\u0022)`
	const apostrophe = `(?:'|&#0?39;|&#x27;|&apos;|\\u0027)`
	starts := func(notAfter, word string) string { return `(?:^|[^` + notAfter + `]|` + escape + `)` + word }
	return map[string]*regexp.Regexp{
		"uid=":     regexp.MustCompile(starts(`a-z0-9_?&-`, `uid=`) + `|uid=\d+\(`),
		"gid=":     regexp.MustCompile(starts(`a-z0-9_?&-`, `gid=`) + `|gid=\d+\(`),
		"root:":    regexp.MustCompile(starts(`a-z0-9_-`, `root:`) + `|root:[^:\s]*:0:0:`),
		"pingback": regexp.MustCompile(starts(`a-z0-9_-`, `pingback`)),
		"ora-0":    regexp.MustCompile(starts(`a-z0-9`, `ora-0`)),
		"oast":     regexp.MustCompile(starts(`a-z`, `oast`)),

		"unrecognized token: ": regexp.MustCompile(`unrecognized token: ` + quote + `x?` + apostrophe),
		": syntax error":       regexp.MustCompile(`\bnear ` + quote + `[^\n]{1,200}?` + quote + `: syntax error`),
	}
}()

// containsProofWord reports whether the lowercased text contains one of words,
// each as proofWordRes asks for it.
func containsProofWord(lower string, words []string) bool {
	for _, word := range words {
		if !strings.Contains(lower, word) {
			continue
		}
		if re := proofWordRes[word]; re == nil || re.MatchString(lower) {
			return true
		}
	}
	return false
}

// concreteImpactIndicators are unambiguous exploitation OUTCOMES. A match here
// means the target actually produced impact (command output, extracted data,
// stolen session material, an OOB hit). Used by hasStrongEvidence to gauge the
// strength of the AGENT'S OWN first-party proof (where a Set-Cookie/token is
// legitimately part of a demonstrated credential-theft exploit).
var concreteImpactIndicators = append([]string{
	// Data exfiltration outcome
	"extracted", "dumped", "exfiltrated",
	// System file / command-execution output
	"root:", "uid=", "gid=", "/etc/passwd", "/etc/shadow", "/proc/self",
	"password hash", "/bin/bash",
	// OS command-execution output (RCE / command injection). These are highly
	// distinctive strings that a benign web response does not emit by accident,
	// so they reliably prove an injected command actually ran:
	//   uname -a → "... x86_64 GNU/Linux";  uptime/top → "load average";
	//   Windows: whoami → "nt authority\\...";  dir → "Volume Serial Number";
	//   ipconfig → "Windows IP Configuration";  ver → "Microsoft Windows [Version".
	"gnu/linux", "load average", "nt authority\\", "volume serial number",
	"windows ip configuration", "microsoft windows [version",
	// SQL data extraction
	"union select", "information_schema", "@@version", "sqlmap",
	// (error-based SQLi DBMS errors are appended from dbmsErrorSignatures below)
	// Credential / session theft (concrete)
	"set-cookie:", "document.cookie", "session_id=", "access_token", "refresh_token",
	// SSRF / internal access (concrete targets/content)
	"169.254.169.254", "/latest/meta-data", "metadata.google.internal",
	// Out-of-band callbacks
	"callback received", "dns query", "burp collaborator",
	"interact.sh", "interactsh", "oast", "http request received", "pingback",
}, dbmsErrorSignatures...)

// reproducedImpactIndicators is the STRICT subset used to AUTO-CONFIRM a finding
// from the independent verifier's own re-test output. It deliberately omits the
// generic session/credential markers (Set-Cookie, session_id, access_token,
// refresh_token, document.cookie): those appear on ordinary login pages and any
// baseline request, so matching them would let an unrelated response falsely
// validate a finding the verifier never actually reproduced. Only unambiguous
// command-execution, data-exfiltration, SQL-extraction, cloud-metadata, and
// out-of-band-callback outcomes qualify here.
var reproducedImpactIndicators = append([]string{
	"extracted", "dumped", "exfiltrated",
	"root:", "uid=", "gid=", "/etc/passwd", "/etc/shadow", "/proc/self",
	"password hash", "/bin/bash",
	// OS command-execution output (see concreteImpactIndicators for rationale).
	"gnu/linux", "load average", "nt authority\\", "volume serial number",
	"windows ip configuration", "microsoft windows [version",
	"union select", "information_schema", "@@version", "sqlmap",
	// (error-based SQLi DBMS errors are appended from dbmsErrorSignatures below)
	"169.254.169.254", "/latest/meta-data", "metadata.google.internal",
	"callback received", "dns query", "burp collaborator",
	"interact.sh", "interactsh", "oast", "http request received", "pingback",
}, dbmsErrorSignatures...)

// HasConcreteImpact reports whether text contains an unambiguous, non-generic
// exploitation outcome (see reproducedImpactIndicators). The verifier uses this
// — NOT the looser hasStrongEvidence — to auto-confirm from its own re-test
// output, so a stray Set-Cookie on a login page can never validate a finding.
func HasConcreteImpact(text string) bool {
	return containsProofWord(strings.ToLower(text), reproducedImpactIndicators)
}

// hasStrongEvidence checks if the proof actually contains meaningful exploitation evidence.
// Uses impact-based analysis rather than just keyword matching.
func hasStrongEvidence(severity, proof, description string) bool {
	if proof == "" {
		return false
	}

	lowerProof := strings.ToLower(proof)
	lowerDesc := strings.ToLower(description)
	combined := lowerProof + " " + lowerDesc

	// Severity-specific keywords
	keywords, ok := evidenceKeywords[severity]
	if !ok {
		return true // low/info don't need strong evidence
	}
	for _, kw := range keywords {
		if strings.Contains(lowerProof, kw) {
			return true
		}
	}

	// Impact-based indicators — concrete exploitation OUTCOMES only.
	if containsProofWord(lowerProof, concreteImpactIndicators) {
		return true
	}

	// If proof references concrete impact in the description
	impactPhrases := []string{"account takeover", "data breach", "privilege escalation",
		"arbitrary code", "remote execution", "unauthorized access",
		"sensitive data", "personal information", "financial", "payment",
		"credential", "authentication bypass", "session hijack"}
	for _, phrase := range impactPhrases {
		if strings.Contains(combined, phrase) {
			return true
		}
	}

	return false
}

func formatValidMethods() string {
	methods := make([]string, 0, len(validVerificationMethods))
	for m := range validVerificationMethods {
		methods = append(methods, m)
	}
	return strings.Join(methods, ", ")
}

// GetVulnerabilities returns all reported vulnerabilities for the active scan context.
func GetVulnerabilities() []Vulnerability {
	store := getStore()
	store.mu.RLock()
	defer store.mu.RUnlock()
	result := make([]Vulnerability, len(store.vulns))
	copy(result, store.vulns)
	return result
}

// GetVulnerabilitiesForContext returns vulns for a specific context ID.
func GetVulnerabilitiesForContext(contextID string) []Vulnerability {
	store := getStoreByID(contextID)
	store.mu.RLock()
	defer store.mu.RUnlock()
	result := make([]Vulnerability, len(store.vulns))
	copy(result, store.vulns)
	return result
}

// ResetVulnerabilitiesForContext clears vulns for a specific context ID.
func ResetVulnerabilitiesForContext(contextID string) {
	store := getStoreByID(contextID)
	store.mu.Lock()
	defer store.mu.Unlock()
	store.vulns = nil
	store.nextSequence = 0
}

// CleanupContext removes the store for a context that has been deactivated.
// Also removes any parent-context mapping registered for this context so the
// parentMap does not leak entries across scan lifecycles.
func CleanupContext(contextID string) {
	storesMu.Lock()
	delete(stores, contextID)
	storesMu.Unlock()

	parentMap.Lock()
	delete(parentMap.m, contextID)
	parentMap.Unlock()

	findingVerifierMu.Lock()
	delete(findingVerifiers, contextID)
	findingVerifierMu.Unlock()
}

// PromoteToParent copies a single vulnerability from the child reporting
// context into the parent's reporting context if it isn't already there.
//
// Idempotent: if the parent already contains a vuln with the same ID, this
// is a no-op. Safe to call after every successful report_vulnerability so
// the parent aggregate stays current and survives a child panic before
// the broader MergeVulnsToContext can run at session finalization.
//
// Validates: Property 4 (panic-safe persistence) of the
// findings-consistency-and-pagination spec.
func PromoteToParent(childContextID, parentContextID, vulnID string) {
	if childContextID == "" || parentContextID == "" || vulnID == "" {
		return
	}
	if childContextID == parentContextID {
		return
	}

	src := getStoreByID(childContextID)
	src.mu.RLock()
	var found *Vulnerability
	for i := range src.vulns {
		if src.vulns[i].ID == vulnID {
			v := src.vulns[i]
			found = &v
			break
		}
	}
	src.mu.RUnlock()
	if found == nil {
		return
	}

	dst := getStoreByID(parentContextID)
	dst.mu.Lock()
	defer dst.mu.Unlock()
	for _, v := range dst.vulns {
		if v.ID == vulnID {
			return // already present
		}
	}
	// Skip semantic duplicates too, mirroring MergeVulnsToContext's behavior.
	if _, _, dup := findDuplicateFinding(dst.vulns, *found, false); dup {
		return
	}
	dst.vulns = append(dst.vulns, *found)
}

// promoteIfChildOfWildcard looks up the parent context registered for the
// child via SetParentContext and forwards to PromoteToParent. No-op if no
// parent has been declared for childCtxID.
func promoteIfChildOfWildcard(childCtxID, vulnID string) {
	parent := GetParentContext(childCtxID)
	if parent == "" {
		return
	}
	PromoteToParent(childCtxID, parent, vulnID)
}

// MergeVulnsToContext copies all vulnerabilities from srcContextID into dstContextID.
// Semantic duplicates are skipped. ID collisions are renumbered because each
// child context starts its own XALG-1 sequence.
func MergeVulnsToContext(srcContextID, dstContextID string) int {
	if srcContextID == "" || dstContextID == "" || srcContextID == dstContextID {
		return 0
	}

	// Read source vulns
	srcStore := getStoreByID(srcContextID)
	srcStore.mu.RLock()
	srcVulns := make([]Vulnerability, len(srcStore.vulns))
	copy(srcVulns, srcStore.vulns)
	srcStore.mu.RUnlock()

	if len(srcVulns) == 0 {
		return 0
	}

	// Merge into destination, skipping duplicates
	dstStore := getStoreByID(dstContextID)
	dstStore.mu.Lock()
	defer dstStore.mu.Unlock()

	seenIDs := make(map[string]bool, len(dstStore.vulns))
	for _, v := range dstStore.vulns {
		seenIDs[v.ID] = true
	}

	added := 0
	for _, v := range srcVulns {
		if _, _, duplicate := findDuplicateFinding(dstStore.vulns, v, false); duplicate {
			continue
		}
		if seenIDs[v.ID] {
			nextID := len(dstStore.vulns) + 1
			for {
				v.ID = fmt.Sprintf("XALG-%d", nextID)
				if !seenIDs[v.ID] {
					break
				}
				nextID++
			}
		}
		dstStore.vulns = append(dstStore.vulns, v)
		seenIDs[v.ID] = true
		added++
	}
	return added
}

// SeedVulnsForContext inserts persisted vulnerabilities (reloaded from scan
// records after a restart/resume) into the given context, skipping semantic
// duplicates and renumbering ID collisions the same way MergeVulnsToContext
// does. It exists so a wildcard parent's accumulation context can be rebuilt
// without losing previously verified findings, and without re-attributing
// them to a later child session.
func SeedVulnsForContext(contextID string, vulns []Vulnerability) int {
	if contextID == "" || len(vulns) == 0 {
		return 0
	}
	dstStore := getStoreByID(contextID)
	dstStore.mu.Lock()
	defer dstStore.mu.Unlock()

	added := 0
	seenIDs := make(map[string]bool, len(dstStore.vulns))
	for _, v := range dstStore.vulns {
		seenIDs[v.ID] = true
	}
	for _, v := range vulns {
		if _, _, duplicate := findDuplicateFinding(dstStore.vulns, v, false); duplicate {
			continue
		}
		if seenIDs[v.ID] {
			nextID := len(dstStore.vulns) + 1
			for {
				v.ID = fmt.Sprintf("XALG-%d", nextID)
				if !seenIDs[v.ID] {
					break
				}
				nextID++
			}
		}
		dstStore.vulns = append(dstStore.vulns, v)
		seenIDs[v.ID] = true
		added++
	}
	return added
}

// isSensitiveEndpointContext returns true when the title+description or proof
// text indicates the rate-limit issue targets a security-sensitive endpoint
// (login, password reset, OTP/2FA verification, signup, account recovery, etc.).
// These are areas where missing rate limiting can lead to credential stuffing,
// brute-force attacks, or OTP bypass — making the finding genuinely impactful.
func isSensitiveEndpointContext(lowerText, lowerProof string) bool {
	combined := lowerText + " " + lowerProof
	sensitiveKeywords := []string{
		// Authentication
		"login", "signin", "sign-in", "sign in", "authenticate",
		"authentication", "credential", "credential stuffing",
		// Password reset / recovery
		"password reset", "forgot password", "reset password",
		"password recovery", "account recovery", "reset token",
		"reset link",
		// OTP / 2FA / MFA
		"otp", "one-time password", "one time password",
		"2fa", "two-factor", "two factor", "mfa", "multi-factor",
		"multi factor", "verification code", "sms code",
		"totp", "authenticator code", "magic link",
		// Signup / registration
		"signup", "sign-up", "sign up", "registration", "register",
		"create account", "new account",
		// Email / phone verification
		"email verification", "phone verification", "verify email",
		"verify phone", "confirmation code",
		// Sensitive API endpoints
		"/auth", "/login", "/signin", "/signup", "/register",
		"/reset", "/forgot", "/otp", "/verify", "/2fa", "/mfa",
		"/token", "/session",
		// Payment / financial
		"payment", "checkout", "transaction", "purchase",
		"coupon", "promo code", "discount code", "gift card",
	}
	for _, kw := range sensitiveKeywords {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

// extractVulnType extracts a canonical vulnerability type from title/description
// for deduplication purposes. Returns empty string if type can't be determined.
func extractVulnType(title, description string) string {
	// TITLE-FIRST: the class keyword in the title names the finding.
	// Descriptions discuss context and routinely mention OTHER classes
	// ("distinct from the SQL injection on /tokens..."), which
	// reclassified a stored eval()-RCE as sqli and let its duplicate slip
	// past the same-type dedup gate. Only when the title carries no class
	// signal is the description consulted.
	if t := extractVulnTypeFromText(strings.ToLower(title)); t != "" {
		return t
	}
	return extractVulnTypeFromText(strings.ToLower(title + " " + description))
}

func extractVulnTypeFromText(lower string) string {
	vulnTypes := []struct {
		typeName string
		keywords []string
	}{
		{"xss", []string{"xss", "cross-site scripting", "cross site scripting", "reflected xss", "stored xss", "dom xss", "script injection"}},
		{"sqli", []string{"sql injection", "sql-injection", "sqli", "sql inject", "blind sql", "union select", "error-based sql"}},
		{"ssrf", []string{"ssrf", "server-side request forgery", "server side request forgery"}},
		{"idor", []string{"idor", "insecure direct object", "broken access control", "unauthorized access"}},
		{"lfi", []string{"local file inclusion", "lfi", "file inclusion", "path traversal", "directory traversal", "path disclosure", "physical path"}},
		{"rfi", []string{"remote file inclusion", "rfi"}},
		{"rce", []string{"remote code execution", "rce", "command injection", "os command", "code execution"}},
		{"csrf", []string{"csrf", "cross-site request forgery", "cross site request forgery"}},
		{"xxe", []string{"xxe", "xml external entity"}},
		{"open_redirect", []string{"open redirect", "url redirect", "unvalidated redirect"}},
		{"auth_bypass", []string{"authentication bypass", "auth bypass", "login bypass", "auth flow"}},
		{"user_enumeration", []string{"user enumeration", "username enumeration", "account enumeration", "email enumeration", "member enumeration", "member id enumeration", "account recovery enumeration"}},
		{"debug_disclosure", []string{"stack trace", "stacktrace", "traceback", "debug mode", "debug page", "debug stack", "exposes stack trace", "exception disclosure", "verbose exception", "whoops error", "werkzeug debugger", "django debug", "symfony profiler"}},
		{"info_disclosure", []string{"information disclosure", "info disclosure", "sensitive data exposure", "data leak", "api key", "credential leak", "password leak", "exposed secret", "token leak", "verbose error"}},
		{"missing_header", []string{"missing header", "security header", "x-frame-options", "content-security-policy", "hsts", "x-content-type"}},
		{"version_disclosure", []string{"version disclosure", "server header", "x-powered-by", "technology disclosure", "fingerprint"}},
		{"subdomain_takeover", []string{"subdomain takeover", "dangling dns", "unclaimed subdomain"}},
		{"clickjacking", []string{"clickjacking", "ui redressing"}},
		{"cors", []string{"cors", "cross-origin resource sharing", "cross origin"}},
		{"crlf", []string{"crlf injection", "http response splitting"}},
		{"ssti", []string{"ssti", "server-side template injection", "template injection"}},
		{"deserialization", []string{"deserialization", "insecure deserialization", "object injection"}},
	}

	for _, vt := range vulnTypes {
		for _, kw := range vt.keywords {
			if kw == "sqli" {
				// "SQLite database" contains the bytes "sqli" but is evidence
				// of a data store, not an SQL-injection claim. Require the acronym
				// to stand alone while keeping phrases such as "SQL injection".
				if standaloneSQLiRe.MatchString(lower) {
					return vt.typeName
				}
				continue
			}
			if kw == "rce" {
				// "rce" as a bare substring matches "resource"/"source"/etc.
				// Require the acronym to stand alone; the full phrases ("remote
				// code execution", "code execution") still match normally.
				if standaloneRCERe.MatchString(lower) {
					return vt.typeName
				}
				continue
			}
			if strings.Contains(lower, kw) {
				return vt.typeName
			}
		}
	}
	return ""
}

// cweDigitsRe pulls the numeric portion out of a CWE identifier so "CWE-79",
// "cwe 79", and "79" all normalize to "79".
var cweDigitsRe = regexp.MustCompile(`[0-9]+`)

// cweNumberRe matches a CWE written with its prefix: "CWE-79", "cwe 79",
// "CWE: 79", "CWE-079", "CWE–79" with a dash other than a hyphen, "CWE-ID: 79".
var cweNumberRe = regexp.MustCompile(`(?i)\bcwe[\s\p{Pd}_:#]*(?:id[\s\p{Pd}_:#]*)?([0-9]+)`)

// cweNumbers returns the CWE numbers a report's cwe_id names, without leading
// zeros. Numbers next to a CWE prefix are the ones that count, so the "01" and
// "2021" of "A01:2021 / CWE-639" are not read as CWEs. Bare numbers such as
// "79" or "79, 89" count when the value has no letters at all.
func cweNumbers(cwe string) []string {
	var runs []string
	for _, m := range cweNumberRe.FindAllStringSubmatch(cwe, -1) {
		runs = append(runs, m[1])
	}
	if len(runs) == 0 && !strings.ContainsFunc(cwe, unicode.IsLetter) {
		runs = cweDigitsRe.FindAllString(cwe, -1)
	}
	numbers := make([]string, 0, len(runs))
	for _, run := range runs {
		if n := strings.TrimLeft(run, "0"); n != "" {
			numbers = append(numbers, n)
		} else {
			numbers = append(numbers, "0")
		}
	}
	return numbers
}

// hasCWE reports whether cwe names one of the given CWE numbers. CWE-798 is
// not CWE-79, and CWE-189 is not CWE-89.
func hasCWE(cwe string, numbers ...string) bool {
	for _, n := range cweNumbers(cwe) {
		if slices.Contains(numbers, n) {
			return true
		}
	}
	return false
}

// cweToVulnType maps a CWE identifier to the same canonical class names
// extractVulnType uses, so deduplication can still recognize a finding's class
// when the title/description carry no class keyword but a CWE is set. Only
// high-confidence, common mappings are included; anything unmapped yields "".
func cweToVulnType(cwe string) string {
	first := ""
	if numbers := cweNumbers(cwe); len(numbers) > 0 {
		first = numbers[0]
	}
	switch first {
	case "79":
		return "xss"
	case "89":
		return "sqli"
	case "918":
		return "ssrf"
	case "22":
		return "lfi"
	case "98":
		return "rfi"
	case "77", "78", "94", "95":
		return "rce"
	case "352":
		return "csrf"
	case "611":
		return "xxe"
	case "601":
		return "open_redirect"
	case "287", "288", "305", "306":
		return "auth_bypass"
	case "203", "204":
		// CWE-203/204: observable discrepancy / response differences — the
		// signature of username/account enumeration.
		return "user_enumeration"
	case "209":
		// CWE-209: error message containing sensitive info — i.e. verbose
		// stack-trace/debug disclosure. This is a target-wide class (one config
		// per app), so bucket it with debug_disclosure, not generic info leak.
		return "debug_disclosure"
	case "200", "532":
		return "info_disclosure"
	case "284", "285", "566", "639", "862", "863":
		return "idor"
	case "1021":
		return "clickjacking"
	case "942":
		return "cors"
	case "93", "113":
		return "crlf"
	case "1336":
		return "ssti"
	case "502":
		return "deserialization"
	case "613":
		return "session_expiry"
	case "330", "331", "335", "337", "338", "340", "341", "342", "343":
		return "weak_randomness"
	case "1333":
		return "redos"
	default:
		return ""
	}
}

// extractVulnTypeWithCWE is extractVulnType with a CWE fallback: when the
// title/description don't reveal a class, the finding's CWE (if any) is mapped
// to one. This tightens dedup for findings whose titles omit the class keyword
// (e.g. "Unauthenticated contact creation" with CWE-79) so they still collapse
// onto the same-class report instead of each triggering a fresh verification.
//
// The title and the CWE say what a report claims; its description also mentions
// the bugs around it. "Tokens never expire" (CWE-613) that mentions the SQL
// injection next to it used to count as SQL injection, and was then dropped as
// its duplicate or replaced by it. So the description decides only when the
// report has no CWE, or for a class that is one finding per target anyway.
func extractVulnTypeWithCWE(title, description, cwe string) string {
	lowerTitle := strings.ToLower(title)
	// An XXE is often titled by what it gives access to ("XXE: SSRF confirmed").
	if anyContains(lowerTitle, "xxe", "xml external entit") {
		return "xxe"
	}
	byTitle, byCWE := extractVulnTypeFromText(lowerTitle), cweToVulnType(cwe)
	switch byTitle {
	case "":
	case "auth_bypass", "idor", "info_disclosure":
		// These can be the consequence, with the cause in the CWE.
		switch byCWE {
		case "weak_randomness", "redos":
			return byCWE
		case "session_expiry":
			if claimsSessionExpiry(lowerTitle) {
				return byCWE
			}
		}
		return byTitle
	default:
		return byTitle
	}
	if byCWE == "session_expiry" && !claimsSessionExpiry(lowerTitle) {
		return ""
	}
	if byCWE != "" {
		return byCWE
	}
	t := extractVulnType(title, description)
	if len(cweNumbers(cwe)) > 0 && !isTargetWideVulnClass(t) {
		return ""
	}
	return t
}

// claimsSessionExpiry tells "sessions never expire" from the other bugs filed
// under CWE-613, such as a session that survives logout or a password change,
// or a reset link that stays valid. Those are fixed in different places.
func claimsSessionExpiry(lowerTitle string) bool {
	return strings.Contains(lowerTitle, "expir") &&
		!anyContains(lowerTitle, "logout", "log out", "logged out", "sign out", "sign-out", "password", "reset",
			"link", "invit", "verif", "one-time", "otp", "code")
}

// normalizeEndpoint strips query params, fragments, and trailing slashes
// so "/api/search?q=test" and "/api/search?q=foo" match as the same endpoint.
// Only a URL's scheme and host are lowercased: paths are case-sensitive on most
// servers, and a finding on a case-variant route (/Api/ next to /api/) must not
// be deduplicated into the finding on the canonical one.
func normalizeEndpoint(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return ""
	}

	// Strip query parameters
	if idx := strings.Index(endpoint, "?"); idx >= 0 {
		endpoint = endpoint[:idx]
	}
	// Strip fragment
	if idx := strings.Index(endpoint, "#"); idx >= 0 {
		endpoint = endpoint[:idx]
	}
	// Strip trailing slashes
	endpoint = strings.TrimRight(endpoint, "/")
	// Lowercase the scheme and host only; the path keeps its case.
	if i := strings.Index(endpoint, "://"); i >= 0 {
		rest := endpoint[i+3:]
		j := strings.IndexByte(rest, '/')
		if j < 0 {
			return strings.ToLower(endpoint)
		}
		return strings.ToLower(endpoint[:i+3+j]) + rest[j:]
	}
	return endpoint
}

type dedupTargetOrigin struct {
	scheme string
	host   string
	port   string
}

func parseDedupTargetOrigin(raw string) (dedupTargetOrigin, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return dedupTargetOrigin{}, false
	}
	parseValue := raw
	if !strings.Contains(raw, "://") {
		parseValue = "//" + strings.TrimPrefix(raw, "//")
	}
	u, err := url.Parse(parseValue)
	if err != nil || u.Hostname() == "" {
		return dedupTargetOrigin{}, false
	}
	return dedupTargetOrigin{
		scheme: strings.ToLower(u.Scheme),
		host:   strings.ToLower(u.Hostname()),
		port:   u.Port(),
	}, true
}

// sameDedupTarget treats a missing scheme as unspecified (rather than a
// different host), while preserving explicit HTTP-vs-HTTPS distinctions. This
// handles agents alternately reporting "example.com:9000" and
// "https://example.com:9000" for the same scan without merging two explicitly
// different services.
func sameDedupTarget(left, right string) bool {
	l, lok := parseDedupTargetOrigin(left)
	r, rok := parseDedupTargetOrigin(right)
	if !lok || !rok {
		return normalizeEndpoint(left) == normalizeEndpoint(right)
	}
	if l.host != r.host {
		return false
	}
	if !sameDedupPort(l, r) {
		return false
	}
	if l.scheme != "" && r.scheme != "" && l.scheme != r.scheme {
		return false
	}
	return true
}

func sameDedupPort(left, right dedupTargetOrigin) bool {
	if left.port == right.port {
		return true
	}
	defaultPort := func(origin dedupTargetOrigin) string {
		switch origin.scheme {
		case "http":
			return "80"
		case "https":
			return "443"
		default:
			return ""
		}
	}
	lp, rp := left.port, right.port
	if lp == "" {
		lp = defaultPort(left)
	}
	if rp == "" {
		rp = defaultPort(right)
	}
	// A scheme-less host with no explicit port may represent the other side's
	// default HTTP(S) origin, but it must never wildcard-match a non-default
	// service such as :9000.
	if lp == "" && (rp == "80" || rp == "443") {
		return true
	}
	if rp == "" && (lp == "80" || lp == "443") {
		return true
	}
	return lp == rp
}

// dedupEndpointKeyForTarget canonicalizes the two endpoint shapes agents most
// commonly alternate between: an origin-relative path and a full same-origin
// URL. Cross-origin absolute endpoints remain absolute so findings on a pivoted
// service are not accidentally merged.
func dedupEndpointKeyForTarget(target, endpoint string) string {
	raw := strings.TrimSpace(endpoint)
	if u, err := url.Parse(raw); err == nil && u.IsAbs() && u.Hostname() != "" {
		origin := u.Scheme + "://" + u.Host
		if sameDedupTarget(target, origin) {
			// URL.Path is decoded, so templated placeholders such as "{flag}"
			// remain identical to their origin-relative representation instead of
			// becoming "%7Bflag%7D" and bypassing deduplication.
			path := u.Path
			if path == "" {
				path = "/"
			}
			return templatePathParams(normalizeEndpoint(path))
		}
	}
	return dedupEndpointKey(raw)
}

// idPathSegment matches a single path segment that is an opaque per-object
// identifier — a pure number, a UUID, or a long hex string (e.g. a Mongo
// ObjectId). These vary per object instance, so the SAME finding across many
// IDs (/orders/1, /orders/2, /orders/9f3e…-uuid) would otherwise look like
// distinct endpoints and each trigger a fresh, expensive verification plus a
// separate stored finding.
var (
	uuidPathSegment = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hexPathSegment  = regexp.MustCompile(`^[0-9a-f]{16,}$`)
	numPathSegment  = regexp.MustCompile(`^\d+$`)
	// pathPlaceholderRe matches a segment that stands for any value, whatever the
	// report calls it: {user}, <id>, :flag.
	pathPlaceholderRe = regexp.MustCompile(`^(?:\{[^{}]+\}|<[^<>]+>|:[A-Za-z_]\w*)$`)
)

// isIDPathSegment reports whether a path segment looks like an opaque object
// identifier. It is deliberately conservative: version-like ("v1", "v2") and
// named segments ("users", "api") never match, so distinct endpoints are not
// collapsed — only object-ID variants of the same endpoint are.
func isIDPathSegment(seg string) bool {
	if seg == "" {
		return false
	}
	if numPathSegment.MatchString(seg) {
		return true
	}
	// Paths keep their case, so match hex/UUID identifiers case-insensitively.
	low := strings.ToLower(seg)
	return uuidPathSegment.MatchString(low) || hexPathSegment.MatchString(low)
}

// templatePathParams collapses opaque per-object identifier segments in a path
// to "{id}", so ID variants of the same endpoint share a key. It expects an
// already query/fragment-stripped path (see dedupEndpointKey).
func templatePathParams(path string) string {
	if path == "" || !strings.Contains(path, "/") {
		return path
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if isIDPathSegment(s) || pathPlaceholderRe.MatchString(s) {
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

// dedupEndpointKey is normalizeEndpoint plus path-parameter templating. It is
// used ONLY for duplicate comparison — never for the stored or displayed
// endpoint, which must keep the real object id for the PoC to be reproducible.
func dedupEndpointKey(endpoint string) string {
	return templatePathParams(normalizeEndpoint(endpoint))
}

func normalizeFindingText(value string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(value))), " ")
}
