// Package agent — authz_matrix.go implements the multi-role authorization
// matrix: replay one request across every configured identity (primary session
// "role A", a second account "role B", and anonymous) and report the
// access-control differential.
//
// This is the core primitive for the classes autonomous scanners are weakest
// at — IDOR/BOLA (horizontal), BFLA/privilege escalation and auth bypass
// (vertical). Instead of asking the model to eyeball whether a request "looks
// authorized", it deterministically sends the SAME request as each identity and
// compares the outcomes: if a lower-privileged identity gets the same successful
// response as the authorized one on a resource that should be restricted, that
// is broken access control. Every match is recorded as a role-scoped hypothesis
// in the shared ledger (with the differential as evidence) so the
// coordinator/specialist can confirm and report it. Only a match that a public
// page cannot give counts as proof, see judgeMatch.
package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools"
	"github.com/xalgord/xalgorix/v4/internal/tools/httpclient"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

// authzIdentity is one identity the matrix replays a request as.
type authzIdentity struct {
	label   string            // human label, e.g. "second account (role B)"
	role    string            // ledger Role dimension: role-a | role-b | anonymous
	headers map[string]string // credential headers; nil for anonymous
}

// authzResult pairs an identity with its replay outcome.
type authzResult struct {
	identity authzIdentity
	resp     *httpclient.RawResponse
	err      error
}

// registerAuthzMatrixTool registers the Agent-bound authz_matrix tool. It is
// Agent-bound (not a standalone package) because it needs BOTH configured
// account credentials (a.targetAuth / a.targetAuthB), the scope config
// (a.localGuard), and the shared ledger — all of which live on the Agent.
func (a *Agent) registerAuthzMatrixTool(reg *tools.Registry) {
	reg.Register(&tools.Tool{
		Name:        "authz_matrix",
		Description: "Test access control by replaying ONE request as every configured identity — your primary session (role A; from configured target auth, or a logged-in HAR registered via ingest_har), a second account (role B) if the scan has one (configured, or a second logged-in HAR ingested via ingest_har role=b), and anonymous (no credentials) — then report the differential. This is the definitive check for IDOR/BOLA (a second user reading role A's object) and auth bypass/BFLA (anonymous reaching a protected resource). Point it at a resource that SHOULD be restricted to role A (e.g. role A's own object by id); if a lower identity gets the same successful response, that is broken access control. Positive signals are recorded as role-scoped hypotheses in the ledger with the differential as proof.",
		Parameters: []tools.Parameter{
			{Name: "url", Description: "URL of the object/action under test, ideally one owned by/authorized for role A (e.g. https://app/api/orders/1042).", Required: true},
			{Name: "method", Description: "HTTP method (default GET).", Required: false},
			{Name: "body", Description: "Request body for POST/PUT/PATCH.", Required: false},
			{Name: "headers", Description: `Optional JSON object of EXTRA headers common to all identities (e.g. {"Content-Type":"application/json"}). Do NOT put credentials here — identity credentials come from the scan's configured accounts.`, Required: false},
			{Name: "parameter", Description: "The object identifier/parameter under test (e.g. 'id'), used to label the hypothesis.", Required: false},
			{Name: "expect", Description: "Optional free-text note describing what an authorized response contains (recorded as the baseline).", Required: false},
		},
		Execute: a.authzMatrixTool,
	})
}

func (a *Agent) authzMatrixTool(args map[string]string) (tools.Result, error) {
	rawURL := strings.TrimSpace(args["url"])
	if rawURL == "" {
		return tools.Result{Error: "url is required"}, nil
	}
	method := strings.ToUpper(strings.TrimSpace(args["method"]))
	if method == "" {
		method = "GET"
	}
	body := args["body"]
	parameter := strings.TrimSpace(args["parameter"])
	expect := strings.TrimSpace(args["expect"])

	extra := map[string]string{}
	if h := strings.TrimSpace(args["headers"]); h != "" {
		var m map[string]any
		if err := json.Unmarshal([]byte(h), &m); err != nil {
			// Some models emit the headers arg as XML elements rather than a
			// JSON object under native tool calling; recover that before erroring.
			rec, ok := httpclient.RecoverXMLHeaders(h)
			if !ok {
				return tools.Result{Error: "invalid headers JSON: " + err.Error()}, nil
			}
			for k, v := range rec {
				extra[k] = v
			}
		} else {
			for k, v := range m {
				extra[k] = fmt.Sprint(v)
			}
		}
	}

	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return tools.Result{Error: fmt.Sprintf("invalid url %q", args["url"])}, nil
	}
	// Defense-in-depth scope check (the agent loop also gates this tool): never
	// probe the operator's own machine/listener.
	if scopeguard.IsLocalOrListener(a.localGuard, u.Host) {
		return tools.Result{Error: fmt.Sprintf("%q points at the operator's machine — refusing to run an authorization matrix against it.", u.Host)}, nil
	}

	identities := a.authzIdentities()
	if len(identities) < 2 && a.hostScope != nil {
		return tools.Result{Error: "authz_matrix needs an account to compare with signed-out requests, and none is set up. The person can set XALGORIX_TARGET_AUTH, and XALGORIX_TARGET_AUTH_B for a second account, and restart the server"}, nil
	}
	if len(identities) < 2 {
		return tools.Result{Output: "authz_matrix needs at least two identities to compare, but this scan only has anonymous access configured. Provide a primary session — configure target auth, or run ingest_har on a logged-in HAR to register one — and ideally a second account, so the matrix can reveal a cross-identity access-control difference."}, nil
	}

	var delay time.Duration
	if a.scanCtx != nil {
		delay = a.scanCtx.RequestRatePolicy().Delay()
	}
	send := func(id authzIdentity) (*httpclient.RawResponse, error) {
		return a.sendRaw(httpclient.RawRequest{
			Method:          method,
			URL:             u.String(),
			Headers:         mergeHeaders(extra, id.headers),
			Body:            body,
			FollowRedirects: false, // observe 3xx→login as a restriction signal
			TimeoutSec:      30,
			// Answers are compared in full, so read as much as SendRaw
			// allows. A longer answer, or one that stalls before its end,
			// is kept but never proof (judgeMatch).
			MaxBodyBytes:    httpclient.MaxBodyBytesHard,
			KeepPartialBody: true,
		})
	}
	results := make([]authzResult, 0, len(identities))
	for i, id := range identities {
		if a.ctx != nil && a.ctx.Err() != nil {
			return tools.Result{Error: "scan canceled during authorization matrix"}, nil
		}
		if i > 0 && delay > 0 {
			time.Sleep(delay)
		}
		resp, sErr := send(id)
		results = append(results, authzResult{identity: id, resp: resp, err: sErr})
	}

	repeat := func(id authzIdentity) *httpclient.RawResponse {
		if (method != "GET" && method != "HEAD") || (a.ctx != nil && a.ctx.Err() != nil) {
			return nil // sending an action once more could change something
		}
		time.Sleep(delay)
		resp, sErr := send(id)
		if sErr != nil {
			return nil
		}
		return resp
	}
	return a.analyzeAuthzMatrix(u, method, parameter, expect, results, repeat), nil
}

// authzIdentities returns the identities to test, highest privilege first.
// Anonymous is always included; role A/B only when their credentials are set.
//
// Role A is the operator-configured primary account (a.targetAuth) when set;
// otherwise it falls back to the scan's authenticated session — the credentials
// registered by ingest_har from a logged-in HAR. Without that fallback an
// authenticated HAR would seed IDOR/BOLA hypotheses but the matrix meant to
// test them would have only anonymous access and refuse to run. Role B follows
// the same rule: the operator's second account (a.targetAuthB) when set, else a
// second session ingested via ingest_har role=b — enabling true two-account
// IDOR/BOLA proof from two logged-in HARs.
func (a *Agent) authzIdentities() []authzIdentity {
	var ids []authzIdentity
	if hdrs := httpclient.ParseAuthHeaders(a.targetAuth); len(hdrs) > 0 {
		ids = append(ids, authzIdentity{label: "primary session (role A)", role: "role-a", headers: hdrs})
	} else if hdrs := a.sessionAuthHeaders(); len(hdrs) > 0 {
		ids = append(ids, authzIdentity{label: "primary session (role A, ingested)", role: "role-a", headers: hdrs})
	}
	if hdrs := httpclient.ParseAuthHeaders(a.targetAuthB); len(hdrs) > 0 {
		ids = append(ids, authzIdentity{label: "second account (role B)", role: "role-b", headers: hdrs})
	} else if hdrs := a.sessionAuthBHeaders(); len(hdrs) > 0 {
		ids = append(ids, authzIdentity{label: "second account (role B, ingested)", role: "role-b", headers: hdrs})
	}
	ids = append(ids, authzIdentity{label: "anonymous", role: "anonymous", headers: nil})
	return ids
}

// sessionAuthHeaders returns the authenticated-session headers registered for
// this scan context (e.g. by ingest_har), or nil when none. This lets the
// authorization matrix adopt an ingested session as role A when the operator
// did not configure a separate primary account.
func (a *Agent) sessionAuthHeaders() map[string]string {
	if a.scanCtx == nil {
		return nil
	}
	return httpclient.SessionAuthForContext(a.scanCtx.ID)
}

// sessionAuthBHeaders returns the second-account (role B) headers registered for
// this scan context (e.g. by ingest_har role=b), or nil when none. This lets
// the authorization matrix use an ingested second session as role B — enabling
// true two-account IDOR/BOLA testing — when the operator did not configure a
// separate second account.
func (a *Agent) sessionAuthBHeaders() map[string]string {
	if a.scanCtx == nil {
		return nil
	}
	return httpclient.SessionAuthBForContext(a.scanCtx.ID)
}

// analyzeAuthzMatrix compares each identity against the authorized baseline
// (role A, or the first authenticated identity), renders a report, and records
// broken-access-control signals as role-scoped ledger hypotheses. repeat sends
// the request once more as one identity, or returns nil if that is not possible.
func (a *Agent) analyzeAuthzMatrix(u *url.URL, method, parameter, expect string, results []authzResult, repeat func(authzIdentity) *httpclient.RawResponse) tools.Result {
	// Baseline = the first authenticated identity (role A preferred).
	var baseline *httpclient.RawResponse
	var baselineLabel string
	var again func() *httpclient.RawResponse
	for _, r := range results {
		if r.identity.role != "anonymous" && r.resp != nil {
			baseline = r.resp
			baselineLabel = r.identity.label
			again = func() *httpclient.RawResponse { return repeat(r.identity) }
			break
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Authorization matrix for %s %s (host %s):\n", method, u.EscapedPath(), u.Host)
	if expect != "" {
		fmt.Fprintf(&b, "Expected authorized response: %s\n", expect)
	}

	baselineDesc := "authorized baseline unavailable"
	if baseline != nil {
		baselineDesc = fmt.Sprintf("%s → status %d, %s", baselineLabel, baseline.StatusCode, answerSize(baseline))
	}

	l := a.ledger()
	recorded := 0
	for _, r := range results {
		if r.err != nil {
			fmt.Fprintf(&b, "  • %s: request error: %v\n", r.identity.label, r.err)
			continue
		}
		if r.resp == nil {
			fmt.Fprintf(&b, "  • %s: no response\n", r.identity.label)
			continue
		}
		// The baseline identity is annotated, not compared to itself.
		if r.identity.label == baselineLabel {
			fmt.Fprintf(&b, "  • %s: status %d, %s  [authorized baseline]\n", r.identity.label, r.resp.StatusCode, answerSize(r.resp))
			continue
		}
		verdict, broken, confidence := classifyAccess(baseline, r.resp)
		next := "Confirm the resource is meant to be restricted, then report as broken access control using this cross-identity differential as proof."
		if broken && isSuccess(baseline) {
			var match accessMatch
			verdict, match = judgeMatch(baseline, r, results, again)
			if match != matchProven {
				confidence = 0.5
				next = "Not proven yet: find out whether this identity is meant to get this answer. Report it only if not, and show what it got that only the authorized identity should have."
			}
			// A scan keeps every match as a lead. For a public page a
			// ToolSession keeps only the signed-out one.
			broken = match != matchPublic || a.hostScope == nil
		}
		fmt.Fprintf(&b, "  • %s: status %d, %s  → %s\n", r.identity.label, r.resp.StatusCode, answerSize(r.resp), verdict)

		if broken && l != nil {
			class := "idor"
			if r.identity.role == "anonymous" {
				class = "auth-bypass"
			}
			h := l.Upsert(scanctx.Hypothesis{
				Title:      fmt.Sprintf("%s can access %s", r.identity.label, u.EscapedPath()),
				VulnClass:  class,
				Target:     u.Host,
				Endpoint:   u.EscapedPath(),
				Parameter:  parameter,
				Role:       r.identity.role,
				Baseline:   baselineDesc,
				Confidence: confidence,
				Status:     scanctx.HypothesisTesting,
				Origin:     "authz_matrix",
				NextAction: next,
			})
			l.AddEvidence(h.ID, scanctx.Evidence{
				Kind:       "exploit",
				Summary:    fmt.Sprintf("%s; %s got status %d / %s for the same request — %s", baselineDesc, r.identity.label, r.resp.StatusCode, answerSize(r.resp), verdict),
				Request:    fmt.Sprintf("%s %s  (identity: %s)", method, u.String(), r.identity.label),
				Response:   truncateForEvidence(r.resp.Body),
				Confidence: confidence,
				AgentID:    a.ledgerOrigin(),
				Source:     "authz_matrix",
			})
			// A cross-identity response comparison needs the model to confirm
			// the resource is meant to be restricted, so it stays testing.
			a.settleVerifierHypothesis(l, h.ID, false, "")
			recorded++
		}
	}

	switch {
	case recorded > 0 && a.hostScope != nil:
		fmt.Fprintf(&b, "\nRecorded %d lead(s), see read_ledger. Confirm the resource is meant to be restricted, then report it with report_vulnerability and the lead's hypothesis_id.\n", recorded)
	case recorded > 0:
		fmt.Fprintf(&b, "\nRecorded %d broken-access-control hypothesis(es) in the ledger. Confirm the resource is restricted, then report with report_vulnerability and link the finding via add_hypothesis_evidence(kind=finding_ref).\n", recorded)
	case a.hostScope != nil:
		b.WriteString("\nNothing here shows broken access control.\n")
	default:
		b.WriteString("\nNo cross-identity access-control difference detected (lower identities were denied or returned their own content). This is evidence the endpoint enforces authorization for the tested object.\n")
	}
	return tools.Result{Output: b.String(), Metadata: map[string]any{"recorded_hypotheses": recorded}}
}

// classifyAccess compares a lower identity's response to the authorized
// baseline and returns a human verdict, whether it looks like broken access
// control, and a confidence in [0,1].
func classifyAccess(baseline, other *httpclient.RawResponse) (verdict string, broken bool, confidence float64) {
	switch {
	case other.StatusCode == 401 || other.StatusCode == 403:
		return "properly restricted (denied)", false, 0
	case other.StatusCode >= 300 && other.StatusCode < 400:
		return "redirected (likely to authentication) — restricted", false, 0
	case other.StatusCode >= 200 && other.StatusCode < 300:
		if isSuccess(baseline) {
			if bodiesEquivalent(baseline.Body, other.Body) {
				return "SAME successful response as the authorized identity", true, 0.85
			}
			return "accessible (2xx) but different content — may be this identity's own data; verify before reporting", false, 0.4
		}
		return "accessible (2xx) while the authorized baseline was not successful — verify", true, 0.5
	default:
		return fmt.Sprintf("status %d", other.StatusCode), false, 0
	}
}

// sessionAuthzDescription describes authz_matrix to the caller of a
// ToolSession, who has no engine prompt to explain it.
const sessionAuthzDescription = "Tests access control: sends ONE request as the first account, as the second account if one is set up, and signed out, and compares the answers. Use it for one user reaching another's data (IDOR/BOLA) and for pages that forget to check the sign-in. Aim it at something only the first account should reach, such as its own order by id: if another account gets the same answer, access control is broken. What it finds is recorded as a lead with the proof. To read the answers themselves, use http_request with account=second or account=none."

// longerThanEquivalent reports whether a cut-off answer whose start is partial
// can no longer turn out equivalent to the complete answer full: it is already
// longer than full and outside what bodiesEquivalent accepts, and its unread
// rest can only make it longer.
func longerThanEquivalent(partial, full []byte) bool {
	// A read cut inside a character leaves its first bytes, which TrimSpace
	// does not take for white space even when the character is one (a
	// no-break space, say), so they go first.
	for n := 1; n <= utf8.UTFMax && n <= len(partial); n++ {
		if start := len(partial) - n; utf8.RuneStart(partial[start]) {
			if !utf8.FullRune(partial[start:]) {
				partial = partial[:start]
			}
			break
		}
	}
	partial, full = bytes.TrimSpace(partial), bytes.TrimSpace(full)
	return len(partial) > len(full) && !bodiesEquivalent(partial, full)
}

// answerSize says how much of an answer was read.
func answerSize(r *httpclient.RawResponse) string {
	if r.Truncated {
		return fmt.Sprintf("%d bytes read, not to its end", len(r.Body))
	}
	return fmt.Sprintf("%d bytes", r.BodyLen)
}

func isSuccess(r *httpclient.RawResponse) bool {
	return r != nil && r.StatusCode >= 200 && r.StatusCode < 300
}

// accessMatch says what it means that an identity got the authorized answer.
type accessMatch int

const (
	matchLead   accessMatch = iota // someone has to look at it
	matchPublic                    // signed-out visitors get the answer too
	matchProven                    // one account got the answer of the other
)

// judgeMatch looks closer at an answer that classifyAccess found equivalent to
// the authorized one. A reported finding is verified on this evidence alone, so
// only what a public page or an account's own data cannot give is proof: the
// answer of the other account, with data in it, that a signed-out visitor was
// seen not to get. again repeats the authorized request.
func judgeMatch(baseline *httpclient.RawResponse, r authzResult, all []authzResult, again func() *httpclient.RawResponse) (string, accessMatch) {
	if r.identity.role == "anonymous" {
		return "SAME answer without signing in: either this is public, or its sign-in check is missing. Decide which before reporting", matchLead
	}
	refused, signedOutCut := false, false
	for _, other := range all {
		if other.identity.role != "anonymous" || other.resp == nil {
			continue
		}
		switch status := other.resp.StatusCode; {
		case isSuccess(other.resp) && other.resp.Truncated && !r.resp.Truncated && longerThanEquivalent(other.resp.Body, r.resp.Body):
			// Cut short, yet already too long to be this answer: the rest
			// only adds to it.
			refused = true
		case isSuccess(other.resp) && (other.resp.Truncated || r.resp.Truncated):
			// Not read in full, so neither public nor refused.
			signedOutCut = true
		case isSuccess(other.resp):
			if bodiesEquivalent(other.resp.Body, r.resp.Body) {
				return "SAME answer, but signed-out visitors get it too, so it shows nothing about access between accounts", matchPublic
			}
			refused = true
		case status == http.StatusTooManyRequests, status == http.StatusRequestTimeout:
		case status >= 300 && status < 500:
			refused = true
		}
	}
	switch {
	case !refused && signedOutCut:
		return "SAME answer, but the signed-out answer was not read to its end, so it is unclear whether the page is public. Find out before reporting", matchLead
	case !refused:
		return "SAME answer, but the signed-out request got no clear answer, so the page may simply be public. Run this again before reporting", matchLead
	case !hasData(r.resp.Body):
		return "SAME answer, but there is no data in it, so it shows nothing of the other account. Use an object that has data, or show what the request changed", matchLead
	case baseline.Truncated || r.resp.Truncated:
		return "an answer of about the same size, but it was not read to its end, so it could not be compared in full and may be this account's own data. Find out what each account's answer contains before reporting", matchLead
	case !sameObject(baseline, r.resp, again):
		return "an answer of almost the same size, but not identical, so it may be this account's own data. Read both answers and compare what they contain before reporting", matchLead
	}
	return reporting.CrossAccountProof, matchProven
}

// sameObject reports whether other is the answer that first is. Pages carry a
// token or a time that differs on every request, so when the two are not
// identical, again shows which parts change without a change of account. An
// answer that was cut short is never the same object: the unread rest may hold
// what differs, such as the account's own name.
func sameObject(first, other *httpclient.RawResponse, again func() *httpclient.RawResponse) bool {
	if first.Truncated || other.Truncated {
		return false
	}
	a, b := string(bytes.TrimSpace(first.Body)), string(bytes.TrimSpace(other.Body))
	if a == b {
		return true
	}
	repeated := again()
	return isSuccess(repeated) && !repeated.Truncated && sameApartFromChanges(a, string(bytes.TrimSpace(repeated.Body)), b)
}

// hasData reports whether an answer holds anything at all. Two accounts that
// both get an empty list get the same answer, each its own.
func hasData(body []byte) bool {
	body = bytes.TrimSpace(body)
	var value any
	if json.Unmarshal(body, &value) != nil {
		return len(body) > 0
	}
	var filled func(any) bool
	filled = func(value any) bool {
		switch v := value.(type) {
		case map[string]any:
			for _, item := range v {
				if filled(item) {
					return true
				}
			}
			return false
		case []any:
			return slices.ContainsFunc(v, filled)
		}
		return value != nil && value != "" && value != false && value != float64(0)
	}
	return filled(value)
}

// bodiesEquivalent reports whether two response bodies represent the same
// resource. Small bodies require an exact match; larger bodies tolerate a tiny
// length delta so dynamic tokens/timestamps don't mask a real match.
func bodiesEquivalent(a, b []byte) bool {
	ta := bytes.TrimSpace(a)
	tb := bytes.TrimSpace(b)
	if bytes.Equal(ta, tb) {
		return true
	}
	la, lb := len(ta), len(tb)
	if la < 64 || lb < 64 {
		return false
	}
	diff := la - lb
	if diff < 0 {
		diff = -diff
	}
	maxLen := la
	if lb > maxLen {
		maxLen = lb
	}
	return float64(diff)/float64(maxLen) < 0.03
}

// mergeHeaders combines common extra headers with an identity's credential
// headers (credentials win on conflict). Returns nil when both are empty.
func mergeHeaders(extra, creds map[string]string) map[string]string {
	if len(extra) == 0 && len(creds) == 0 {
		return nil
	}
	out := make(map[string]string, len(extra)+len(creds))
	for k, v := range extra {
		out[k] = v
	}
	for k, v := range creds {
		out[k] = v
	}
	return out
}

// truncateForEvidence bounds a response body for ledger evidence. The ledger
// truncates again, but keeping this small avoids copying large bodies around.
func truncateForEvidence(body []byte) string {
	const max = 1024
	if len(body) <= max {
		return string(body)
	}
	return string(body[:max]) + "…(truncated)"
}
