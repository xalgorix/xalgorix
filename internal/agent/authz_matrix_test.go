package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools"
	"github.com/xalgord/xalgorix/v4/internal/tools/httpclient"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

// authzTestServer returns a server with a /broken endpoint (no authorization
// check — anyone gets the owner's data) and a /secure endpoint (only role A's
// token succeeds; role B is forbidden; anonymous is redirected to login).
func authzTestServer() *httptest.Server {
	const ownerData = "SECRET-ORDER-DATA-1042-owner-record-padding-padding-padding-padding"
	mux := http.NewServeMux()
	mux.HandleFunc("/broken", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(ownerData))
	})
	mux.HandleFunc("/secure", func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer AAA":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(ownerData))
		case "":
			http.Redirect(w, r, "/login", http.StatusFound)
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("forbidden"))
		}
	})
	return httptest.NewServer(mux)
}

func newAuthzAgent(t *testing.T, allowLocal bool) *Agent {
	t.Helper()
	return &Agent{
		targetAuth:  "Authorization: Bearer AAA",
		targetAuthB: "Authorization: Bearer BBB",
		localGuard:  scopeguard.Config{AllowLocalTargets: allowLocal},
		scanCtx:     scanctx.New("authz-test-"+t.Name(), ""),
		ctx:         context.Background(),
	}
}

func TestAuthzMatrixRecordsEveryMatch(t *testing.T) {
	srv := authzTestServer()
	defer srv.Close()
	ag := newAuthzAgent(t, true)

	res, err := ag.authzMatrixTool(map[string]string{"url": srv.URL + "/broken", "parameter": "id"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Error != "" {
		t.Fatalf("unexpected tool error: %s", res.Error)
	}
	if !strings.Contains(res.Output, "SAME answer without signing in") {
		t.Fatalf("expected the signed-out match to be named, got:\n%s", res.Output)
	}
	if got, _ := res.Metadata["recorded_hypotheses"].(int); got != 2 {
		t.Fatalf("expected 2 recorded hypotheses (role B + anonymous), got %v", res.Metadata["recorded_hypotheses"])
	}

	l := ag.scanCtx.Ledger
	if l.Len() != 2 {
		t.Fatalf("expected 2 ledger hypotheses, got %d", l.Len())
	}
	var roles, classes []string
	for _, h := range l.All() {
		roles = append(roles, h.Role)
		classes = append(classes, h.VulnClass)
		if len(h.Evidence) == 0 {
			t.Fatalf("hypothesis %s has no evidence", h.ID)
		}
		if h.Status != scanctx.HypothesisTesting {
			t.Fatalf("expected status testing (not auto-proven), got %q", h.Status)
		}
	}
	if !contains(roles, "role-b") || !contains(roles, "anonymous") {
		t.Fatalf("expected role-b and anonymous hypotheses, got roles %v", roles)
	}
	if !contains(classes, "idor") || !contains(classes, "auth-bypass") {
		t.Fatalf("expected idor + auth-bypass classes, got %v", classes)
	}
}

func TestAuthzMatrixProperlyRestricted(t *testing.T) {
	srv := authzTestServer()
	defer srv.Close()
	ag := newAuthzAgent(t, true)

	res, err := ag.authzMatrixTool(map[string]string{"url": srv.URL + "/secure"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got, _ := res.Metadata["recorded_hypotheses"].(int); got != 0 {
		t.Fatalf("expected 0 recorded hypotheses for a restricted endpoint, got %v", res.Metadata["recorded_hypotheses"])
	}
	if !strings.Contains(res.Output, "No cross-identity access-control difference") {
		t.Fatalf("expected a restricted verdict, got:\n%s", res.Output)
	}
	if ag.scanCtx.Ledger.Len() != 0 {
		t.Fatalf("expected an empty ledger for a properly-restricted endpoint, got %d", ag.scanCtx.Ledger.Len())
	}
}

func TestAuthzMatrixRefusesOperatorMachine(t *testing.T) {
	srv := authzTestServer()
	defer srv.Close()
	// Default scope config (AllowLocalTargets false) must refuse loopback.
	ag := newAuthzAgent(t, false)

	res, err := ag.authzMatrixTool(map[string]string{"url": srv.URL + "/broken"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Error == "" || !strings.Contains(res.Error, "operator's machine") {
		t.Fatalf("expected refusal for a loopback target, got error=%q output=%q", res.Error, res.Output)
	}
	if ag.scanCtx.Ledger.Len() != 0 {
		t.Fatal("expected no ledger writes when the target is refused")
	}
}

func TestAuthzMatrixNeedsTwoIdentities(t *testing.T) {
	srv := authzTestServer()
	defer srv.Close()
	ag := newAuthzAgent(t, true)
	ag.targetAuth = ""  // no primary session
	ag.targetAuthB = "" // no second account → only anonymous remains

	res, err := ag.authzMatrixTool(map[string]string{"url": srv.URL + "/broken"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(res.Output, "at least two identities") {
		t.Fatalf("expected a two-identities-required message, got:\n%s", res.Output)
	}
}

// TestAuthzIdentitiesUsesIngestedSessionAsRoleA verifies that when no operator
// account is configured, the scan's ingested authenticated session (registered
// via httpclient.SetSessionAuth, e.g. by ingest_har) becomes role A.
func TestAuthzIdentitiesUsesIngestedSessionAsRoleA(t *testing.T) {
	ag := &Agent{scanCtx: scanctx.New("authz-session-"+t.Name(), ""), ctx: context.Background()}
	httpclient.SetSessionAuth(ag.scanCtx.ID, map[string]string{"Authorization": "Bearer SESSION"})
	defer httpclient.SetSessionAuth(ag.scanCtx.ID, nil)

	ids := ag.authzIdentities()
	if len(ids) != 2 {
		t.Fatalf("expected role-a (from ingested session) + anonymous, got %d identities: %+v", len(ids), ids)
	}
	if ids[0].role != "role-a" || ids[0].headers["Authorization"] != "Bearer SESSION" {
		t.Fatalf("expected role-a carrying the ingested session, got %+v", ids[0])
	}
	if ids[1].role != "anonymous" || ids[1].headers != nil {
		t.Fatalf("expected anonymous with no headers, got %+v", ids[1])
	}
}

// TestAuthzIdentitiesPrefersOperatorAuthOverSession verifies deterministic
// precedence: a configured operator account is role A even when an ingested
// session also exists, and the session is not double-added.
func TestAuthzIdentitiesPrefersOperatorAuthOverSession(t *testing.T) {
	ag := &Agent{targetAuth: "Authorization: Bearer OPERATOR", scanCtx: scanctx.New("authz-prec-"+t.Name(), ""), ctx: context.Background()}
	httpclient.SetSessionAuth(ag.scanCtx.ID, map[string]string{"Authorization": "Bearer SESSION"})
	defer httpclient.SetSessionAuth(ag.scanCtx.ID, nil)

	ids := ag.authzIdentities()
	if len(ids) != 2 {
		t.Fatalf("expected role-a (operator) + anonymous, got %d identities: %+v", len(ids), ids)
	}
	if ids[0].role != "role-a" || ids[0].headers["Authorization"] != "Bearer OPERATOR" {
		t.Fatalf("expected role-a to use the operator account, got %+v", ids[0])
	}
}

// TestAuthzMatrixRunsWithIngestedSession is the end-to-end proof: with only an
// ingested session (no operator accounts), the matrix runs and flags /broken —
// anonymous receives the same owner record as the authenticated session.
func TestAuthzMatrixRunsWithIngestedSession(t *testing.T) {
	srv := authzTestServer()
	defer srv.Close()
	ag := newAuthzAgent(t, true)
	ag.targetAuth = ""
	ag.targetAuthB = ""
	httpclient.SetSessionAuth(ag.scanCtx.ID, map[string]string{"Authorization": "Bearer AAA"})
	defer httpclient.SetSessionAuth(ag.scanCtx.ID, nil)

	res, err := ag.authzMatrixTool(map[string]string{"url": srv.URL + "/broken", "parameter": "id"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(res.Output, "at least two identities") {
		t.Fatalf("expected the matrix to run with an ingested session, got:\n%s", res.Output)
	}
	if !strings.Contains(res.Output, "SAME answer without signing in") {
		t.Fatalf("expected the signed-out match to be named, got:\n%s", res.Output)
	}
	if got, _ := res.Metadata["recorded_hypotheses"].(int); got != 1 {
		t.Fatalf("expected 1 recorded hypothesis (anonymous vs ingested role A), got %v", res.Metadata["recorded_hypotheses"])
	}
}

// TestAuthzIdentitiesUsesIngestedSessionBAsRoleB verifies that a second session
// registered via ingest_har role=b (SetSessionAuthB) becomes role B when no
// operator second account is configured — enabling two-account IDOR/BOLA.
func TestAuthzIdentitiesUsesIngestedSessionBAsRoleB(t *testing.T) {
	ag := &Agent{scanCtx: scanctx.New("authz-bses-"+t.Name(), ""), ctx: context.Background()}
	httpclient.SetSessionAuth(ag.scanCtx.ID, map[string]string{"Authorization": "Bearer A"})
	httpclient.SetSessionAuthB(ag.scanCtx.ID, map[string]string{"Authorization": "Bearer B"})
	defer httpclient.SetSessionAuth(ag.scanCtx.ID, nil)
	defer httpclient.SetSessionAuthB(ag.scanCtx.ID, nil)

	ids := ag.authzIdentities()
	if len(ids) != 3 {
		t.Fatalf("expected role-a + role-b (both ingested) + anonymous, got %d: %+v", len(ids), ids)
	}
	if ids[0].role != "role-a" || ids[0].headers["Authorization"] != "Bearer A" {
		t.Fatalf("role A wrong: %+v", ids[0])
	}
	if ids[1].role != "role-b" || ids[1].headers["Authorization"] != "Bearer B" {
		t.Fatalf("role B (ingested) wrong: %+v", ids[1])
	}
	if ids[2].role != "anonymous" {
		t.Fatalf("expected anonymous last, got %+v", ids[2])
	}
}

// TestAuthzIdentitiesPrefersOperatorAuthBOverSessionB verifies operator role-B
// precedence over an ingested role-B session.
func TestAuthzIdentitiesPrefersOperatorAuthBOverSessionB(t *testing.T) {
	ag := &Agent{targetAuthB: "Authorization: Bearer OPB", scanCtx: scanctx.New("authz-bprec-"+t.Name(), ""), ctx: context.Background()}
	httpclient.SetSessionAuthB(ag.scanCtx.ID, map[string]string{"Authorization": "Bearer SESB"})
	defer httpclient.SetSessionAuthB(ag.scanCtx.ID, nil)

	var rb *authzIdentity
	ids := ag.authzIdentities()
	for i := range ids {
		if ids[i].role == "role-b" {
			rb = &ids[i]
		}
	}
	if rb == nil || rb.headers["Authorization"] != "Bearer OPB" {
		t.Fatalf("expected role B to use the operator account, got %+v", rb)
	}
}

// TestAuthzMatrixTwoIngestedAccounts is the end-to-end two-account proof: role A
// and role B both come from ingested sessions, and the matrix flags /broken
// (role B and anonymous both reach role A's owner record).
func TestAuthzMatrixTwoIngestedAccounts(t *testing.T) {
	srv := authzTestServer()
	defer srv.Close()
	ag := newAuthzAgent(t, true)
	ag.targetAuth = ""
	ag.targetAuthB = ""
	httpclient.SetSessionAuth(ag.scanCtx.ID, map[string]string{"Authorization": "Bearer AAA"})
	httpclient.SetSessionAuthB(ag.scanCtx.ID, map[string]string{"Authorization": "Bearer BBB"})
	defer httpclient.SetSessionAuth(ag.scanCtx.ID, nil)
	defer httpclient.SetSessionAuthB(ag.scanCtx.ID, nil)

	res, err := ag.authzMatrixTool(map[string]string{"url": srv.URL + "/broken", "parameter": "id"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got, _ := res.Metadata["recorded_hypotheses"].(int); got != 2 {
		t.Fatalf("expected 2 recorded (role B + anonymous), got %v", res.Metadata["recorded_hypotheses"])
	}
	var roles []string
	for _, h := range ag.scanCtx.Ledger.All() {
		roles = append(roles, h.Role)
	}
	if !contains(roles, "role-b") {
		t.Fatalf("expected a role-b hypothesis, got roles %v", roles)
	}
}

// Only an answer that belongs to the other account verifies a report. A page
// that is public, or that shows each account its own data, matches as well: it
// stays a lead, and its report goes to the independent verifier.
func TestAuthzMatrixProof(t *testing.T) {
	page := strings.Repeat("<p>text that is the same on every visit</p>", 40)
	// long is over the default 50 KB that http_request reads, tooLong over
	// the most authz_matrix reads.
	long, tooLong := strings.Repeat(page, 40), strings.Repeat(page, 320)
	if len(long) <= 50*1024 || len(long) >= httpclient.MaxBodyBytesHard || len(tooLong) <= httpclient.MaxBodyBytesHard {
		t.Fatalf("page sizes %d and %d do not straddle 50 KB and the %d byte cap", len(long), len(tooLong), httpclient.MaxBodyBytesHard)
	}
	// On /own-name-cut every answer is just under the cap, but the first
	// account's second visit carries a longer token, so the repeated answer
	// is cut inside the name: "<h1>ali".
	cutPad := strings.Repeat(page, httpclient.MaxBodyBytesHard/len(page)+1)[:httpclient.MaxBodyBytesHard-95]
	cutAnswer := func(digits int) string {
		return fmt.Sprintf("<input name=csrf value=%0*d>%s<h1>%s", digits, 1, cutPad, "alice")
	}
	if first, repeat := cutAnswer(32), cutAnswer(64); len(first) > httpclient.MaxBodyBytesHard ||
		strings.LastIndex(repeat, "alice") >= httpclient.MaxBodyBytesHard || len(repeat) <= httpclient.MaxBodyBytesHard {
		t.Fatalf("/own-name-cut: answers of %d and %d bytes do not cut the repeat inside the name at %d", len(first), len(repeat), httpclient.MaxBodyBytesHard)
	}
	names := map[string]string{"Bearer AAA": "alice", "Bearer BBB": "bobby"}
	var visits, firstAccountCuts atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		visit := visits.Add(1)
		switch r.URL.Path {
		case "/public":
			_, _ = fmt.Fprint(w, page)
			return
		case "/public-token":
			_, _ = fmt.Fprintf(w, "%s<input name=csrf value=%032d>", page, visit)
			return
		case "/public-name":
			_, _ = fmt.Fprintf(w, "%s<nav>Hello %s</nav>", page, map[string]string{"": "guest", "Bearer AAA": "alice", "Bearer BBB": "bobby"}[auth])
			return
		case "/busy":
			if auth == "" {
				http.Error(w, "slow down", http.StatusTooManyRequests)
				return
			}
			_, _ = fmt.Fprint(w, page)
			return
		case "/sign-in-too-long":
			// Signed-out visitors get another page that starts the same.
			if auth == "" {
				_, _ = fmt.Fprint(w, tooLong+"<p>Sign in to see your order</p>")
				return
			}
			_, _ = fmt.Fprint(w, tooLong+`{"order":1042,"owner":"alice"}`)
			return
		}
		if auth == "" {
			http.Error(w, "sign in", http.StatusUnauthorized)
			return
		}
		const order = `{"order":1042,"owner":"alice","address":"1 Main Street"}`
		switch r.URL.Path {
		case "/own-name":
			_, _ = fmt.Fprintf(w, "%s<h1>%s</h1>", page, map[string]string{"Bearer AAA": "alice", "Bearer BBB": "bobby"}[auth])
		case "/own-name-token":
			_, _ = fmt.Fprintf(w, "%s<h1>%s</h1><input name=csrf value=%032d>", page, map[string]string{"Bearer AAA": "alice", "Bearer BBB": "bobby"}[auth], visit)
		case "/own-name-long":
			_, _ = fmt.Fprintf(w, "%s<h1>%s</h1>", long, names[auth])
		case "/own-name-too-long":
			_, _ = fmt.Fprintf(w, "%s<h1>%s</h1>", tooLong, names[auth])
		case "/idor-long":
			_, _ = fmt.Fprint(w, long+order)
		case "/idor-too-long":
			_, _ = fmt.Fprint(w, tooLong+order)
		case "/own-name-cut":
			digits := 32
			if auth == "Bearer AAA" && firstAccountCuts.Add(1) > 1 {
				digits = 64
			}
			_, _ = fmt.Fprintf(w, "<input name=csrf value=%0*d>%s<h1>%s", digits, visit, cutPad, names[auth])
		case "/empty":
			_, _ = fmt.Fprint(w, `{"orders":[],"total":0,"next":null}`)
		case "/idor":
			_, _ = fmt.Fprint(w, order)
		case "/idor-token":
			_, _ = fmt.Fprintf(w, "%s%s<input name=csrf value=%032d>", page, order, visit)
		}
	}))
	defer srv.Close()

	// A signed-out page that only starts the same is not called public.
	notSaid := map[string]string{"/sign-in-too-long": "signed-out visitors get it too"}
	for _, test := range []struct {
		path, method string
		proven       bool
	}{
		{"/idor", "GET", true},
		{"/idor", "POST", true},
		{"/idor-token", "GET", true},
		{"/idor-token", "POST", false}, // not sent again to learn what changes
		{"/public", "GET", false},
		{"/public-token", "GET", false},
		{"/public-name", "GET", false},
		{"/own-name", "GET", false},
		{"/own-name-token", "GET", false},
		{"/own-name-long", "GET", false},     // each name comes after the first 50 KB
		{"/own-name-too-long", "GET", false}, // and here after all that is read
		{"/own-name-cut", "GET", false},      // only the repeat is cut
		{"/idor-long", "GET", true},
		{"/idor-too-long", "GET", false}, // the unread rest could differ: a lead
		{"/sign-in-too-long", "GET", false},
		{"/empty", "GET", false},
		{"/busy", "GET", false},
	} {
		t.Run(test.method+test.path, func(t *testing.T) {
			ag := newAuthzAgent(t, true)
			scanctx.Activate(ag.scanCtx)
			defer scanctx.Deactivate(ag.scanCtx.ID)
			defer reporting.CleanupContext(ag.scanCtx.ID)
			asked := 0
			reporting.SetFindingVerifier(ag.scanCtx.ID, func(reporting.VerificationRequest) reporting.VerificationVerdict {
				asked++
				return reporting.VerificationVerdict{Inconclusive: true, Reason: "no second account"}
			})

			before := visits.Load()
			res, err := ag.authzMatrixTool(map[string]string{"url": srv.URL + test.path, "method": test.method, "parameter": "id"})
			if err != nil || res.Error != "" {
				t.Fatalf("authz_matrix: %v %s", err, res.Error)
			}
			if sent := visits.Load() - before; test.method != "GET" && sent != 3 {
				t.Errorf("an action was sent %d times for 3 identities", sent)
			}
			var lead scanctx.Hypothesis
			for _, h := range ag.scanCtx.Ledger.All() {
				if h.Role == "role-b" {
					lead = h
				}
			}
			if lead.ID == "" {
				t.Fatalf("no lead was kept:\n%s", res.Output)
			}
			if got := strings.Contains(res.Output, reporting.CrossAccountProof); got != test.proven {
				t.Errorf("proven=%v want=%v:\n%s", got, test.proven, res.Output)
			}
			if not := notSaid[test.path]; not != "" && strings.Contains(res.Output, not) {
				t.Errorf("the output says %q:\n%s", not, res.Output)
			}

			reg := tools.NewRegistry()
			reg.SetScanContextID(ag.scanCtx.ID)
			reporting.Register(reg)
			report, err := reg.Execute("report_vulnerability", map[string]string{
				"title": "IDOR on the order page", "severity": "high", "cwe_id": "CWE-639",
				"target": srv.URL, "endpoint": test.path, "method": test.method, "hypothesis_id": lead.ID,
				"description":         "The second account gets the first account's page.",
				"exploitation_proof":  "The second account got the same page as the first account, with the first account's data.",
				"verification_method": "data_extracted",
			})
			if err != nil || report.Metadata["vuln_id"] == nil {
				t.Fatalf("the report was not saved: %v %+v", err, report)
			}
			if report.Metadata["verified"] != test.proven || (asked == 0) != test.proven {
				t.Errorf("verified=%v, verifier asked %d times, want proven=%v:\n%s", report.Metadata["verified"], asked, test.proven, report.Output)
			}
		})
	}
}

// In a tool session a lead is dropped when signed-out visitors are seen to get
// the same answer. A signed-out answer that was not read to its end shows
// neither that nor a refusal, unless what was read already rules it out.
func TestAuthzMatrixCutOffSignedOutAnswer(t *testing.T) {
	order := `{"order":1042,"owner":"alice","address":"1 Main Street","items":["one","two"]}`
	long := strings.Repeat("<p>layout</p>", 1000)
	answer := func(body string, cut bool) *httpclient.RawResponse {
		return &httpclient.RawResponse{StatusCode: http.StatusOK, Status: "200 OK", Body: []byte(body), BodyLen: len(body), Truncated: cut}
	}
	for _, test := range []struct {
		name               string
		account, signedOut *httpclient.RawResponse
		proven             bool
	}{
		{"cut short but already longer", answer(order, false), answer(long, true), true},
		{"cut short within reach", answer(long, false), answer(long[:len(long)-50], true), false},
		{"every answer cut short", answer(long, true), answer(long, true), false},
		// The read stops inside an ideographic space (E3 80 80) that ends the
		// page: trimmed in full it is the same answer.
		{"cut inside trailing white space", answer(order, false), answer(order+strings.Repeat(" ", 60)+string([]byte{0xe3, 0x80}), true), false},
		{"cut inside a no-break space", answer(order, false), answer(order+strings.Repeat(" ", 60)+string([]byte{0xc2}), true), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ag := newAuthzAgent(t, true)
			ag.hostScope = &hostScope{}
			results := []authzResult{
				{identity: authzIdentity{label: "first account", role: "role-a"}, resp: test.account},
				{identity: authzIdentity{label: "second account", role: "role-b"}, resp: test.account},
				{identity: authzIdentity{label: "signed out", role: "anonymous"}, resp: test.signedOut},
			}
			u, _ := url.Parse("https://app.example/orders/1042")
			res := ag.analyzeAuthzMatrix(u, "GET", "id", "", results, func(authzIdentity) *httpclient.RawResponse { return test.account })
			if got := strings.Contains(res.Output, reporting.CrossAccountProof); got != test.proven {
				t.Errorf("proven=%v want=%v:\n%s", got, test.proven, res.Output)
			}
			kept := false
			for _, h := range ag.scanCtx.Ledger.All() {
				kept = kept || h.Role == "role-b"
			}
			if !kept {
				t.Errorf("the second account's lead was dropped:\n%s", res.Output)
			}
			if strings.Contains(res.Output, "signed-out visitors get it too") {
				t.Errorf("a cut-off signed-out answer was called public:\n%s", res.Output)
			}
		})
	}
}

func TestAccessAnswerHasData(t *testing.T) {
	for body, want := range map[string]bool{
		"": false, "  \n": false, "[]": false, "{}": false, "null": false, "0": false,
		`{"items":[],"total":0,"next":null,"more":false,"note":""}`: false,
		`[[],{}]`:              false,
		`{"items":[{"id":7}]}`: true, `{"status":"ok"}`: true, `true`: true, "plain text": true,
	} {
		if got := hasData([]byte(body)); got != want {
			t.Errorf("hasData(%q) = %v", body, got)
		}
	}
}
