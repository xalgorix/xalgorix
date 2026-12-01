package agent

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

const batchTestDBError = "Database error: You have an error in your SQL syntax; check the manual near '''"

// batchSSTIExpr extracts the two operands of an a*b expression from an SSTI
// payload so the test server can evaluate it (the mark of a template engine).
var batchSSTIExpr = regexp.MustCompile(`(\d+)\*(\d+)`)

// batchProbeServer serves an injectable parameter and a clean one, reproducing
// the error-based break/recover signature verify_sqli / batch_probe look for:
// an ODD number of single quotes in the value breaks SQL syntax and errors;
// an even count (baseline "1", balanced "1”") parses cleanly.
func batchProbeServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Count(q, "'")%2 == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(batchTestDBError))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>ok: results for query</body></html>"))
	})
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		// Never errors regardless of input — not injectable.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>static page, no database</body></html>"))
	})
	// /render evaluates an a*b expression (template engine present) — otherwise
	// echoes the value literally (reflected but not evaluated).
	mux.HandleFunc("/render", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if m := batchSSTIExpr.FindStringSubmatch(name); m != nil {
			x, _ := strconv.Atoi(m[1])
			y, _ := strconv.Atoi(m[2])
			_, _ = fmt.Fprintf(w, "<html>Hello %d</html>", x*y)
			return
		}
		_, _ = fmt.Fprintf(w, "<html>Hello %s</html>", name)
	})
	// /echo reflects the raw value unencoded (XSS candidate); /safe HTML-encodes it.
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "<div>%s</div>", r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "<div>%s</div>", html.EscapeString(r.URL.Query().Get("q")))
	})
	return httptest.NewServer(mux)
}

// batchTraversalServer serves /etc/passwd content for any request whose raw URI
// still carries ../ segments (proving the path was sent path-as-is), and 404s
// the missing-file baseline — the same harness verify_path_traversal's test uses.
func batchTraversalServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.RequestURI, "/../") {
			_, _ = fmt.Fprint(w, testPasswdBody)
			return
		}
		http.NotFound(w, r)
	}))
}

func newBatchAgent(t *testing.T, targetURL string) *Agent {
	t.Helper()
	return &Agent{
		localGuard: scopeguard.Config{AllowLocalTargets: true},
		scanCtx:    scanctx.New("batch-test-"+t.Name(), ""),
		ctx:        context.Background(),
		targets:    []string{targetURL},
	}
}

func TestBatchProbeValidation(t *testing.T) {
	ag := newBatchAgent(t, "http://example.test")

	cases := []struct {
		name     string
		args     map[string]string
		wantErrC string // substring expected in Result.Error
	}{
		{"missing class", map[string]string{"targets": "[]"}, "class is required"},
		{"unsupported class", map[string]string{"class": "xxe", "targets": `[{"url":"http://x/","parameter":"a"}]`}, "unsupported class"},
		{"missing targets", map[string]string{"class": "sqli"}, "targets is required"},
		{"malformed targets", map[string]string{"class": "sqli", "targets": "not json"}, "JSON array"},
		{"empty targets array", map[string]string{"class": "sqli", "targets": "[]"}, "empty array"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ag.batchProbeTool(tc.args)
			if err != nil {
				t.Fatalf("unexpected go error: %v", err)
			}
			if !strings.Contains(res.Error, tc.wantErrC) {
				t.Fatalf("error = %q, want substring %q", res.Error, tc.wantErrC)
			}
		})
	}
}

func TestBatchProbeTooManyTargets(t *testing.T) {
	ag := newBatchAgent(t, "http://example.test")
	var b strings.Builder
	b.WriteString("[")
	for i := 0; i < batchProbeMaxTargets+1; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"url":"http://example.test/x","parameter":"id"}`)
	}
	b.WriteString("]")
	res, err := ag.batchProbeTool(map[string]string{"class": "sqli", "targets": b.String()})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if !strings.Contains(res.Error, "too many targets") {
		t.Fatalf("error = %q, want 'too many targets'", res.Error)
	}
}

func TestBatchProbePassiveDisabled(t *testing.T) {
	ag := newBatchAgent(t, "http://example.test")
	ag.scanIntensity = "passive"
	res, err := ag.batchProbeTool(map[string]string{"class": "sqli", "targets": `[{"url":"http://example.test/x","parameter":"id"}]`})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if !strings.Contains(res.Error, "passive") {
		t.Fatalf("expected passive-mode refusal, got %q / %q", res.Error, res.Output)
	}
}

// TestBatchProbeSweep runs a real sweep over three targets: an injectable
// parameter (confirmed + recorded in the ledger), a clean parameter (needs
// review, no error, not confirmed), and a bad hypothesis reference (error row).
func TestBatchProbeSweep(t *testing.T) {
	srv := batchProbeServer()
	defer srv.Close()
	ag := newBatchAgent(t, srv.URL)

	targets := `[
		{"url":"` + srv.URL + `/search","parameter":"q"},
		{"url":"` + srv.URL + `/clean","parameter":"x"},
		{"parameter":"id","hypothesis_id":"H-nope"}
	]`
	res, err := ag.batchProbeTool(map[string]string{"class": "sqli", "targets": targets})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if res.Error != "" {
		t.Fatalf("unexpected tool error: %s", res.Error)
	}

	if got, _ := res.Metadata["confirmed"].(int); got != 1 {
		t.Fatalf("confirmed=%v want 1 (output: %s)", res.Metadata["confirmed"], res.Output)
	}
	if got, _ := res.Metadata["review"].(int); got != 1 {
		t.Errorf("review=%v want 1", res.Metadata["review"])
	}
	if got, _ := res.Metadata["errors"].(int); got != 1 {
		t.Errorf("errors=%v want 1", res.Metadata["errors"])
	}
	if !strings.Contains(res.Output, "CONFIRMED") {
		t.Errorf("output missing CONFIRMED section: %s", res.Output)
	}

	// The confirmed hit must be recorded in the ledger as exploit-proven,
	// attributed to batch_probe — exactly like a single verify_sqli call.
	var found bool
	for _, h := range ag.scanCtx.Ledger.All() {
		if h.VulnClass != "sqli" || !strings.Contains(h.Endpoint, "/search") {
			continue
		}
		found = true
		if h.Origin != "batch_probe" {
			t.Errorf("hypothesis origin = %q, want batch_probe", h.Origin)
		}
		ev := lastEvidence(h)
		if ev.Kind != "exploit" {
			t.Errorf("evidence kind = %q, want exploit", ev.Kind)
		}
		if ev.Source != "batch_probe" {
			t.Errorf("evidence source = %q, want batch_probe", ev.Source)
		}
	}
	if !found {
		t.Fatalf("no sqli hypothesis recorded for /search; ledger: %+v", ag.scanCtx.Ledger.All())
	}
}

// TestBatchProbeCleanOnly confirms a parameter that never errors is reported as
// review (not confirmed) and writes nothing to the ledger.
func TestBatchProbeCleanOnly(t *testing.T) {
	srv := batchProbeServer()
	defer srv.Close()
	ag := newBatchAgent(t, srv.URL)

	res, err := ag.batchProbeTool(map[string]string{
		"class":   "sqli",
		"targets": `[{"url":"` + srv.URL + `/clean","parameter":"x"}]`,
	})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if got, _ := res.Metadata["confirmed"].(int); got != 0 {
		t.Fatalf("confirmed=%v want 0", res.Metadata["confirmed"])
	}
	if got, _ := res.Metadata["review"].(int); got != 1 {
		t.Fatalf("review=%v want 1 (output: %s)", res.Metadata["review"], res.Output)
	}
	if n := len(ag.scanCtx.Ledger.All()); n != 0 {
		t.Fatalf("expected no ledger rows for a clean parameter, got %d", n)
	}
}

// TestBatchProbeSSTI confirms a template-evaluating parameter and marks a
// literal-echo parameter as review (not confirmed).
func TestBatchProbeSSTI(t *testing.T) {
	srv := batchProbeServer()
	defer srv.Close()
	ag := newBatchAgent(t, srv.URL)

	res, err := ag.batchProbeTool(map[string]string{
		"class": "ssti",
		"targets": `[
			{"url":"` + srv.URL + `/render","parameter":"name"},
			{"url":"` + srv.URL + `/clean","parameter":"x"}
		]`,
	})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if res.Error != "" {
		t.Fatalf("unexpected tool error: %s", res.Error)
	}
	if got, _ := res.Metadata["confirmed"].(int); got != 1 {
		t.Fatalf("confirmed=%v want 1 (output: %s)", res.Metadata["confirmed"], res.Output)
	}
	var found bool
	for _, h := range ag.scanCtx.Ledger.All() {
		if h.VulnClass == "ssti" && strings.Contains(h.Endpoint, "/render") {
			found = true
			if h.Origin != "batch_probe" {
				t.Errorf("origin = %q, want batch_probe", h.Origin)
			}
			if lastEvidence(h).Kind != "exploit" || lastEvidence(h).Source != "batch_probe" {
				t.Errorf("evidence = %+v, want exploit/batch_probe", lastEvidence(h))
			}
		}
	}
	if !found {
		t.Fatalf("no ssti hypothesis recorded for /render")
	}
}

// TestBatchProbePathTraversal confirms a directory that serves /etc/passwd via
// raw ../ and records proven lfi evidence.
func TestBatchProbePathTraversal(t *testing.T) {
	srv := batchTraversalServer()
	defer srv.Close()
	ag := newBatchAgent(t, srv.URL)

	res, err := ag.batchProbeTool(map[string]string{
		"class":   "lfi",
		"targets": `[{"url":"` + srv.URL + `/assets/plugin/"}]`,
	})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if res.Error != "" {
		t.Fatalf("unexpected tool error: %s", res.Error)
	}
	if got, _ := res.Metadata["confirmed"].(int); got != 1 {
		t.Fatalf("confirmed=%v want 1 (output: %s)", res.Metadata["confirmed"], res.Output)
	}
	if !strings.Contains(res.Output, "root:x:0:0") {
		t.Errorf("proof missing captured file content: %s", res.Output)
	}
	var found bool
	for _, h := range ag.scanCtx.Ledger.All() {
		if h.VulnClass == "lfi" {
			found = true
			if h.Status != scanctx.HypothesisProven {
				t.Errorf("lfi status = %q, want proven", h.Status)
			}
			if lastEvidence(h).Source != "batch_probe" {
				t.Errorf("evidence source = %q, want batch_probe", lastEvidence(h).Source)
			}
		}
	}
	if !found {
		t.Fatalf("no lfi hypothesis recorded")
	}
}

// TestBatchProbeXSSScreen flags an unencoded-reflection parameter as a candidate
// (review), treats an HTML-encoded reflection as clean, and NEVER confirms or
// writes to the ledger (reflection is not execution).
func TestBatchProbeXSSScreen(t *testing.T) {
	srv := batchProbeServer()
	defer srv.Close()
	ag := newBatchAgent(t, srv.URL)

	res, err := ag.batchProbeTool(map[string]string{
		"class": "xss",
		"targets": `[
			{"url":"` + srv.URL + `/echo","parameter":"q"},
			{"url":"` + srv.URL + `/safe","parameter":"q"}
		]`,
	})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if res.Error != "" {
		t.Fatalf("unexpected tool error: %s", res.Error)
	}
	if got, _ := res.Metadata["confirmed"].(int); got != 0 {
		t.Fatalf("confirmed=%v want 0 — the screen must never confirm", res.Metadata["confirmed"])
	}
	if got, _ := res.Metadata["review"].(int); got != 1 {
		t.Fatalf("review=%v want 1 (the unencoded reflection candidate); output: %s", res.Metadata["review"], res.Output)
	}
	if got, _ := res.Metadata["clean"].(int); got != 1 {
		t.Errorf("clean=%v want 1 (the HTML-encoded reflection)", res.Metadata["clean"])
	}
	if !strings.Contains(res.Output, "verify_xss") {
		t.Errorf("candidate row should route to browser verify_xss: %s", res.Output)
	}
	if n := len(ag.scanCtx.Ledger.All()); n != 0 {
		t.Fatalf("xss screen must not write to the ledger, got %d rows", n)
	}
}

// TestBatchProbePromptSectionGated ensures the methodology nudge appears only
// when the flag is on, so a flag-off build ships no extra prompt tokens.
func TestBatchProbePromptSectionGated(t *testing.T) {
	off := &Agent{cfg: &config.Config{BatchProbe: false}}
	if s := off.batchProbePromptSection(); s != "" {
		t.Errorf("flag off must yield no prompt section, got %q", s)
	}
	on := &Agent{cfg: &config.Config{BatchProbe: true}}
	s := on.batchProbePromptSection()
	if !strings.Contains(s, "batch_probe") || !strings.Contains(s, "BATCH CONFIRMATION") {
		t.Errorf("flag on must mention batch_probe: %q", s)
	}
	if (&Agent{}).batchProbePromptSection() != "" {
		t.Errorf("nil cfg must yield no prompt section")
	}
}
