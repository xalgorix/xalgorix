package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

const (
	sessionTokenA = "alice-session-token-1234567890"
	sessionTokenB = "bob-session-token-0987654321"
)

func newTestSession(t *testing.T, cfg *config.Config, opts ToolSessionOptions) *ToolSession {
	t.Helper()
	if cfg.DataDir == "" {
		cfg.DataDir = t.TempDir()
	}
	cfg.SkillsDir = t.TempDir()
	cfg.AllowLocalTargets = true
	s, err := NewToolSession(cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// decoy is a server outside the session's scope. Nothing may ever reach it.
func decoy(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "DECOY-CONTENT")
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &hits
}

// noCallbackService keeps a test off the public out-of-band callback service.
func noCallbackService(t *testing.T) {
	t.Helper()
	cfg := config.Get()
	old := cfg.OOBDisable
	cfg.OOBDisable = true
	t.Cleanup(func() { cfg.OOBDisable = old })
}

func call(t *testing.T, s *ToolSession, name string, args map[string]string) tools.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	return s.Call(ctx, name, args)
}

// Every request tool, aimed at a host that is not a target: by its URL
// argument, by a recorded lead, and by a redirect from the target.
func TestToolSessionRefusesOtherHosts(t *testing.T) {
	decoyURL, decoyHits := decoy(t)
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if strings.HasPrefix(r.URL.Path, "/away") {
			http.Redirect(w, r, decoyURL+"/stolen", http.StatusTemporaryRedirect)
			return
		}
		_, _ = io.WriteString(w, "home")
	}))
	defer target.Close()
	noCallbackService(t)
	s := newTestSession(t, &config.Config{BatchProbe: true, TargetAuth: "Cookie: sid=" + sessionTokenA}, ToolSessionOptions{Targets: []string{target.URL}})

	leads := map[string]string{}
	lead := func(endpoint string) string {
		if id := leads[endpoint]; id != "" {
			return id
		}
		h := s.agent.ledger().Upsert(scanctx.Hypothesis{VulnClass: "sqli", Target: endpoint, Endpoint: endpoint, Parameter: "id"})
		leads[endpoint] = h.ID
		return h.ID
	}
	aim := func(url string) map[string][]map[string]string {
		viaURL := func(extra map[string]string) []map[string]string {
			direct, recorded := map[string]string{"url": url}, map[string]string{"hypothesis_id": lead(url)}
			for k, v := range extra {
				direct[k], recorded[k] = v, v
			}
			return []map[string]string{direct, recorded}
		}
		batch, _ := json.Marshal([]map[string]string{{"url": url, "parameter": "id"}})
		return map[string][]map[string]string{
			"http_request":          {{"url": url}, {"url": url, "method": "POST", "body": "x=1"}},
			"authz_matrix":          {{"url": url}},
			"batch_probe":           {{"class": "sqli", "targets": string(batch)}, {"class": "ssti", "targets": string(batch)}, {"class": "lfi", "targets": string(batch)}},
			"probe_hypothesis":      {{"hypothesis_id": lead(url)}, {"hypothesis_id": lead("/x"), "base_url": decoyURL}},
			"probe_body_contract":   viaURL(map[string]string{"seed_body": `{"a":1}`}),
			"verify_sqli":           viaURL(map[string]string{"parameter": "id"}),
			"verify_ssti":           viaURL(map[string]string{"parameter": "id"}),
			"verify_path_traversal": viaURL(nil),
			"verify_authbypass":     viaURL(nil),
			"verify_xxe":            viaURL(nil),
			"verify_csrf":           viaURL(map[string]string{"method": "POST"}),
			"verify_timing":         viaURL(map[string]string{"baseline_body": "a=1", "probe_body": "a=2", "expected_delay_ms": "1000", "vuln_class": "sqli", "trials": "2"}),
		}
	}

	covered := map[string]bool{"browser_action": true, "page_agent": true, "discover_client_routes": true} // see the browser test
	for _, url := range []string{decoyURL + "/x?id=1", target.URL + "/away?id=1"} {
		for name, calls := range aim(url) {
			covered[name] = true
			for _, args := range calls {
				res := call(t, s, name, args)
				if n := decoyHits.Swap(0); n > 0 {
					t.Errorf("%s %v sent %d request(s) to a host outside the session", name, args, n)
				}
				if strings.Contains(res.Output+res.Error, "DECOY-CONTENT") {
					t.Errorf("%s %v returned the other host's content", name, args)
				}
				if strings.HasPrefix(url, decoyURL) && res.Error == "" && !strings.Contains(res.Output, "outside this session") {
					t.Errorf("%s %v did not say the host is outside the session: %q", name, args, res.Output)
				}
			}
		}
	}
	if targetHits.Load() == 0 {
		t.Error("nothing reached the target, so the redirect half of this test proved nothing")
	}
	for name, sends := range sessionTools {
		if sends && !covered[name] {
			t.Errorf("%s sends requests but is not exercised here", name)
		}
	}
}

func TestToolSessionBrowserStaysInScope(t *testing.T) {
	decoyURL, decoyHits := decoy(t)
	var pageHits atomic.Int32
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		pageHits.Add(1)
		w.Header().Set("Content-Type", "text/javascript")
		_, _ = io.WriteString(w, `document.title = "cdn-loaded";`)
	}))
	defer cdn.Close()
	var signedIn atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err == nil && c.Value == sessionTokenA {
			signedIn.Store(true)
		}
		if r.URL.Path == "/away" {
			http.Redirect(w, r, decoyURL+"/stolen", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body><h1>target page</h1><img src="%s/pixel"><script src="%s/app.js"></script></body></html>`, decoyURL, cdn.URL)
	}))
	defer target.Close()

	s := newTestSession(t, &config.Config{TargetAuth: "Cookie: sid=" + sessionTokenA},
		ToolSessionOptions{Targets: []string{target.URL}, PageHosts: []string{cdn.URL}})

	res := call(t, s, "browser_action", map[string]string{"command": "launch", "url": target.URL + "/"})
	if res.Error != "" {
		t.Fatalf("launch: %s", res.Error)
	}
	if !signedIn.Load() {
		t.Errorf("the page was requested without the first account's cookie; result: %s", res.Output)
	}
	if strings.Contains(res.Output, sessionTokenA) {
		t.Errorf("the launch result shows the session: %s", res.Output)
	}
	seen := res.Output
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && !(pageHits.Load() > 0 && strings.Contains(seen, "--allow-host")) {
		seen += call(t, s, "browser_action", map[string]string{"command": "get_html"}).Output
		time.Sleep(100 * time.Millisecond)
	}
	if pageHits.Load() == 0 {
		t.Error("the allowed page host was not loaded")
	}
	if !strings.Contains(seen, strings.TrimPrefix(decoyURL, "http://")) || !strings.Contains(seen, "--allow-host") {
		t.Errorf("the refused host was not named to the caller: %s", seen)
	}

	hidden := base64.StdEncoding.EncodeToString([]byte(decoyURL))
	for _, args := range []map[string]string{
		{"command": "goto", "url": decoyURL},
		{"command": "goto", "url": target.URL + "/away"},
		// Built at run time, so no check of the call's text can see the address.
		{"command": "execute_js", "code": fmt.Sprintf(`() => fetch(atob(%q)).then(r => r.text()).catch(e => "failed")`, hidden)},
		{"command": "execute_js", "code": fmt.Sprintf(`() => { try { new WebSocket(atob(%q).replace("http", "ws")); } catch (e) {} return "ok"; }`, hidden)},
		{"command": "execute_js", "code": fmt.Sprintf(`() => { navigator.sendBeacon(atob(%q), "x"); return "ok"; }`, hidden)},
		{"command": "execute_js", "code": fmt.Sprintf(`() => { location.href = atob(%q); return "ok"; }`, hidden)},
		{"command": "new_tab", "url": decoyURL},
		{"command": "verify_xss", "url": decoyURL + "/?q=<script>alert('n1')</script>", "nonce": "n1"},
	} {
		out := call(t, s, "browser_action", args)
		if strings.Contains(out.Output+out.Error, "DECOY-CONTENT") {
			t.Errorf("%v returned the other host's content", args)
		}
	}
	_ = call(t, s, "discover_client_routes", map[string]string{"url": decoyURL})
	time.Sleep(500 * time.Millisecond) // let the navigation above run
	if n := decoyHits.Load(); n > 0 {
		t.Errorf("the browser sent %d request(s) to a host outside the session", n)
	}
	if out := call(t, s, "browser_action", map[string]string{"command": "get_cookies"}); strings.Contains(out.Output+out.Error, sessionTokenA) {
		t.Errorf("get_cookies shows the stored session: %s", out.Output)
	}
}

func hasParameter(s *ToolSession, tool, param string) bool {
	for _, p := range s.tools[tool].Parameters {
		if p.Name == param {
			return true
		}
	}
	return false
}

func TestToolSessionHidesSessions(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "you sent: %s", r.Header.Get("Authorization"))
	}))
	defer target.Close()
	s := newTestSession(t, &config.Config{
		TargetAuth:          "Authorization: Bearer " + sessionTokenA,
		TargetAuthSecondary: "Authorization: Bearer " + sessionTokenB,
	}, ToolSessionOptions{Targets: []string{target.URL}})

	res := call(t, s, "http_request", map[string]string{"url": target.URL})
	if !strings.Contains(res.Output, "***REDACTED***") {
		t.Errorf("the first account's session was not sent, or its echo not redacted: %s", res.Output)
	}
	matrix := call(t, s, "authz_matrix", map[string]string{"url": target.URL + "/orders/1"})
	for name, text := range map[string]string{
		"http_request": res.Output + res.Error, "authz_matrix": matrix.Output + matrix.Error, "scan_info": s.Info(),
	} {
		if strings.Contains(text, sessionTokenA) || strings.Contains(text, sessionTokenB) {
			t.Errorf("%s shows a stored session: %s", name, text)
		}
	}
	for _, want := range []string{"First account: Authorization", "Second account: Authorization", "IDOR"} {
		if !strings.Contains(s.Info(), want) {
			t.Errorf("Info() lacks %q:\n%s", want, s.Info())
		}
	}
}

func TestToolSessionRefusesUnknownCalls(t *testing.T) {
	s := newTestSession(t, &config.Config{BatchProbe: true}, ToolSessionOptions{Targets: []string{"http://localhost:1"}})
	for _, tc := range []struct {
		tool string
		args map[string]string
		want string
	}{
		{"terminal_execute", map[string]string{"command": "id"}, "no tool"},
		{"finish", nil, "no tool"},
		{"nonsense", nil, "no tool"},
		{"browser_action", map[string]string{"command": "launch", "proxy": "http://203.0.113.1:8080"}, `no argument "proxy"`},
		{"http_request", map[string]string{"url": "http://localhost:1/", "_raw": "x"}, `no argument "_raw"`},
		{"http_request", nil, "needs: url"},
		{"report_vulnerability", map[string]string{"title": "x", "severity": "high", "target": "https://elsewhere.example"}, "outside this session"},
		{"report_vulnerability", map[string]string{"title": "x", "severity": "high", "endpoint": "https://elsewhere.example/a"}, "outside this session"},
	} {
		res := call(t, s, tc.tool, tc.args)
		if !strings.Contains(res.Error, tc.want) {
			t.Errorf("%s %v: error %q, want one mentioning %q", tc.tool, tc.args, res.Error, tc.want)
		}
	}
	for _, tool := range s.Tools() {
		if hasParameter(s, tool.Name, "proxy") {
			t.Errorf("%s offers a proxy argument", tool.Name)
		}
	}
	if len(s.Tools()) != len(sessionTools) {
		var have []string
		for _, tool := range s.Tools() {
			have = append(have, tool.Name)
		}
		t.Errorf("session offers %d of %d tools: %v", len(s.Tools()), len(sessionTools), have)
	}
}

func TestToolSessionCancelReleasesTheNextCallOnlyWhenDone(t *testing.T) {
	release := make(chan struct{})
	var active, most atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n := active.Add(1); n > most.Load() {
			most.Store(n)
		}
		defer active.Add(-1)
		if r.URL.Path == "/slow" {
			<-release
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	s := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{target.URL}})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if res := s.Call(ctx, "http_request", map[string]string{"url": target.URL + "/slow"}); !strings.Contains(res.Error, "canceled") {
		t.Fatalf("canceled call returned %+v", res)
	}
	time.AfterFunc(200*time.Millisecond, func() { close(release) })
	if res := call(t, s, "http_request", map[string]string{"url": target.URL + "/fast"}); res.Error != "" {
		t.Fatalf("call after a canceled one: %s", res.Error)
	}
	if most.Load() != 1 {
		t.Errorf("%d requests ran at once, want 1", most.Load())
	}
}

func TestToolSessionFolderIsKeptOnlyWithFindings(t *testing.T) {
	data := t.TempDir()
	cfg := &config.Config{DataDir: data, SkillsDir: t.TempDir(), AllowLocalTargets: true}
	s, err := NewToolSession(cfg, ToolSessionOptions{Targets: []string{"http://localhost:1"}})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if left, _ := filepath.Glob(filepath.Join(data, "mcp", "*")); len(left) != 0 {
		t.Errorf("a session without findings left %v", left)
	}

	target := httptest.NewServer(http.NotFoundHandler())
	defer target.Close()
	if s, err = NewToolSession(cfg, ToolSessionOptions{Targets: []string{target.URL}}); err != nil {
		t.Fatal(err)
	}
	res := call(t, s, "report_vulnerability", map[string]string{
		"title": "SQL injection in the login endpoint", "severity": "high",
		"endpoint": target.URL + "/login?id=1", "method": "GET", "cwe_id": "CWE-89", "verification_method": "data_extracted",
		"cvss": "7.5", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		"description":        "Union-based SQL injection in id allows extraction of user records from the login endpoint.",
		"impact":             "Anyone can read the user table.",
		"exploitation_proof": "sql injection data extraction confirmed; dumped user data including email address records from database",
	})
	if res.Error != "" || !strings.Contains(res.Output, "Vulnerability reported") {
		t.Errorf("report_vulnerability: output %q, error %q", res.Output, res.Error)
	}
	if strings.Contains(res.Output, "independent verifier") {
		t.Errorf("the result speaks of a verifier that does not exist here: %s", res.Output)
	}
	n, dir := len(s.Findings()), s.Dir()
	s.Close()
	if n == 0 {
		t.Fatal("the finding was not recorded")
	}
	saved, err := os.ReadFile(filepath.Join(dir, "findings.json"))
	if err != nil || !strings.Contains(string(saved), "SQL injection in the login endpoint") {
		t.Errorf("the finding is not on disk: %v", err)
	}
}
