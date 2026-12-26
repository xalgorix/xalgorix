package agent

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	oobsrv "github.com/xalgord/xalgorix/v4/internal/oob"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// xssPages serves pages that repeat q without running it, and pages that do
// run it.
func xssPages(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("q")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/title":
			fmt.Fprintf(w, "<title>%s</title>", html.EscapeString(q))
		case "/logs":
			_, _ = io.WriteString(w, `<title>Shop</title><script>console.log("page view", location.href, new URLSearchParams(location.search).get("q"))</script>`)
		case "/vulnerable":
			fmt.Fprintf(w, "<title>Shop</title>%s", q)
		default:
			_, _ = io.WriteString(w, "<title>Shop</title>nothing here")
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestToolSessionXSSNeedsARunningPayload(t *testing.T) {
	base := xssPages(t)
	const script = "<script>alert('XV-8f3a')</script>"
	get := func(path, payload string) map[string]string {
		return map[string]string{"command": "verify_xss", "nonce": "XV-8f3a", "parameter": "q", "url": base + path + "?q=" + url.QueryEscape(payload)}
	}
	type check struct {
		name string
		args map[string]string
		want bool
	}
	run := func(t *testing.T, checks []check) *ToolSession {
		t.Parallel()
		s := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{base}})
		if res := call(t, s, "browser_action", map[string]string{"command": "launch", "url": base + "/"}); res.Error != "" {
			t.Skipf("no browser here: %s", res.Error)
		}
		for _, c := range checks {
			res := call(t, s, "browser_action", c.args)
			if got, _ := res.Metadata["xss_confirmed"].(bool); got != c.want || res.Error != "" {
				t.Errorf("%s: confirmed=%v, want %v: %s%s", c.name, got, c.want, res.Output, res.Error)
			}
		}
		return s
	}
	t.Run("repeated", func(t *testing.T) {
		run(t, []check{
			{"static page", get("/static", script), false},
			{"escaped title", get("/title", script), false},
			{"title that is the marker", get("/title", "XV-8f3a"), false},
			{"page logs its address", get("/logs", script), false},
			{"escaped title after POST", map[string]string{"command": "verify_xss", "nonce": "XV-8f3a", "url": base + "/title", "data": "q=" + url.QueryEscape(script)}, false},
		})
	})
	t.Run("ran", func(t *testing.T) {
		run(t, []check{
			{"dialog", get("/vulnerable", script), true},
			{"console", get("/vulnerable", "<script>console.log('XV-8f3a')</script>"), true},
			{"window.__xss", get("/vulnerable", "<script>window.__xss='XV-8f3a'</script>"), true},
			{"window.name", get("/vulnerable", "<script>window.name='XV-8f3a'</script>"), true},
			{"title", get("/vulnerable", "<script>document.title='XV-8f3a'</script>"), true},
			{"dialog after POST", map[string]string{"command": "verify_xss", "nonce": "XV-8f3a", "url": base + "/vulnerable", "data": "q=" + url.QueryEscape(script)}, true},
		})
	})
	t.Run("left behind", func(t *testing.T) {
		s := run(t, nil)
		// A marker the caller left behind is not the payload's.
		call(t, s, "browser_action", map[string]string{"command": "execute_js", "code": "() => { window.name = 'XV-8f3a'; window.__xss = 'XV-8f3a'; return 1 }"})
		for _, args := range []map[string]string{get("/static", script), {"command": "verify_xss", "nonce": "XV-8f3a"}} {
			if res := call(t, s, "browser_action", args); res.Metadata["xss_confirmed"] == true {
				t.Errorf("a marker set through execute_js counts: %s", res.Output)
			}
		}
	})
}

// Two sessions run at once when an assistant has two chats open. Each has the
// extension, and page_agent also works without it.
func TestToolSessionMenusInParallelSessions(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<title>Shop</title><nav><a href="/orders">Orders</a></nav><button id="m">Menu</button>`)
	}))
	defer srv.Close()
	s := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{srv.URL}})
	if res := call(t, s, "browser_action", map[string]string{"command": "launch", "url": srv.URL + "/"}); res.Error != "" {
		t.Skipf("no browser here: %s", res.Error)
	}
	for _, c := range []struct {
		args map[string]string
		want string
	}{
		{map[string]string{"command": "discover_menus"}, "Orders"},
		{map[string]string{"command": "get_element_state", "id": "@xpa1"}, "xpa1"},
		{map[string]string{"command": "wait_element", "selector": "#m", "timeout": "3"}, "succeeded"},
	} {
		if res := call(t, s, "page_agent", c.args); res.Error != "" || !strings.Contains(res.Output, c.want) {
			t.Errorf("%v: want %q, got %s%s", c.args, c.want, res.Output, res.Error)
		}
	}
}

func blindReport(class, cwe, endpoint string) map[string]string {
	return map[string]string{
		"title": class + " in " + endpoint, "severity": "high", "cwe_id": cwe, "endpoint": endpoint, "method": "GET",
		"description": "The server handles an address given by the caller.", "impact": "An attacker can reach internal hosts and might get code execution there.",
		"exploitation_proof": "Out-of-band callback received after the request was sent.", "verification_method": "exploited",
		"poc_description": "Send the address.", "remediation_steps": "Allow only known hosts.",
	}
}

func TestToolSessionBlindProofNeedsBothEnds(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	other := oobsrv.Interaction{Protocol: "http", Method: "GET", OriginAssessed: true, Time: time.Now()}
	self := oobsrv.Interaction{Protocol: "http", Method: "GET", OriginAssessed: true, ScannerOrigin: true, Time: time.Now()}
	dns := oobsrv.Interaction{Protocol: "dns", Time: time.Now()}
	const token = "c9tokenq1"

	for _, c := range []struct {
		name     string
		send     map[string]string
		endpoint string
		hits     []oobsrv.Interaction
		want     bool
		says     string
	}{
		{"opened by the caller", nil, "/import", []oobsrv.Interaction{dns, self}, false, "None of this session's tools"},
		{"opened by a web tool elsewhere", nil, "/import", []oobsrv.Interaction{other}, false, "None of this session's tools"},
		{"sent, only looked up", map[string]string{"url": "/import", "method": "POST", "body": "http://" + token + ".oast.test/"}, "/import", []oobsrv.Interaction{dns, self}, false, "Only a DNS lookup"},
		{"sent and fetched", map[string]string{"url": "/import", "method": "POST", "body": "http://" + token + ".oast.test/"}, "POST /import", []oobsrv.Interaction{dns, other}, true, ""},
		{"sent in the address", map[string]string{"url": "/import?u=http%3A%2F%2F" + token + ".oast.test"}, "/import?u=x", []oobsrv.Interaction{other}, true, ""},
		{"sent, no endpoint named", map[string]string{"url": "/import?u=" + token + ".oast.test"}, "", []oobsrv.Interaction{other}, true, ""},
		{"sent somewhere else", map[string]string{"url": "/search?u=" + token + ".oast.test"}, "/import", []oobsrv.Interaction{other}, false, "sent to /search"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{srv.URL}})
			s.agent.oobSends.created(token)
			s.agent.oobPollFn = func(string) []oobsrv.Interaction { return c.hits }
			if c.send != nil {
				c.send["url"] = srv.URL + c.send["url"]
				if res := call(t, s, "http_request", c.send); res.Error != "" {
					t.Fatal(res.Error)
				}
			}
			res := call(t, s, "verify_oob", map[string]string{"token": token, "vuln_class": "xxe", "endpoint": c.endpoint})
			if got, _ := res.Metadata["oob_confirmed"].(bool); got != c.want || !strings.Contains(res.Output, c.says) {
				t.Errorf("confirmed=%v, want %v with %q: %s%s", got, c.want, c.says, res.Output, res.Error)
			}
			if res := call(t, s, "report_vulnerability", blindReport("Blind XXE", "CWE-611", "/import")); res.Error != "" {
				t.Fatal(res.Error)
			}
			if f := s.Findings(); len(f) != 1 || f[0].Verified != c.want {
				t.Errorf("want one finding with verified=%v, got %+v", c.want, f)
			}
		})
	}
}

// A callback counts as sent only by a call that names the endpoint and
// completed. A call that names no URL, such as a batch_probe list, does not
// say which endpoint received it. A failed request may not have reached the
// target, and authz_matrix reports failed requests only in its output. None
// of them may let verify_oob accept the endpoint it is given.
func TestToolSessionCallbackSendNeedsItsEndpoint(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/drop" {
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = conn.Close()
			}
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	const token = "c9tokenq3"
	other := oobsrv.Interaction{Protocol: "http", Method: "GET", OriginAssessed: true, Time: time.Now()}
	targets, err := json.Marshal([]map[string]string{{"url": srv.URL + "/search?u=http://" + token + ".oast.test/", "parameter": "u"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, tool, endpoint string
		args                 map[string]string
		ran                  bool // the call itself returns no error
	}{
		{"call names no URL", "batch_probe", "/import", map[string]string{"class": "sqli", "targets": string(targets)}, true},
		{"request failed", "http_request", "/drop", map[string]string{"url": srv.URL + "/drop?u=http://" + token + ".oast.test/"}, false},
		{"failure only in the output", "authz_matrix", "/drop", map[string]string{"url": srv.URL + "/drop?u=http://" + token + ".oast.test/"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := &config.Config{BatchProbe: true, TargetAuth: "Cookie: sid=" + sessionTokenA}
			s := newTestSession(t, cfg, ToolSessionOptions{Targets: []string{srv.URL}})
			s.agent.oobSends.created(token)
			s.agent.oobPollFn = func(string) []oobsrv.Interaction { return []oobsrv.Interaction{other} }
			sent := call(t, s, c.tool, c.args)
			if (sent.Error == "") != c.ran {
				t.Fatalf("%s: error %q, want an error: %v", c.tool, sent.Error, !c.ran)
			}
			res := call(t, s, "verify_oob", map[string]string{"token": token, "vuln_class": "blind-ssrf", "endpoint": c.endpoint})
			if got, _ := res.Metadata["oob_confirmed"].(bool); got || !strings.Contains(res.Output, "None of this session's tools") {
				t.Errorf("%s (%s%s) then verify_oob at %s: confirmed=%v: %s%s", c.tool, sent.Output, sent.Error, c.endpoint, got, res.Output, res.Error)
			}
		})
	}
}

// browser_action goes to its url only for some commands. An address in the
// url of any other command, such as get_url, was not sent anywhere.
func TestToolSessionBrowserCallbackNeedsANavigation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "<html><body>ok</body></html>")
	}))
	defer srv.Close()
	const token = "c9tokenq5"
	s := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{srv.URL}})
	s.agent.oobSends.created(token)
	s.agent.oobPollFn = func(string) []oobsrv.Interaction {
		return []oobsrv.Interaction{{Protocol: "http", Method: "GET", OriginAssessed: true, Time: time.Now()}}
	}
	verify := func() tools.Result {
		return call(t, s, "verify_oob", map[string]string{"token": token, "vuln_class": "blind-ssrf", "endpoint": "/import"})
	}
	if res := call(t, s, "browser_action", map[string]string{"command": "launch", "url": srv.URL + "/"}); res.Error != "" {
		t.Skipf("no browser here: %s", res.Error)
	}
	payload := srv.URL + "/import?u=http://" + token + ".oast.test/"
	if res := call(t, s, "browser_action", map[string]string{"command": "get_url", "url": payload}); res.Error != "" {
		t.Fatalf("get_url: %s", res.Error)
	}
	if res := verify(); res.Metadata["oob_confirmed"] == true || !strings.Contains(res.Output, "None of this session's tools") {
		t.Errorf("an address in get_url's ignored url counted as sent: %s%s", res.Output, res.Error)
	}
	if res := call(t, s, "browser_action", map[string]string{"command": "goto", "url": payload}); res.Error != "" {
		t.Fatalf("goto: %s", res.Error)
	}
	if res := verify(); res.Metadata["oob_confirmed"] != true {
		t.Errorf("an address the browser went to did not count: %s%s", res.Output, res.Error)
	}
}

func TestToolSessionSavesProvenBlindFindings(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	const token = "c9tokenq2"
	for _, c := range []struct{ title, cwe, class string }{
		{"SSRF", "CWE-918", "blind-ssrf"},
		{"Server-side request forgery", "CWE-918", "ssrf"},
		{"SSRF", "", "ssrf"},
		{"Blind XSS", "CWE-79", "blind-xss"},
	} {
		s := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{srv.URL}})
		s.agent.oobSends.created(token)
		s.agent.oobPollFn = func(string) []oobsrv.Interaction {
			return []oobsrv.Interaction{{Protocol: "http", Method: "GET", OriginAssessed: true, Time: time.Now()}}
		}
		call(t, s, "http_request", map[string]string{"url": srv.URL + "/fetch?u=http://" + token + ".oast.test/"})
		if res := call(t, s, "verify_oob", map[string]string{"token": token, "vuln_class": c.class, "endpoint": "/fetch"}); res.Metadata["oob_confirmed"] != true {
			t.Fatalf("%s: %s%s", c.class, res.Output, res.Error)
		}
		res := call(t, s, "report_vulnerability", blindReport(c.title, c.cwe, "/fetch"))
		if f := s.Findings(); len(f) != 1 || !f[0].Verified || f[0].Severity == "" {
			t.Errorf("%s: the proven finding is not verified: %s%s", c.class, res.Output, res.Error)
		}
		// The proof belongs to its own route and class.
		call(t, s, "report_vulnerability", blindReport(c.title, c.cwe, "/other"))
		call(t, s, "report_vulnerability", blindReport("Blind XXE", "CWE-611", "/fetch"))
		for _, f := range s.Findings() {
			if f.Verified && (f.Endpoint != "/fetch" || strings.Contains(f.Title, "XXE")) {
				t.Errorf("%s: %q at %s borrowed the proof", c.class, f.Title, f.Endpoint)
			}
		}
	}
}

func TestToolSessionAcceptsAddressesInParameters(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	s := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{srv.URL}})
	report := func(endpoint string) string {
		return s.checkCall("report_vulnerability", blindReport("SSRF", "CWE-918", endpoint))
	}
	for _, endpoint := range []string{"/go?to=https://evil.example/", "GET /go?to=https://evil.example/", "go?to=https://evil.example/", srv.URL + "/go?to=https://evil.example/", "GET " + srv.URL + "/go"} {
		if refusal := report(endpoint); refusal != "" {
			t.Errorf("%s is refused: %s", endpoint, refusal)
		}
	}
	for _, endpoint := range []string{"https://evil.example/x", "GET https://evil.example/x?u=" + srv.URL, "ftp://evil.example/x"} {
		if refusal := report(endpoint); refusal == "" {
			t.Errorf("%s is accepted", endpoint)
		}
	}
	inBand := blindReport("SSRF", "CWE-918", "/go?to=https://evil.example/")
	inBand["exploitation_proof"] = "The response contains the server's own metadata: ami-id ami-0abc, instance-id i-0123456789abcdef0"
	res := call(t, s, "report_vulnerability", inBand)
	if f := s.Findings(); len(f) != 1 || f[0].Target != srv.URL {
		t.Errorf("want one finding for %s, got %+v: %s%s", srv.URL, f, res.Output, res.Error)
	}
}

func TestParseHTTPURLReadsTheSchemeAtTheStart(t *testing.T) {
	for raw, host := range map[string]string{
		"staging.example.com/login?next=https://staging.example.com/": "staging.example.com",
		"127.0.0.1:8080/go?to=https://evil.example/":                  "127.0.0.1:8080",
		"https://example.com/go?to=ftp://evil.example/":               "example.com",
	} {
		if u, err := parseHTTPURL(raw); err != nil || u.Host != host {
			t.Errorf("%s: %v %v, want host %s", raw, u, err, host)
		}
	}
	for _, raw := range []string{"ftp://example.com", "file:///etc/passwd", "HTTPS://example.com", "x+y.z-1://example.com"} {
		if u, err := parseHTTPURL(raw); err == nil {
			t.Errorf("%s is accepted as %v", raw, u)
		}
	}
}

func TestEndpointPath(t *testing.T) {
	for endpoint, want := range map[string]string{
		"/import": "/import", "/import/": "/import", "POST /import?x=1#y": "/import", "import": "/import",
		"https://example.com/import/": "/import", "GET https://example.com/a?u=https://b.example/c": "/a",
		"example.com/import": "/import", "127.0.0.1:8080/import": "/import", "/a%20b": "/a b", "/": "/", "": "/",
	} {
		if got := endpointPath(endpoint); got != want {
			t.Errorf("endpointPath(%q) = %q, want %q", endpoint, got, want)
		}
	}
}

func TestToolSessionHidesHeaderValues(t *testing.T) {
	const login = "Basic Z2F0ZTpzM2NyZXQtZ2F0ZS1wYXNz" // gate:s3cret-gate-pass
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name, values := range r.Header {
			fmt.Fprintf(w, "%s: %s\n", name, strings.Join(values, ","))
		}
		_, _ = io.WriteString(w, "password s3cret-gate-pass, staging build")
	}))
	defer srv.Close()
	// The request itself takes the headers from the global configuration.
	global := config.Get()
	old := global.ScanHeaders
	global.ScanHeaders = []string{"Authorization: " + login, "X-Gate-Key: k3y-4f9a7c21bb", "X-Env: staging", "User-Agent: check/1.0 (nightly-run-7)"}
	t.Cleanup(func() { global.ScanHeaders = old })

	s := newTestSession(t, &config.Config{ScanHeaders: global.ScanHeaders}, ToolSessionOptions{Targets: []string{srv.URL}})
	res := call(t, s, "http_request", map[string]string{"url": srv.URL + "/debug"})
	shown := s.Present(res.Output, res.Error)
	if !strings.Contains(shown, redacted) {
		t.Fatalf("the headers did not reach the server: %s", shown)
	}
	for _, secret := range []string{login, "Z2F0ZTpzM2NyZXQ", "s3cret-gate-pass", "k3y-4f9a7c21bb"} {
		if strings.Contains(shown, secret) {
			t.Errorf("%q is shown: %s", secret, shown)
		}
	}
	for _, plain := range []string{"staging build", "nightly-run-7"} {
		if !strings.Contains(shown, plain) {
			t.Errorf("%q is missing: %s", plain, shown)
		}
	}
}
