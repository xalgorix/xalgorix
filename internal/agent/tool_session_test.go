package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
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
		directory, _, _ := strings.Cut(url, "?")
		lfiBatch, _ := json.Marshal([]map[string]string{{"url": directory}})
		return map[string][]map[string]string{
			"http_request":          {{"url": url}, {"url": url, "method": "POST", "body": "x=1"}},
			"authz_matrix":          {{"url": url}},
			"batch_probe":           {{"class": "sqli", "targets": string(batch)}, {"class": "ssti", "targets": string(batch)}, {"class": "lfi", "targets": string(lfiBatch)}},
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
	for time.Now().Before(deadline) && (pageHits.Load() == 0 || !strings.Contains(seen, "--allow-host")) {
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

// A canceled request is dropped at once and does not hold up the next call.
func TestToolSessionCancelEndsASlowRequest(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			<-r.Context().Done() // until the client gives up
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	s := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{target.URL}})

	for name, args := range map[string]map[string]string{
		"http_request": {"url": target.URL + "/slow"},
		"verify_ssti":  {"url": target.URL + "/slow?q=1", "parameter": "q"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		res := s.Call(ctx, name, args)
		cancel()
		if !strings.Contains(res.Error, "canceled") {
			t.Fatalf("canceled %s returned %+v", name, res)
		}
		began := time.Now()
		if res := call(t, s, "http_request", map[string]string{"url": target.URL}); res.Error != "" {
			t.Fatalf("call after a canceled %s: %s", name, res.Error)
		}
		if took := time.Since(began); took > 5*time.Second {
			t.Errorf("the call after a canceled %s waited %s", name, took)
		}
	}
}

// A canceled check stops sending, instead of working through its list.
func TestToolSessionCancelStopsRequests(t *testing.T) {
	var hits atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 2 {
			cancel()
			time.Sleep(200 * time.Millisecond) // let the cancel arrive first
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	s := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{target.URL}})

	res := s.Call(ctx, "verify_ssti", map[string]string{"url": target.URL + "/?q=1", "parameter": "q"})
	if !strings.Contains(res.Error, "canceled") {
		t.Fatalf("canceled call returned %+v", res)
	}
	// The next call starts only once the canceled one has ended.
	before := hits.Load()
	if res := call(t, s, "http_request", map[string]string{"url": target.URL}); res.Error != "" {
		t.Fatalf("call after a canceled one: %s", res.Error)
	}
	if before != 2 || hits.Load() != 3 {
		t.Errorf("target got %d requests before and %d after the next call, want 2 and 3", before, hits.Load())
	}
}

// hangingPage serves a page whose script never gives the browser back, which
// makes browser actions without a time limit wait forever.
func hangingPage(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<h1>page</h1>")
		if r.URL.Path == "/hang" {
			_, _ = io.WriteString(w, "<script>setTimeout(() => { for (;;) {} }, 1500)</script>")
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// Giving up on a stuck browser action must free the session, and the browser
// must start again afterwards.
func TestToolSessionCancelFreesAStuckBrowser(t *testing.T) {
	target := hangingPage(t)
	s := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{target}})
	s.grace = 2 * time.Second
	if res := call(t, s, "browser_action", map[string]string{"command": "launch", "url": target + "/hang"}); res.Error != "" {
		t.Fatalf("launch: %s", res.Error)
	}
	time.Sleep(1500 * time.Millisecond) // the page is stuck from here on

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if res := s.Call(ctx, "browser_action", map[string]string{"command": "get_html"}); !strings.Contains(res.Error, "canceled") {
		t.Fatalf("a stuck action returned %+v", res)
	}
	began := time.Now()
	if res := call(t, s, "browser_action", map[string]string{"command": "launch", "url": target}); res.Error != "" {
		t.Fatalf("launch after a stuck action: %s", res.Error)
	}
	if took := time.Since(began); took > 30*time.Second {
		t.Errorf("the session was blocked for %s", took)
	}
}

// A call given up on is interrupted after the grace period unless it ended.
// It releases the session's slot only after it is marked over, which waits
// for an interrupt in progress, so the interrupt never reaches the next call.
func TestSessionCallInterruptStaysWithItsCall(t *testing.T) {
	t.Parallel()
	over := newSessionCall()
	over.end()
	over.interrupt(func() { t.Error("a call that was over was interrupted") })

	running := newSessionCall()
	stopped := false
	running.interrupt(func() { stopped = true })
	if !stopped {
		t.Error("a running call was not interrupted")
	}

	busy := newSessionCall()
	inStop, release := make(chan struct{}), make(chan struct{})
	go busy.interrupt(func() { close(inStop); <-release })
	<-inStop
	ended := make(chan struct{})
	go func() { busy.end(); close(ended) }()
	select {
	case <-ended:
		t.Fatal("the call was marked over while its interrupt was still running")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the call was not marked over after its interrupt")
	}
	select {
	case <-busy.ended:
	default:
		t.Error("ended is still open after end")
	}
}

func TestToolSessionCloseEndsAStuckBrowser(t *testing.T) {
	target := hangingPage(t)
	s := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{target}})
	s.grace = 2 * time.Second
	if res := call(t, s, "browser_action", map[string]string{"command": "launch", "url": target + "/hang"}); res.Error != "" {
		t.Fatalf("launch: %s", res.Error)
	}
	time.Sleep(1500 * time.Millisecond)
	stuck := make(chan struct{})
	go func() {
		defer close(stuck)
		s.Call(context.Background(), "browser_action", map[string]string{"command": "get_html"})
	}()
	time.Sleep(300 * time.Millisecond)
	began := time.Now()
	s.Close()
	if took := time.Since(began); took > 15*time.Second {
		t.Errorf("Close took %s", took)
	}
	<-stuck
}

// Whatever starts the browser, its pages open signed in, and a page's script
// can't read the session out.
func TestToolSessionBrowserStartsSignedIn(t *testing.T) {
	var last atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/page" {
			c, _ := r.Cookie("sid")
			last.Store(c != nil && c.Value == sessionTokenA)
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<h1>page</h1>`)
	}))
	defer target.Close()
	cfg := &config.Config{TargetAuth: "Cookie: sid=" + sessionTokenA + "; XSRF-TOKEN=readable-by-scripts-1"}
	s := newTestSession(t, cfg, ToolSessionOptions{Targets: []string{target.URL}})

	page := target.URL + "/page"
	for name, calls := range map[string][]map[string]string{
		"launch with a URL": {{"command": "launch", "url": page}},
		"launch, then goto": {{"command": "launch"}, {"command": "goto", "url": page}},
		"no command":        {{"url": page}},
		"route discovery":   {{"url": page}},
	} {
		last.Store(false)
		tool := "browser_action"
		if name == "route discovery" {
			tool = "discover_client_routes"
		}
		for _, args := range calls {
			if res := call(t, s, tool, args); res.Error != "" {
				t.Fatalf("%s: %s", name, res.Error)
			}
		}
		if last.Load() != true {
			t.Errorf("%s: the page was requested signed out", name)
		}
		res := call(t, s, "browser_action", map[string]string{"command": "execute_js", "code": "() => btoa(document.cookie)"})
		if strings.Contains(res.Output, base64.StdEncoding.EncodeToString([]byte("sid="))[:4]) || !strings.Contains(res.Output, base64.StdEncoding.EncodeToString([]byte("XSRF"))[:5]) {
			t.Errorf("%s: a script should read the CSRF token and not the session: %s", name, res.Output)
		}
		call(t, s, "browser_action", map[string]string{"command": "close"})
	}
}

// http_request can send as either account or as nobody, without the caller
// seeing a session.
func TestToolSessionAccounts(t *testing.T) {
	who := func(r *http.Request) string {
		switch r.Header.Get("Authorization") {
		case "Bearer " + sessionTokenA:
			return "alice"
		case "Bearer " + sessionTokenB:
			return "bob"
		case "":
			return "nobody"
		}
		return "mixed-up"
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "signed in: "+who(r))
	}))
	defer target.Close()
	s := newTestSession(t, &config.Config{
		TargetAuth:          "Authorization: Bearer " + sessionTokenA,
		TargetAuthSecondary: "Authorization: Bearer " + sessionTokenB,
	}, ToolSessionOptions{Targets: []string{target.URL}})
	for _, tc := range [][2]string{{"", "alice"}, {"second", "bob"}, {"none", "nobody"}, {"first", "alice"}, {"", "alice"}} {
		args := map[string]string{"url": target.URL}
		if tc[0] != "" {
			args["account"] = tc[0]
		}
		if res := call(t, s, "http_request", args); !strings.Contains(res.Output, "signed in: "+tc[1]) {
			t.Errorf("account %q: %s%s, want %s", tc[0], res.Output, res.Error, tc[1])
		}
	}
	if res := call(t, s, "http_request", map[string]string{"url": target.URL, "account": "admin"}); !strings.Contains(res.Error, "first, second, none") {
		t.Errorf("unknown account: %+v", res)
	}

	one := newTestSession(t, &config.Config{TargetAuth: "Authorization: Bearer " + sessionTokenA}, ToolSessionOptions{Targets: []string{target.URL}})
	if res := call(t, one, "http_request", map[string]string{"url": target.URL, "account": "second"}); !strings.Contains(res.Error, "no second account") {
		t.Errorf("missing second account: %+v", res)
	}
	none := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{target.URL}})
	if hasParameter(none, "http_request", "account") {
		t.Error("http_request offers accounts though none is set up")
	}
}

// A finding is verified on what an engine check recorded, never on the
// caller's word.
func TestToolSessionVerifiesOnlyWhatItProved(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		switch {
		case r.URL.Path == "/busy/1" && auth == "":
			http.Error(w, "slow down", http.StatusTooManyRequests)
		case r.URL.Path == "/open/1" || r.URL.Path == "/busy/1":
			_, _ = io.WriteString(w, "the same page for everyone, signed in or not, with some more text to be long enough")
		case auth == "":
			http.Error(w, "sign in", http.StatusUnauthorized)
		case r.URL.Path == "/orders/1":
			_, _ = io.WriteString(w, `{"order":1,"owner":"alice","address":"1 Main Street"}`)
		default: // each account sees only its own name
			_, _ = io.WriteString(w, strings.Repeat("profile page ", 20)+auth[len(auth)-3:])
		}
	}))
	defer target.Close()
	s := newTestSession(t, &config.Config{
		TargetAuth:          "Authorization: Bearer " + sessionTokenA,
		TargetAuthSecondary: "Authorization: Bearer " + sessionTokenB,
	}, ToolSessionOptions{Targets: []string{target.URL}})

	report := func(path, title, cwe, proof, lead string) tools.Result {
		args := map[string]string{
			"title": title, "severity": "high", "cwe_id": cwe, "endpoint": path, "method": "GET",
			"description": title, "exploitation_proof": proof, "verification_method": "data_extracted",
		}
		if lead != "" {
			args["hypothesis_id"] = lead
		}
		res := call(t, s, "report_vulnerability", args)
		if res.Error != "" || res.Metadata["vuln_id"] == nil {
			t.Fatalf("report %s was not saved: %+v", path, res)
		}
		return res
	}
	res := report("/search", "SQL injection in q", "CWE-89",
		"I extracted the users table through q: alice@example.com, bob@example.com. Response dumped user data including password hashes.", "")
	if res.Metadata["verified"] != false || !strings.Contains(res.Output, "none of the checks here has proven it") {
		t.Errorf("a claim without any request counts as verified: %s", res.Output)
	}

	lead := func(path string) string {
		out := call(t, s, "authz_matrix", map[string]string{"url": target.URL + path, "parameter": "id"})
		if out.Error != "" {
			t.Fatalf("authz_matrix %s: %s", path, out.Error)
		}
		for _, h := range s.agent.ledger().All() {
			if h.Endpoint == path && h.Role == "role-b" {
				return h.ID
			}
		}
		return ""
	}
	const claim = "The second account got the first account's data: owner alice, address 1 Main Street"
	id := lead("/orders/1")
	if id == "" {
		t.Fatal("authz_matrix recorded no lead for a real IDOR")
	}
	if res := report("/orders/1", "IDOR on orders", "CWE-639", claim, id); res.Metadata["verified"] != true {
		t.Errorf("an IDOR authz_matrix proved is not verified: %s", res.Output)
	}
	if id := lead("/open/1"); id != "" {
		t.Errorf("a public page was recorded as one account reaching another's data (%s)", id)
	}
	if res := report("/busy/1", "IDOR on busy", "CWE-639", claim, lead("/busy/1")); res.Metadata["verified"] != false {
		t.Errorf("a page whose signed-out answer is unknown counts as proof: %s", res.Output)
	}
	if res := report("/profile/1", "IDOR on profile", "CWE-639", claim, lead("/profile/1")); res.Metadata["verified"] != false {
		t.Errorf("answers that differ between the accounts count as proof: %s", res.Output)
	}
}

func TestToolSessionReportNamesTheRightTarget(t *testing.T) {
	s := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{"https://a.example.com", "https://b.example.com"}})
	args := map[string]string{
		"title": "SQL injection in id", "severity": "high", "cwe_id": "CWE-89", "endpoint": "/login?id=1", "method": "GET",
		"description": "SQL injection in id", "verification_method": "error_based",
		"exploitation_proof": "id=1' returned: You have an error in your SQL syntax near '1' at line 1",
	}
	if res := call(t, s, "report_vulnerability", args); !strings.Contains(res.Error, "needs target") {
		t.Errorf("a report that fits two targets was accepted: %+v", res)
	}
	args["endpoint"] = "https://b.example.com/login?id=1"
	if res := call(t, s, "report_vulnerability", args); res.Error != "" || len(s.Findings()) != 1 {
		t.Fatalf("report: %+v", res)
	}
	if got := s.Findings()[0].Target; got != "https://b.example.com" {
		t.Errorf("saved under target %q", got)
	}
}

// An allowed page host can be opened, also on the target's own machine with
// another port, but not tested.
func TestToolSessionPageHostsAreOnlyOpened(t *testing.T) {
	var payloads atomic.Int32
	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			payloads.Add(1)
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<h1>login page</h1>")
	}))
	defer login.Close()
	s := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{"http://127.0.0.1:1"}, PageHosts: []string{login.URL}})
	for _, args := range []map[string]string{{"command": "launch", "url": login.URL}, {"command": "goto", "url": login.URL}, {"command": "new_tab", "url": login.URL}} {
		if res := call(t, s, "browser_action", args); res.Error != "" {
			t.Errorf("%s was refused: %s", args["command"], res.Error)
		}
	}
	for _, args := range []map[string]string{
		{"command": "verify_xss", "url": login.URL + "/?q=<script>alert('n1')</script>", "nonce": "n1"},
		{"url": login.URL + "/?q=<script>alert('n1')</script>", "nonce": "n1"},
		{"command": "verify_path_template_xss", "url": login.URL + "/x?y=1"},
	} {
		if res := call(t, s, "browser_action", args); !strings.Contains(res.Error, "allowed only for pages") {
			t.Errorf("%v on a page host: %+v", args, res)
		}
	}
	if payloads.Load() != 0 {
		t.Errorf("%d payloads reached the page host", payloads.Load())
	}
}

func TestToolSessionNamesOtherAPIHosts(t *testing.T) {
	spec := filepath.Join(t.TempDir(), "openapi.json")
	if err := os.WriteFile(spec, []byte(`{"openapi":"3.0.0","info":{"title":"x","version":"1"},"servers":[{"url":"https://deploy:S3cretBasicPw@api.shop.example/v1"},{"url":"https://app.shop.example"}],
		"paths":{"/orders/{id}":{"get":{"responses":{"200":{"description":"ok"}}}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newTestSession(t, &config.Config{ScanContext: spec}, ToolSessionOptions{Targets: []string{"https://app.shop.example"}})
	info := s.Info()
	if strings.Contains(info, "S3cretBasicPw") {
		t.Errorf("Info() shows the password in the API description:\n%s", info)
	}
	if !strings.Contains(info, "not targets: https://api.shop.example. ") || !strings.Contains(info, "/orders/{id}") {
		t.Errorf("Info() does not name the API's own host as out of reach:\n%s", info)
	}
}

// The caller cannot run a tool that is not in its list.
func TestToolSessionTextsNameOnlyItsTools(t *testing.T) {
	s := newTestSession(t, &config.Config{BatchProbe: true}, ToolSessionOptions{Targets: []string{"http://localhost:1"}})
	for _, other := range s.agent.registry.VisibleToolSnapshots() {
		if _, ok := sessionTools[other.Name]; ok || !strings.Contains(other.Name, "_") {
			continue
		}
		for _, tool := range s.Tools() {
			text := tool.Description
			for _, p := range tool.Parameters {
				text += "\n" + p.Description
			}
			if strings.Contains(text, other.Name) {
				t.Errorf("%s mentions %s, which the session does not have", tool.Name, other.Name)
			}
		}
	}
	if res := call(t, s, "authz_matrix", map[string]string{"url": "http://localhost:1/"}); !strings.Contains(res.Error, "XALGORIX_TARGET_AUTH") {
		t.Errorf("authz_matrix without an account: %+v", res)
	}
}

func TestRedactCutSecrets(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLW9mLWFsaWNl"
	for name, tc := range map[string]struct{ text, want string }{
		"cut by a tool":     {"sid = " + jwt[:60] + "...\n", "sid = " + redacted + "...\n"},
		"cut at the end":    {"sid = " + jwt[:30], "sid = " + redacted},
		"another token":     {"got eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJib2IifQ.c2ln", "got eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJib2IifQ.c2ln"},
		"twice":             {jwt[:20] + " " + jwt[:40] + `"`, redacted + " " + redacted + `"`},
		"too short to tell": {"eyJhbGciOiJ", "eyJhbGciOiJ"},
	} {
		if got := redactCutSecrets(tc.text, []string{"short", jwt}); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	if got := secretParts([]string{"consent=accepted; theme=dark-mode; back=https://app.example.com/; sid=a1b2c3d4e5"}); len(got) != 1 || got[0] != "a1b2c3d4e5" {
		t.Errorf("secretParts = %q, want only the session id", got)
	}
	if got := secretParts([]string{"Basic " + base64.StdEncoding.EncodeToString([]byte("admin:password"))}); slices.Contains(got, "password") {
		t.Errorf("secretParts = %q, which would blank the word password everywhere", got)
	}
	for value, want := range map[string]string{
		"Basic " + base64.StdEncoding.EncodeToString([]byte("alice:S3cretBasicPw")): "S3cretBasicPw",
		"Basic " + base64.StdEncoding.EncodeToString([]byte("alice:letmeinplease")): "letmeinplease",
		"Bearer a1b2/c3d4/e5f6": `a1b2\/c3d4\/e5f6`,
	} {
		if got := secretParts([]string{value}); !slices.Contains(got, want) {
			t.Errorf("secretParts(%q) = %q, want %q in it", value, got, want)
		}
	}
}

// A site may give a signed-in visitor a new session at any time.
func TestToolSessionHidesARenewedSession(t *testing.T) {
	const renewed = "renewed-7f3e9a1c5b"
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: renewed, Path: "/", HttpOnly: true})
		http.SetCookie(w, &http.Cookie{Name: "lang", Value: "de", Path: "/"})
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<h1 id="sid">page</h1>`)
	}))
	defer target.Close()
	s := newTestSession(t, &config.Config{TargetAuth: "Cookie: sid=" + sessionTokenA}, ToolSessionOptions{Targets: []string{target.URL}})
	if res := call(t, s, "browser_action", map[string]string{"command": "launch", "url": target.URL}); res.Error != "" {
		t.Fatal(res.Error)
	}
	for name, args := range map[string]map[string]string{
		"http_request": {"url": target.URL}, "browser_action": {"command": "get_cookies"},
	} {
		res := call(t, s, name, args)
		if strings.Contains(res.Output+res.Error, renewed) {
			t.Errorf("%s shows the new session: %s", name, res.Output)
		}
		if !strings.Contains(res.Output, "sid") || !strings.Contains(res.Output, "HttpOnly") || !strings.Contains(res.Output, "de") {
			t.Errorf("%s hides more than the session: %s", name, res.Output)
		}
	}
}

// The setting for local targets does not open this machine to a session that
// names none.
func TestToolSessionLocalSettingNeedsALocalTarget(t *testing.T) {
	cfg := func() *config.Config { return &config.Config{} }
	if s := newTestSession(t, cfg(), ToolSessionOptions{Targets: []string{"https://app.example.com"}}); s.agent.localGuard.AllowLocalTargets {
		t.Error("a session without a local target may reach this machine")
	}
	if s := newTestSession(t, cfg(), ToolSessionOptions{Targets: []string{"http://127.0.0.1:8080"}}); !s.agent.localGuard.AllowLocalTargets {
		t.Error("a session with a local target may not reach it")
	}
}

// WebRTC sends UDP by itself, so a proxy setting alone does not hold it.
func TestToolSessionBrowserSendsNoUDP(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Skip(err)
	}
	defer listener.Close()
	var packets atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := listener.ReadFrom(buf); err != nil {
				return
			}
			packets.Add(1)
		}
	}()
	port := listener.LocalAddr().(*net.UDPAddr).Port
	servers := []string{fmt.Sprintf("stun:127.0.0.1:%d", port)}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ip, ok := a.(*net.IPNet); ok && ip.IP.To4() != nil && !ip.IP.IsLoopback() {
			servers = append(servers, fmt.Sprintf("stun:%s:%d", ip.IP, port))
		}
	}
	urls, _ := json.Marshal(servers)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<h1>page</h1>")
	}))
	defer target.Close()
	s := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{target.URL}})
	if res := call(t, s, "browser_action", map[string]string{"command": "launch", "url": target.URL}); res.Error != "" {
		t.Fatal(res.Error)
	}
	res := call(t, s, "browser_action", map[string]string{"command": "execute_js", "code": fmt.Sprintf(`async () => {
		const c = new RTCPeerConnection({iceServers: [{urls: %s}]});
		c.createDataChannel("x");
		await c.setLocalDescription(await c.createOffer());
		await new Promise(r => setTimeout(r, 3000));
		return "offered";
	}`, urls)})
	if !strings.Contains(res.Output, "offered") {
		t.Fatalf("the page could not use WebRTC, so this proves nothing: %+v", res)
	}
	if n := packets.Load(); n > 0 {
		t.Errorf("the browser sent %d UDP packets past the proxy", n)
	}
}

// A page cannot save files, and the browser uses a profile folder of its own,
// which it does not leave behind.
func TestToolSessionBrowserSavesNoFiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	tmp, err := os.MkdirTemp("/tmp", "x") // Chromium needs a short path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })
	t.Setenv("TMPDIR", tmp)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<h1>page</h1>")
	}))
	defer target.Close()
	s := newTestSession(t, &config.Config{}, ToolSessionOptions{Targets: []string{target.URL}})
	if res := call(t, s, "browser_action", map[string]string{"command": "launch", "url": target.URL}); res.Error != "" {
		t.Fatal(res.Error)
	}
	res := call(t, s, "browser_action", map[string]string{"command": "execute_js", "code": `async () => {
		const a = document.createElement("a");
		a.href = URL.createObjectURL(new Blob(["echo hi"]));
		a.download = "zzdownload.sh";
		document.body.append(a);
		a.click();
		await new Promise(r => setTimeout(r, 2000));
		return "clicked";
	}`})
	if !strings.Contains(res.Output, "clicked") {
		t.Fatalf("the link was not clicked: %+v", res)
	}
	_ = filepath.WalkDir(home, func(path string, d os.DirEntry, err error) error {
		if err == nil && strings.Contains(d.Name(), "zzdownload") {
			t.Errorf("the page saved %s", path)
		}
		return nil
	})
	if left, _ := filepath.Glob(filepath.Join(home, ".config", "*", "Default")); len(left) > 0 {
		t.Errorf("the browser used the person's own profile: %s", left)
	}
	s.Close()
	left := []string{"?"}
	for i := 0; i < 60 && len(left) > 0; i++ { // a slow disk takes its time
		if left, _ = filepath.Glob(filepath.Join(tmp, "browser-profile-*")); len(left) > 0 {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if len(left) > 0 {
		t.Errorf("the browser left its profile behind: %s", left)
	}
}

// get_cookies shows a long value by its first 80 characters.
func TestToolSessionHidesLongCookies(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<h1>page</h1>")
	}))
	defer target.Close()
	token := strings.Repeat("a1B2c3D4e5", 14)
	s := newTestSession(t, &config.Config{TargetAuth: "Cookie: sid=" + token}, ToolSessionOptions{Targets: []string{target.URL}})
	if res := call(t, s, "browser_action", map[string]string{"command": "launch", "url": target.URL}); res.Error != "" {
		t.Fatal(res.Error)
	}
	res := call(t, s, "browser_action", map[string]string{"command": "get_cookies"})
	if !strings.Contains(res.Output, "sid") || strings.Contains(res.Output, token[:16]) {
		t.Errorf("get_cookies: %s", res.Output)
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
