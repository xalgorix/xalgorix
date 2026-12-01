package browser

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher/flags"
)

func TestLocalPort(t *testing.T) {
	cases := map[string]int{ // 0 = not a local address
		"127.0.0.1:9222":          9222,
		"127.5.6.7:9222":          9222,
		"[::1]:9222":              9222,
		"[::ffff:127.0.0.1]:9222": 9222,
		"0.0.0.0:9222":            9222,
		"[::]:9222":               9222,
		"[::1%lo]:9222":           9222,
		"localhost:9222":          9222,
		"LocalHost.:9222":         9222,
		"devtools.localhost:9222": 9222,
		"127.0.0.1:09222":         9222,
		"[fe80::1%lo]:9222":       0,
		"example.com:9222":        0,
		"10.0.0.1:9222":           0,
		"192.168.1.10:9222":       0,
		"localhost.example:9222":  0,
		"127.0.0.1:0":             0,
		"127.0.0.1:70000":         0,
		"127.0.0.1:http":          0,
		"127.0.0.1":               0,
		"":                        0,
	}
	for address, want := range cases {
		port, ok := localPort(address)
		if !ok {
			port = 0
		}
		if port != want {
			t.Errorf("localPort(%q) = %d, %v; want %d", address, port, ok, want)
		}
	}
}

func TestDevtoolsPort(t *testing.T) {
	if p, err := devtoolsPort("ws://127.0.0.1:41231/devtools/browser/0d9c"); err != nil || p != 41231 {
		t.Fatalf("devtoolsPort = %d, %v", p, err)
	}
	for _, bad := range []string{"", "ws://127.0.0.1/devtools/browser/x", "ws://127.0.0.1:0/x", "ws://127.0.0.1:70000/x", "%zz"} {
		if _, err := devtoolsPort(bad); err == nil {
			t.Errorf("devtoolsPort(%q) accepted", bad)
		}
	}
}

// Every guard refuses the DevTools port of every live browser on the local
// host, and only while that browser runs; everything else is the scan
// guard's decision.
func TestControlEndpointGuard(t *testing.T) {
	const port = "39222" // unlikely to be a real browser's port in this test run
	inner := func(address string) error {
		if strings.HasPrefix(address, "10.") {
			return errors.New("refused by the scan guard")
		}
		return nil
	}
	a, b := newControlEndpointGuard(inner), newControlEndpointGuard(inner)
	t.Cleanup(func() { a.release(); b.release() })
	if err := b.check("127.0.0.1:" + port); err != nil {
		t.Fatalf("refused before any browser registered the port: %v", err)
	}
	if err := a.refuseDevTools("ws://127.0.0.1:" + port + "/devtools/browser/abc"); err != nil {
		t.Fatal(err)
	}
	for _, g := range []*controlEndpointGuard{a, b} { // b: another scan's browser
		for _, address := range []string{"127.0.0.1:" + port, "localhost:" + port, "[::1]:" + port, "0.0.0.0:" + port, "127.0.0.1:0" + port} {
			if err := g.check(address); !errors.Is(err, errBrowserControlEndpoint) {
				t.Errorf("check(%q) = %v, want the DevTools refusal", address, err)
			}
		}
	}
	for _, address := range []string{"127.0.0.1:39223", "localhost:8080", "example.com:" + port} {
		if err := b.check(address); err != nil {
			t.Errorf("check(%q) = %v, want allowed", address, err)
		}
	}
	if err := b.check("10.1.2.3:80"); err == nil || errors.Is(err, errBrowserControlEndpoint) {
		t.Errorf("scan guard decision not kept: %v", err)
	}

	// The same port registered twice (a stale browser and a new one) stays
	// refused until both are gone; release is idempotent.
	if err := b.refuseDevTools("ws://127.0.0.1:" + port + "/devtools/browser/def"); err != nil {
		t.Fatal(err)
	}
	a.release()
	a.release()
	if err := a.check("127.0.0.1:" + port); !errors.Is(err, errBrowserControlEndpoint) {
		t.Errorf("port released while another browser still uses it: %v", err)
	}
	b.release()
	if err := a.check("127.0.0.1:" + port); err != nil {
		t.Errorf("port still refused after every browser released it: %v", err)
	}
	var none *controlEndpointGuard
	none.release()
	if err := a.refuseDevTools("ws://127.0.0.1/devtools"); err == nil {
		t.Error("refuseDevTools accepted a URL without a port")
	}
}

// browserDevtoolsPort reads the DevTools port Chromium wrote to its profile
// directory (the test's way to learn it; a scanned page has no such access).
func browserDevtoolsPort(t *testing.T, ctxID string) int {
	t.Helper()
	s := getBrowserStoreByID(ctxID)
	s.mu.Lock()
	ln := s.browserLauncher
	s.mu.Unlock()
	if ln == nil {
		t.Fatal("browser not launched")
	}
	dir := ln.Get(flags.UserDataDir)
	deadline := time.Now().Add(5 * time.Second)
	for {
		raw, err := os.ReadFile(filepath.Join(dir, "DevToolsActivePort"))
		if err == nil {
			first, _, _ := strings.Cut(string(raw), "\n")
			if port, err := strconv.Atoi(strings.TrimSpace(first)); err == nil && port > 0 {
				return port
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("DevToolsActivePort not readable in %s: %v", dir, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// devtoolsProbePage serves a local target page whose script fetches
// /json/version and /json/list from the DevTools port in its query string
// and writes both answers to the title.
func devtoolsProbePage(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/page" {
			http.NotFound(w, r)
			return
		}
		port := r.URL.Query().Get("port")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><title>pending</title></head><body>
<h1>local target page</h1>
<script>
const get = u => fetch(u).then(r => r.text()).catch(() => "blocked");
Promise.all([get("http://127.0.0.1:%[1]s/json/version"), get("http://localhost:%[1]s/json/list")])
  .then(r => { document.title = "done: " + r.join(" | "); });
</script></body></html>`, port)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// launchLocalTargetsBrowser launches ctxID's browser behind a scan guard
// that refuses nothing (as when local targets are allowed) and returns a
// browser_action runner for it.
func launchLocalTargetsBrowser(t *testing.T, ctxID string) func(map[string]string) string {
	t.Helper()
	reg := guardedRegistry(ctxID)
	tool, ok := reg.Get("browser_action")
	if !ok {
		t.Fatal("browser_action not registered")
	}
	run := func(args map[string]string) string {
		t.Helper()
		res, err := tool.Execute(args)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return res.Output + res.Error
	}
	t.Cleanup(func() { _, _ = tool.Execute(map[string]string{"command": "close"}) })
	run(map[string]string{"command": "launch", "url": "about:blank"})
	if s := getBrowserStoreByID(ctxID); s.egress == nil {
		t.Fatal("browser launched for a guarded registry without the egress guard")
	}
	return run
}

// probeDevtools loads the probe page in run's browser, aimed at port, and
// fails the test unless both requests were refused by the egress guard.
func probeDevtools(t *testing.T, run func(map[string]string) string, page *httptest.Server, port int) {
	t.Helper()
	run(map[string]string{"command": "goto", "url": page.URL + "/page?port=" + strconv.Itoa(port)})
	deadline := time.Now().Add(10 * time.Second)
	title := ""
	for time.Now().Before(deadline) {
		title = run(map[string]string{"command": "execute_js", "code": "() => document.title"})
		if strings.Contains(title, "done:") {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	// /json/list would echo the page's own "pending" title, so look for
	// the endpoint's answers before deciding the script did not finish.
	for _, leak := range []string{"webSocketDebuggerUrl", "devtoolsFrontendUrl", "\"Browser\""} {
		if strings.Contains(title, leak) {
			t.Fatalf("page script read a browser's DevTools endpoint: title=%q", title)
		}
	}
	if !strings.Contains(title, "done:") {
		t.Fatalf("page script never finished: title=%q", title)
	}
	// Both answers must be the guard's refusal, not some other failure.
	if n := strings.Count(title, "local-network guard refused"); n != 2 {
		t.Fatalf("want both requests refused by the egress guard, got %d refusals: title=%q", n, title)
	}
	// The local target itself still loads: only DevTools ports are refused.
	if html := run(map[string]string{"command": "get_html"}); !strings.Contains(html, "local target page") {
		t.Fatalf("local target page did not load through the guard:\n%s", html)
	}
}

// With a scan guard that lets the browser reach the operator's machine (as
// when local targets are allowed), a scanned page's script must still not
// reach the browser's own DevTools endpoint: with the same-origin policy off
// it could read /json/* and open or list tabs, including tabs on local
// files.
func TestEgressGuardRefusesBrowserDevtoolsEndpoint(t *testing.T) {
	page := devtoolsProbePage(t)
	ctxID := "int-egress-devtools"
	run := launchLocalTargetsBrowser(t, ctxID)
	probeDevtools(t, run, page, browserDevtoolsPort(t, ctxID))
}

// Nor may it reach the browser of another scan running in the same process.
func TestEgressGuardRefusesOtherBrowsersDevtoolsEndpoint(t *testing.T) {
	page := devtoolsProbePage(t)
	runA := launchLocalTargetsBrowser(t, "int-egress-devtools-a")
	launchLocalTargetsBrowser(t, "int-egress-devtools-b")
	probeDevtools(t, runA, page, browserDevtoolsPort(t, "int-egress-devtools-b"))
}
