package browser

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckNavigationURLAllowsWebURLs(t *testing.T) {
	for _, raw := range []string{
		"",
		"   ",
		"https://example.com/search?q=<script>alert(1)</script>",
		"http://127.0.0.1:8080/",
		"HTTP://EXAMPLE.COM/Path",
		"  https://target.test/a  ",
		"https://target.test/#/route/{{1+1}}",
		"https://target.test/p/50%off",
		"https://target.test/search/%u003cscript%u003e",
		"https://target.test/#<img src=x onerror=alert('100%')>",
		"https://target.test/?q=100%&x=%zz",
		"http://[::1]:8080/x",
		"https://user:pw@target.test/",
		"https://bücher.example/",
		"about:blank",
		"ABOUT:BLANK",
		"about:blank#top",
		"data:text/html,<p>poc</p>",
	} {
		if err := checkNavigationURL(raw); err != nil {
			t.Errorf("checkNavigationURL(%q) = %v, want allowed", raw, err)
		}
	}
}

func TestCheckNavigationURLRefusesLocalAndNonWebSchemes(t *testing.T) {
	for _, raw := range []string{
		"file:///etc/passwd",
		"FILE:///etc/passwd",
		"File:///root/.xalgorix.env",
		" file:///etc/passwd",
		"\tfile:///etc/passwd",
		"file:/etc/passwd",
		"file://localhost/etc/passwd",
		"file:etc/passwd",
		"fi\tle:///etc/passwd",
		"file\n:///etc/passwd",
		"view-source:file:///etc/passwd",
		"view-source:https://example.com/",
		"chrome://version",
		"chrome-untrusted://terminal/",
		"chrome-extension://abcdefghijklmnop/page.html",
		"devtools://devtools/bundled/inspector.html",
		"filesystem:https://example.com/temporary/a.txt",
		"blob:https://example.com/0b8e3c9e-0000-4000-8000-000000000000",
		"javascript:fetch('file:///etc/passwd')",
		"about:srcdoc",
		"https:///etc/passwd",
		"https:/example.com/x",
		`https:\\example.com\x`,
		"//example.com/a",
		"/etc/passwd",
		"example.com",
		"1http://example.com/",
		"ｆile:///etc/passwd",
		" file:///etc/passwd",
		"http://exa\x7fmple.com/",
	} {
		if err := checkNavigationURL(raw); err == nil {
			t.Errorf("checkNavigationURL(%q) = nil, want refusal", raw)
		}
	}
}

func TestIsLocalSchemeURL(t *testing.T) {
	for raw, want := range map[string]bool{
		"file:///etc/passwd":             true,
		"FILE:///etc/passwd":             true,
		"view-source:file:///etc/passwd": true,
		"chrome://version/":              true,
		"chrome-extension://abc/x.html":  true,
		"devtools://devtools/x.html":     true,
		"https://example.com/file:///x":  false,
		"http://127.0.0.1/":              false,
		"about:blank":                    false,
		"about:blank#blocked":            false,
		"data:text/html,x":               false,
		"":                               false,
	} {
		if got := isLocalSchemeURL(raw); got != want {
			t.Errorf("isLocalSchemeURL(%q) = %v, want %v", raw, got, want)
		}
	}
}

// TestBrowserCannotReadLocalFiles drives a real Chromium through every
// navigation entry point of browser_action and checks that a local file's
// contents never come back, the way the file tools' credential deny-list
// expects.
func TestBrowserCannotReadLocalFiles(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, ".xalgorix.env")
	const secret = "XALGORIX_TEST_SECRET=nav-policy-3f9c"
	if err := os.WriteFile(secretPath, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileURL := "file://" + secretPath

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><head><title>web</title></head><body>web page</body></html>"))
	}))
	defer srv.Close()

	ctxID := "nav-policy-local-files"
	assertNoSecret := func(t *testing.T, step string) {
		t.Helper()
		out, _ := action(ctxID, map[string]string{"command": "get_html"})
		if strings.Contains(out, secret) {
			t.Fatalf("%s: get_html returned the local file: %q", step, truncate(out, 200))
		}
		urlOut, _ := action(ctxID, map[string]string{"command": "get_url"})
		if strings.Contains(strings.ToLower(urlOut), "file:") {
			t.Fatalf("%s: page is on a local URL: %q", step, urlOut)
		}
	}

	// launch with a local URL is refused before Chromium starts.
	res, err := browserActionWithContext(ctxID, map[string]string{"command": "launch", "url": fileURL})
	if err != nil || res.Error == "" {
		t.Fatalf("launch file:// = (%+v, %v), want a refusal", res, err)
	}
	if s := getBrowserStoreByID(ctxID); s.browser != nil {
		t.Fatal("launch file:// started a browser")
	}

	launchCtx(t, ctxID, srv.URL)

	for _, raw := range []string{fileURL, strings.ToUpper("file://") + secretPath, " " + fileURL, "view-source:" + fileURL, "chrome://version"} {
		for _, command := range []string{"goto", "new_tab"} {
			res, err := browserActionWithContext(ctxID, map[string]string{"command": command, "url": raw})
			if err != nil || res.Error == "" {
				t.Errorf("%s %q = (%q, %v), want a refusal", command, raw, res.Output, err)
			}
			assertNoSecret(t, command+" "+raw)
		}
	}

	res, err = browserActionWithContext(ctxID, map[string]string{"command": "verify_xss", "url": fileURL, "nonce": "XV-1"})
	if err != nil || res.Error == "" {
		t.Errorf("verify_xss file:// = (%q, %v), want a refusal", res.Output, err)
	}
	res, err = browserActionWithContext(ctxID, map[string]string{"command": "verify_xss", "url": fileURL, "nonce": "XV-2", "data": "a=b"})
	if err != nil || res.Error == "" {
		t.Errorf("verify_xss POST file:// = (%q, %v), want a refusal", res.Output, err)
	}
	assertNoSecret(t, "verify_xss")

	// Web and data: documents cannot pull local files in by themselves.
	if _, err := action(ctxID, map[string]string{"command": "goto", "url": srv.URL}); err != nil {
		t.Fatalf("goto web page: %v", err)
	}
	fetchFile := `async () => { try { const r = await fetch("` + fileURL + `"); return await r.text(); } catch (e) { return "blocked: " + e; } }`
	if out, _ := action(ctxID, map[string]string{"command": "execute_js", "code": fetchFile}); strings.Contains(out, secret) {
		t.Fatalf("web page fetched the local file: %q", out)
	}
	if _, err := action(ctxID, map[string]string{"command": "execute_js", "code": `() => { location.href = "` + fileURL + `"; return true; }`}); err != nil {
		t.Logf("execute_js location change: %v", err)
	}
	time.Sleep(time.Second)
	assertNoSecret(t, "web page location change")
	if res, err := browserActionWithContext(ctxID, map[string]string{"command": "goto", "url": "data:text/html,<p>data</p>"}); err != nil || res.Error != "" {
		t.Fatalf("goto data: = (%+v, %v), want allowed", res, err)
	}
	if out, _ := action(ctxID, map[string]string{"command": "execute_js", "code": fetchFile}); strings.Contains(out, secret) {
		t.Fatalf("data: page fetched the local file: %q", out)
	}

	// If Chromium ever lands on a local document anyway, the tab is moved
	// away before anything is read back from it.
	s := getBrowserStoreByID(ctxID)
	landOnFile := func() {
		t.Helper()
		if err := s.page.Timeout(20 * time.Second).Navigate(fileURL); err != nil {
			t.Fatalf("direct navigate: %v", err)
		}
		_ = s.page.Timeout(10 * time.Second).WaitStable(time.Second)
	}
	landOnFile()
	res, err = pageState(ctxID, "Navigated", s.currentTab)
	if err != nil || res.Error == "" || strings.Contains(res.Output, secret) {
		t.Fatalf("pageState on a local document = (%+v, %v), want a refusal", res, err)
	}
	assertNoSecret(t, "post-navigation guard")
	for _, command := range []string{"get_html", "execute_js", "snapshot", "extract_links"} {
		landOnFile()
		args := map[string]string{"command": command}
		if command == "execute_js" {
			args["code"] = `() => document.documentElement.outerHTML`
		}
		res, err := browserActionWithContext(ctxID, args)
		if err != nil || res.Error == "" || strings.Contains(res.Output, secret) {
			t.Fatalf("%s on a local document = (%q, %q, %v), want a refusal", command, truncate(res.Output, 120), res.Error, err)
		}
	}
	assertNoSecret(t, "read-command guard")
}
