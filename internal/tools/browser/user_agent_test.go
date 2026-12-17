package browser

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

// setScanUserAgent configures ua as the scan User-Agent for one test.
func setScanUserAgent(t *testing.T, ua string) {
	t.Helper()
	cfg := config.Get()
	oldUA, oldHeaders := cfg.ScanUserAgent, cfg.ScanHeaders
	cfg.ScanUserAgent = ua
	cfg.ScanHeaders = nil
	t.Cleanup(func() { cfg.ScanUserAgent, cfg.ScanHeaders = oldUA, oldHeaders })
}

// uaRecorder is a local site that records the User-Agent of each request by path.
type uaRecorder struct {
	srv  *httptest.Server
	mu   sync.Mutex
	seen map[string][]string
}

// newUARecorder starts the site. Register it before launching the browser so
// cleanup closes the browser first.
func newUARecorder(t *testing.T) *uaRecorder {
	t.Helper()
	r := &uaRecorder{seen: map[string][]string{}}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.seen[req.URL.Path] = append(r.seen[req.URL.Path], req.Header.Get("User-Agent"))
		r.mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><title>ua</title><p>ok</p>`)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *uaRecorder) agents(path string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.seen[path]...)
}

// openPopup has the current page open path itself, as a target page would.
func (r *uaRecorder) openPopup(t *testing.T, ctxID, path string) []string {
	t.Helper()
	if _, err := action(ctxID, map[string]string{
		"command": "execute_js",
		"code":    fmt.Sprintf(`() => { window.open(%q, "_blank"); return true; }`, path),
	}); err != nil {
		t.Fatalf("execute_js: %v", err)
	}
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if got := r.agents(path); len(got) > 0 {
			return got
		}
	}
	t.Fatalf("%s: the popup's request never reached the server", path)
	return nil
}

// Every page the scan's browser opens sends the scan's User-Agent: the first
// tab, a tab opened with new_tab, and a page the target opens itself.
func TestBrowserTabsUseScanUserAgent(t *testing.T) {
	setScanUserAgent(t, "TabCheck/1.0 (user-agent test)")
	want := config.Get().EffectiveScanUserAgent()
	site := newUARecorder(t)

	ctxID := "int-tab-user-agent"
	launchCtx(t, ctxID, site.srv.URL+"/first")
	if _, err := action(ctxID, map[string]string{"command": "new_tab", "url": site.srv.URL + "/second"}); err != nil {
		t.Fatalf("new_tab: %v", err)
	}
	site.openPopup(t, ctxID, "/popup")

	for _, path := range []string{"/first", "/second", "/popup"} {
		got := site.agents(path)
		if len(got) == 0 {
			t.Errorf("%s: no request reached the server", path)
			continue
		}
		for _, ua := range got {
			if ua != want {
				t.Errorf("%s sent User-Agent %q, want %q", path, ua, want)
			}
		}
	}
}

// Chromium drops a --user-agent value outside printable ASCII and then sends
// an empty User-Agent, so such a value must not be passed as the launch flag.
func TestBrowserNonASCIIUserAgentKeepsPopupUserAgent(t *testing.T) {
	eAcute, enDash := string(rune(0xe9)), string(rune(0x2013))
	setScanUserAgent(t, "TabCheck/1.0 (h"+eAcute+" "+enDash+" test)")
	want := config.Get().EffectiveScanUserAgent()
	site := newUARecorder(t)

	ctxID := "int-tab-user-agent-nonascii"
	launchCtx(t, ctxID, site.srv.URL+"/first")
	// The per-tab override still applies the configured value to the
	// document request of a tab the tool opens.
	if got := site.agents("/first"); len(got) == 0 || got[0] != want {
		t.Errorf("/first sent User-Agent %q, want %q", got, want)
	}
	for _, ua := range site.openPopup(t, ctxID, "/popup") {
		if ua == "" {
			t.Error("popup sent an empty User-Agent")
		}
	}
}

// A User-Agent the browser refuses makes new_tab fail with an error, without
// a panic and without leaving an unregistered page open in the browser.
func TestNewTabRefusedUserAgentClosesPage(t *testing.T) {
	site := newUARecorder(t)
	ctxID := "int-tab-user-agent-refused"
	launchCtx(t, ctxID, site.srv.URL+"/first")
	s := getBrowserStoreByID(ctxID)
	pagesBefore := len(s.browser.MustPages())

	setScanUserAgent(t, "TabCheck/1.0\r\nX-Injected: 1")
	_, err := browserActionWithContext(ctxID, map[string]string{"command": "new_tab"})
	if err == nil {
		t.Fatal("new_tab with a refused User-Agent returned no error")
	}
	if len(s.pages) != 1 || s.currentTab != "tab_1" {
		t.Errorf("tabs after the failed new_tab = %d (current %q), want only tab_1", len(s.pages), s.currentTab)
	}
	if got := len(s.browser.MustPages()); got != pagesBefore {
		t.Errorf("browser has %d pages after the failed new_tab, want %d", got, pagesBefore)
	}
}

func TestPrintableASCII(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"Mozilla/5.0 (X11) Chrome/120.0.0.0", true},
		{"a=b, \"q\" --x", true},
		{"", false},
		{"h" + string(rune(0xe9)), false},
		{"a\tb", false},
		{"a\r\nb", false},
		{"a\x7fb", false},
	} {
		if got := printableASCII(tc.in); got != tc.want {
			t.Errorf("printableASCII(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
