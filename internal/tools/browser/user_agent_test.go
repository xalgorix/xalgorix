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

// Every page the scan's browser opens sends the scan's User-Agent: the first
// tab, a tab opened with new_tab, and a page the target opens itself.
func TestBrowserTabsUseScanUserAgent(t *testing.T) {
	cfg := config.Get()
	oldUA, oldHeaders := cfg.ScanUserAgent, cfg.ScanHeaders
	cfg.ScanUserAgent = "TabCheck/1.0 (user-agent test)"
	cfg.ScanHeaders = nil
	t.Cleanup(func() { cfg.ScanUserAgent, cfg.ScanHeaders = oldUA, oldHeaders })
	want := cfg.EffectiveScanUserAgent()

	var mu sync.Mutex
	seen := map[string][]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = append(seen[r.URL.Path], r.Header.Get("User-Agent"))
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><title>ua</title><p>ok</p>`)
	}))
	defer srv.Close()

	ctxID := "int-tab-user-agent"
	launchCtx(t, ctxID, srv.URL+"/first")
	if _, err := action(ctxID, map[string]string{"command": "new_tab", "url": srv.URL + "/second"}); err != nil {
		t.Fatalf("new_tab: %v", err)
	}
	if _, err := action(ctxID, map[string]string{
		"command": "execute_js",
		"code":    `() => { window.open("/popup", "_blank"); return true; }`,
	}); err != nil {
		t.Fatalf("execute_js: %v", err)
	}

	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		mu.Lock()
		n := len(seen["/popup"])
		mu.Unlock()
		if n > 0 {
			break
		}
	}

	mu.Lock()
	defer mu.Unlock()
	for _, path := range []string{"/first", "/second", "/popup"} {
		got := seen[path]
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
