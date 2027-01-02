package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

// Every handler that changes something refuses GET and HEAD. The cross-site
// check lets those through, and a redirect or an <img> on any page sends them.
func TestStateChangingHandlersRefuseReads(t *testing.T) {
	s := newTestServer(t, nil)
	s.schedules["sched1"] = &ScanSchedule{ID: "sched1", Targets: []string{"https://guard.invalid/"}}
	for path, handler := range map[string]http.HandlerFunc{
		"/api/scan":                     s.handleScan,
		"/api/stop":                     s.handleStop,
		"/api/restart":                  s.handleRestart,
		"/api/stop-notify":              s.handleStopNotify,
		"/api/queue/resume":             s.handleQueueResume,
		"/api/queue/clear":              s.handleQueueClear,
		"/api/data-dirs/example.com":    s.handleDeleteDataDir,
		"/api/schedules/sched1/trigger": s.handleScheduleDetail,
		"/api/upload-targets":           s.handleUploadTargets,
		"/api/upload-instructions":      s.handleUploadInstructions,
		"/api/upload-logo":              s.handleUploadLogo,
		"/api/upload-context":           s.handleUploadContext,
		"/api/upload-source":            s.handleUploadSource,
		"/api/settings/import":          s.handleSettingsImport,
		"/api/settings/llm/test-route":  s.handleTestRoute,
		"/api/chat":                     s.handleChat,
		"/api/auth/login":               s.handleLogin,
		"/api/auth/logout":              s.handleLogout,
		"/api/scans/id/vulns/finding-1": s.handleDeleteVuln,
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			rr := httptest.NewRecorder()
			handler(rr, httptest.NewRequest(method, path, nil))
			if rr.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s = %d, want 405", method, path, rr.Code)
			}
		}
	}

	// These take the action from the path and answer 404 to a read.
	s.instances["guard-1"] = &ScanInstance{ID: "guard-1", Status: "running"}
	for _, action := range []string{"stop", "pause", "resume", "restart", "start"} {
		rr := httptest.NewRecorder()
		s.handleInstanceAction(rr, httptest.NewRequest(http.MethodGet, "/api/instances/guard-1/"+action, nil))
		if rr.Code != http.StatusNotFound {
			t.Errorf("GET %s of an instance = %d, want 404", action, rr.Code)
		}
	}
	if status := s.instances["guard-1"].Status; status != "running" {
		t.Errorf("a GET left the instance %q", status)
	}
}

// Without a login, a scanned site that redirects a scan's request to the
// dashboard neither stops scans nor gets the keys into the tool output.
func TestRedirectFromScannedSiteReachesNothing(t *testing.T) {
	const key = "sk-redirect-test-key"
	s := newTestServer(t, &config.Config{APIKey: key})
	inst := &ScanInstance{ID: "redirect-1", Status: "running"}
	s.instances[inst.ID] = inst
	s.saveQueueState(0, ScanRequest{InstanceID: inst.ID, Targets: []string{"https://redirect.invalid/"}, ScanMode: "single"})

	mux := http.NewServeMux()
	mux.HandleFunc("/api/stop", s.handleStop)
	mux.HandleFunc("/api/queue/clear", s.handleQueueClear)
	mux.HandleFunc("/api/settings/export", s.handleSettingsExport)
	dashboard := httptest.NewServer(s.wrapHandler(mux))
	defer dashboard.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dashboard.URL+r.URL.Path, http.StatusFound)
	}))
	defer site.Close()

	for name, headers := range map[string]map[string]string{
		"plain": nil,
		// A scan that copies a browser's headers; the client repeats them on
		// the redirected request, as curl does.
		"browser headers": {"Sec-Fetch-Site": "same-origin", "Referer": site.URL + "/app"},
		"no referer":      {"Sec-Fetch-Site": "same-origin"},
		"typed address":   {"Sec-Fetch-Site": "none"},
	} {
		for _, path := range []string{"/api/stop", "/api/queue/clear", "/api/settings/export"} {
			req, err := http.NewRequest(http.MethodGet, site.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.Request.URL.Host == req.URL.Host || resp.StatusCode < 400 || strings.Contains(string(body), key) {
				t.Errorf("%s, redirect to %s: %d from %s %s", name, path, resp.StatusCode, resp.Request.URL, body)
			}
		}
	}
	if inst.Status != "running" {
		t.Errorf("the redirect left the scan %q", inst.Status)
	}
	if len(s.validQueueStateEntries(false)) != 1 {
		t.Error("the redirect cleared the saved queue")
	}
}

// The dashboard's own page still gets the backup without a login, and with a
// login the session alone decides, as before.
func TestSettingsExportNeedsDashboardPageWithoutLogin(t *testing.T) {
	open := newTestServer(t, nil)
	login := newTestServer(t, &config.Config{Username: "admin", Password: "pw"})
	for _, tc := range []struct {
		name                   string
		s                      *Server
		fetch, origin, referer string
		want                   int
	}{
		{"dashboard page", open, "same-origin", "", "http://127.0.0.1:9137/settings", http.StatusOK},
		{"browser without Sec-Fetch-Site", open, "", "", "http://127.0.0.1:9137/settings", http.StatusOK},
		{"image on another site", open, "cross-site", "", "https://site.example/", http.StatusForbidden},
		{"page on another local port", open, "same-site", "", "http://127.0.0.1:8080/", http.StatusForbidden},
		{"old browser on another site", open, "", "https://site.example", "", http.StatusForbidden},
		{"no headers", open, "", "", "", http.StatusForbidden},
		{"login, no headers", login, "", "", "", http.StatusOK},
	} {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9137/api/settings/export", nil)
		for k, v := range map[string]string{"Sec-Fetch-Site": tc.fetch, "Origin": tc.origin, "Referer": tc.referer} {
			if v != "" {
				r.Header.Set(k, v)
			}
		}
		rr := httptest.NewRecorder()
		tc.s.handleSettingsExport(rr, r)
		if rr.Code != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, rr.Code, tc.want)
		}
	}
}
