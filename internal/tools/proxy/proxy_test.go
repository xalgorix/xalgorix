package proxy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/tools"
	"github.com/xalgord/xalgorix/v4/internal/tools/terminal"
)

// send_request is not routed through Caido: without an outbound proxy it
// connects straight to the target and never to the Caido port that
// list_requests reads. The agent prompts say so (#917); if send_request is
// ever wired through Caido, update those prompts together with this test.
func TestSendRequestDoesNotRouteThroughCaido(t *testing.T) {
	caido, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer caido.Close()
	var caidoConns atomic.Int32
	go func() {
		for {
			c, err := caido.Accept()
			if err != nil {
				return
			}
			caidoConns.Add(1)
			_ = c.Close()
		}
	}()

	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		_, _ = io.WriteString(w, "target-ok")
	}))
	defer target.Close()

	cfg := config.Get()
	oldPort, oldUseProxy, oldRequired := cfg.CaidoPort, cfg.UseProxy, cfg.ProxyRequired
	cfg.CaidoPort = caido.Addr().(*net.TCPAddr).Port
	cfg.UseProxy, cfg.ProxyRequired = false, false
	t.Cleanup(func() { cfg.CaidoPort, cfg.UseProxy, cfg.ProxyRequired = oldPort, oldUseProxy, oldRequired })
	if got := caidoPort(); got != cfg.CaidoPort {
		t.Fatalf("caidoPort() = %d, want the fake Caido port %d", got, cfg.CaidoPort)
	}

	res, err := sendRequest(map[string]string{"method": "GET", "url": target.URL})
	// The fake listener counts a connection before closing it, so a request
	// routed through the Caido port is reported here rather than as an EOF.
	if n := caidoConns.Load(); n != 0 {
		t.Fatalf("send_request opened %d connection(s) to the Caido port; update the agent prompts (#917)", n)
	}
	if err != nil {
		t.Fatalf("send_request failed: %v", err)
	}
	if !strings.Contains(res.Output, "target-ok") || targetHits.Load() != 1 {
		t.Fatalf("send_request did not reach the target directly (hits=%d): %q", targetHits.Load(), res.Output)
	}
}

func TestParseHeadersRejectsMalformedJSON(t *testing.T) {
	if _, err := parseHeaders(`{"X-Test":"ok"`); err == nil {
		t.Fatal("malformed headers JSON was accepted")
	}
	if _, err := sendRequest(map[string]string{
		"method":  "GET",
		"url":     "https://example.test",
		"headers": `{"X-Test":"ok"`,
	}); err == nil || !strings.Contains(err.Error(), "invalid headers JSON") {
		t.Fatalf("sendRequest malformed headers error = %v", err)
	}
}

func TestParseHeadersAndCountClamp(t *testing.T) {
	headers, err := parseHeaders(`{"X-Test":"ok","Accept":"application/json"}`)
	if err != nil {
		t.Fatalf("parseHeaders: %v", err)
	}
	if headers["X-Test"] != "ok" || headers["Accept"] != "application/json" {
		t.Fatalf("unexpected headers: %#v", headers)
	}

	cases := map[string]int{
		"":    20,
		"abc": 20,
		"0":   1,
		"-5":  1,
		"1":   1,
		"200": 100,
		"100": 100,
		"42":  42,
	}
	for raw, want := range cases {
		if got := clampRequestCount(raw); got != want {
			t.Fatalf("clampRequestCount(%q) = %d, want %d", raw, got, want)
		}
	}
}

// largeBodyFor is the body newLargeBodyServer answers a request carrying
// cookie with: longer than send_request's 10KB inline preview.
func largeBodyFor(cookie string) string { return strings.Repeat(cookie+";", 2000) }

// newLargeBodyServer starts a target answering every request with
// largeBodyFor(its Cookie header), reached directly (no outbound proxy). It
// changes the process-wide config, as some tests below also do, so tests in
// this package must not use t.Parallel.
func newLargeBodyServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, largeBodyFor(r.Header.Get("Cookie")))
	}))
	t.Cleanup(srv.Close)
	cfg := config.Get()
	oldUseProxy, oldRequired := cfg.UseProxy, cfg.ProxyRequired
	cfg.UseProxy, cfg.ProxyRequired = false, false
	t.Cleanup(func() { cfg.UseProxy, cfg.ProxyRequired = oldUseProxy, oldRequired })
	return srv
}

// scanRegistry activates sc and returns a registry bound to it, with the
// proxy tools registered the way an agent registers them.
func scanRegistry(t *testing.T, sc *scanctx.ScanContext) *tools.Registry {
	t.Helper()
	scanctx.Activate(sc)
	t.Cleanup(func() { scanctx.Deactivate(sc.ID) })
	reg := tools.NewRegistry()
	reg.SetScanContextID(sc.ID)
	Register(reg)
	return reg
}

func sendWithCookie(t *testing.T, reg *tools.Registry, baseURL, cookie string) tools.Result {
	t.Helper()
	res, err := reg.Execute("send_request", map[string]string{
		"method":  "GET",
		"url":     baseURL + "/api/orders/7",
		"headers": `{"Cookie":"` + cookie + `"}`,
	})
	if err != nil || res.Error != "" {
		t.Fatalf("send_request(%s) failed: %v %s", cookie, err, res.Error)
	}
	return res
}

// savedPath returns the file a send_request result saved its body to, after
// checking that the output tells the agent how to grep it.
func savedPath(t *testing.T, res tools.Result) string {
	t.Helper()
	path, _ := res.Metadata["saved_to"].(string)
	if path == "" {
		t.Fatalf("send_request saved no file: ...%q", outputTail(res.Output))
	}
	if !strings.Contains(res.Output, "grep -oE 'pattern' '"+path+"'") {
		t.Fatalf("send_request output does not point at %s: ...%q", path, outputTail(res.Output))
	}
	return path
}

func outputTail(s string) string { return s[max(0, len(s)-300):] }

// A large response is saved in full in tmp/ under the work directory of the
// scan's terminal commands. Two responses from the same URL, as in a
// two-session access check, are saved to separate files, each holding its
// own body: a later request never replaces a body saved earlier. Fetching the
// same bytes again reuses a file.
func TestSendRequestKeepsEachLargeResponse(t *testing.T) {
	srv := newLargeBodyServer(t)
	sc := scanctx.New("send-request-saves", t.TempDir())
	workDir := t.TempDir()
	sc.Terminal.SetWorkDir(workDir)
	reg := scanRegistry(t, sc)

	first := savedPath(t, sendWithCookie(t, reg, srv.URL, "session=alice"))
	second := savedPath(t, sendWithCookie(t, reg, srv.URL, "session=bob"))
	if first == second {
		t.Fatalf("both responses were saved to %s: the second replaced the first", first)
	}
	for path, cookie := range map[string]string{first: "session=alice", second: "session=bob"} {
		if dir, want := filepath.Dir(path), filepath.Join(workDir, "tmp"); dir != want {
			t.Errorf("%s saved in %s, want the scan's scratch directory %s", cookie, dir, want)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != largeBodyFor(cookie) {
			t.Errorf("%s holds %d bytes that are not the %s response", path, len(got), cookie)
		}
	}
	if again := savedPath(t, sendWithCookie(t, reg, srv.URL, "session=alice")); again != first {
		t.Errorf("the same body was saved again as %s, want %s reused", again, first)
	}
	entries, err := os.ReadDir(filepath.Join(workDir, "tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("scratch directory holds %d entries, want the 2 saved bodies and no leftovers", len(entries))
	}
}

// With no scan directory and no terminal work directory (the CLI), the body
// goes to the terminal commands' TMPDIR under the data directory, not to the
// host's shared /tmp.
func TestSendRequestSavesWhereTerminalCommandsRun(t *testing.T) {
	srv := newLargeBodyServer(t)
	cfg := config.Get()
	dataDir := t.TempDir()
	oldRoot, oldWorkspace := cfg.WorkspaceRoot, cfg.Workspace
	cfg.WorkspaceRoot, cfg.Workspace = dataDir, dataDir
	t.Cleanup(func() { cfg.WorkspaceRoot, cfg.Workspace = oldRoot, oldWorkspace })
	sc := scanctx.New("send-request-cli", "")
	reg := scanRegistry(t, sc)

	dir := filepath.Dir(savedPath(t, sendWithCookie(t, reg, srv.URL, "session=cli")))
	if want := filepath.Join(terminal.CommandWorkDirForContext(sc.ID), "tmp"); dir != want {
		t.Errorf("saved in %s, want the terminal commands' TMPDIR %s", dir, want)
	}
	if want := filepath.Join(dataDir, "tmp"); dir != want {
		t.Errorf("saved in %s, want %s under the data directory", dir, want)
	}
}

// A tmp/ that a scan command replaced with a symlink out of the work
// directory is not followed: nothing is written outside it, and the agent is
// told the body could not be saved and gets it inline instead.
func TestSendRequestRefusesSymlinkedScratchDir(t *testing.T) {
	srv := newLargeBodyServer(t)
	workDir, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(workDir, "tmp")); err != nil {
		t.Fatal(err)
	}
	sc := scanctx.New("send-request-symlink", t.TempDir())
	sc.Terminal.SetWorkDir(workDir)
	reg := scanRegistry(t, sc)

	res := sendWithCookie(t, reg, srv.URL, "session=x")
	if p, _ := res.Metadata["saved_to"].(string); p != "" {
		t.Fatalf("body saved to %s through the symlinked tmp/", p)
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Fatalf("%d file(s) written outside the work directory (err %v)", len(entries), err)
	}
	if res.Metadata["save_error"] == nil || !strings.Contains(res.Output, "could not be saved to a file") {
		t.Errorf("the failed save is not reported: meta %v, output starts %.300q", res.Metadata, res.Output)
	}
	if !strings.Contains(res.Output, largeBodyFor("session=x")) {
		t.Error("the unsaved body is not returned inline")
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/data/tmp/send_request_ab.txt": `'/data/tmp/send_request_ab.txt'`,
		"/my scans/it's $(id)":          `'/my scans/it'\''s $(id)'`,
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestSendRequestValidationErrorsBeforeNetwork(t *testing.T) {
	if _, err := sendRequest(map[string]string{"method": "BAD METHOD", "url": "https://example.test"}); err == nil {
		t.Fatal("invalid HTTP method was accepted")
	}
	if _, err := sendRequest(map[string]string{"method": "GET", "url": "://bad"}); err == nil {
		t.Fatal("invalid URL was accepted")
	}
}
