package proxy

import (
	"bytes"
	"compress/gzip"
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
// largeBodyFor(its Cookie header), reached directly (see newDirectTarget).
func newLargeBodyServer(t *testing.T) *httptest.Server {
	t.Helper()
	return newDirectTarget(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, largeBodyFor(r.Header.Get("Cookie")))
	}))
}

// newDirectTarget starts a target served by h and reached directly (no
// outbound proxy). It changes the process-wide config, as some tests below
// also do, so tests in this package must not use t.Parallel.
func newDirectTarget(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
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

	firstRes := sendWithCookie(t, reg, srv.URL, "session=alice")
	first := savedPath(t, firstRes)
	second := savedPath(t, sendWithCookie(t, reg, srv.URL, "session=bob"))
	// A body under the read limit is reported whole, as before the limit.
	if !strings.Contains(firstRes.Output, "Full response saved to: "+first) || strings.Contains(firstRes.Output, "cut at") {
		t.Errorf("a whole body is not reported as saved in full: ...%q", outputTail(firstRes.Output))
	}
	if got, want := firstRes.Metadata["full_size"], len(largeBodyFor("session=alice")); got != want {
		t.Errorf("full_size = %v, want %d", got, want)
	}
	for _, key := range []string{"truncated", "read_size"} {
		if v, ok := firstRes.Metadata[key]; ok {
			t.Errorf("a whole body is reported with %s = %v", key, v)
		}
	}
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

// lowerBodyLimit sets send_request's read limit to n for one test.
func lowerBodyLimit(t *testing.T, n int) {
	t.Helper()
	old := maxResponseBodyBytes
	maxResponseBodyBytes = n
	t.Cleanup(func() { maxResponseBodyBytes = old })
}

// A target that keeps sending is read only up to the limit: the call returns
// with the part it read saved to a file, and the output and metadata say the
// body was cut, and the rest is never read. The handler stops on its own
// after 64 MiB, so without the limit this test fails on its assertions
// instead of filling memory.
func TestSendRequestStopsReadingAnEndlessBody(t *testing.T) {
	const limit = 64 << 10
	lowerBodyLimit(t, limit)
	chunk := bytes.Repeat([]byte("A"), 32<<10)
	var sentAll atomic.Bool
	srv := newDirectTarget(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for sent := 0; sent < 64<<20; sent += len(chunk) {
			if _, err := w.Write(chunk); err != nil || r.Context().Err() != nil {
				return
			}
		}
		sentAll.Store(true)
	}))
	sc := scanctx.New("send-request-endless", t.TempDir())
	workDir := t.TempDir()
	sc.Terminal.SetWorkDir(workDir)
	reg := scanRegistry(t, sc)

	res := sendWithCookie(t, reg, srv.URL, "session=x")
	if res.Metadata["truncated"] != true || res.Metadata["read_size"] != limit {
		t.Fatalf("metadata %v, want truncated with read_size %d", res.Metadata, limit)
	}
	if _, ok := res.Metadata["full_size"]; ok {
		t.Errorf("a cut body is reported with full_size %v", res.Metadata["full_size"])
	}
	path := savedPath(t, res)
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != limit || !bytes.Equal(got, bytes.Repeat([]byte("A"), limit)) {
		t.Errorf("%s holds %d bytes, want the first %d bytes of the body", path, len(got), limit)
	}
	if !strings.Contains(res.Output, "cut at 65536 bytes") || !strings.Contains(res.Output, "First 65536 bytes saved to: "+path) {
		t.Errorf("the output does not say the body was cut: ...%q", outputTail(res.Output))
	}
	// Close waits for the handler, which ends when its writes fail: the
	// connection was closed without the rest of the body being read.
	srv.Close()
	if sentAll.Load() {
		t.Error("the target sent its whole 64 MiB body: send_request read past the limit")
	}
}

// The limit counts decompressed bytes: a small gzip body that inflates past
// it is cut like any other.
func TestSendRequestLimitAppliesAfterDecompression(t *testing.T) {
	const limit = 64 << 10
	lowerBodyLimit(t, limit)
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	if _, err := zw.Write(make([]byte, 8<<20)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	srv := newDirectTarget(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(compressed.Bytes())
	}))
	sc := scanctx.New("send-request-gzip", t.TempDir())
	sc.Terminal.SetWorkDir(t.TempDir())
	reg := scanRegistry(t, sc)

	res := sendWithCookie(t, reg, srv.URL, "session=x")
	if res.Metadata["truncated"] != true || res.Metadata["read_size"] != limit {
		t.Fatalf("metadata %v, want truncated with read_size %d (sent %d compressed bytes)", res.Metadata, limit, compressed.Len())
	}
	if got, err := os.ReadFile(savedPath(t, res)); err != nil || len(got) != limit {
		t.Errorf("saved %d bytes (err %v), want %d decompressed bytes", len(got), err, limit)
	}
}

// When the cut body cannot be saved it is returned inline, and the agent is
// still told it was cut.
func TestSendRequestReportsACutBodyReturnedInline(t *testing.T) {
	const limit = 64 << 10
	lowerBodyLimit(t, limit)
	srv := newDirectTarget(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("B"), limit+1))
	}))
	res, err := sendRequest(map[string]string{"method": "GET", "url": srv.URL})
	if err != nil || res.Error != "" {
		t.Fatalf("send_request failed: %v %s", err, res.Error)
	}
	if res.Metadata["truncated"] != true {
		t.Fatalf("metadata %v, want truncated", res.Metadata)
	}
	if !strings.Contains(res.Output, "[body cut at 65536 bytes") || strings.Count(res.Output, "could not be saved to a file") != 1 ||
		strings.Contains(res.Output, "-byte body could not be saved") {
		t.Errorf("the inline body is not reported once as cut and unsaved: %.400q", res.Output)
	}
	if body := strings.Repeat("B", limit); !strings.Contains(res.Output, body) || strings.Contains(res.Output, body+"B") {
		t.Errorf("the inline body is not the first %d bytes", limit)
	}
}

func TestReadResponseBody(t *testing.T) {
	for _, tc := range []struct {
		size, limit   int
		wantLen       int
		wantTruncated bool
	}{
		{size: 0, limit: 4, wantLen: 0},
		{size: 4, limit: 4, wantLen: 4},
		{size: 5, limit: 4, wantLen: 4, wantTruncated: true},
		{size: 100, limit: 4, wantLen: 4, wantTruncated: true},
	} {
		src := bytes.NewReader(make([]byte, tc.size))
		body, truncated, err := readResponseBody(src, tc.limit)
		if err != nil || len(body) != tc.wantLen || truncated != tc.wantTruncated {
			t.Errorf("readResponseBody(%d bytes, limit %d) = %d bytes, truncated %v, err %v; want %d bytes, truncated %v",
				tc.size, tc.limit, len(body), truncated, err, tc.wantLen, tc.wantTruncated)
		}
		// One byte past the limit is enough to tell the body was cut.
		if read, want := tc.size-src.Len(), min(tc.size, tc.limit+1); read != want {
			t.Errorf("readResponseBody(%d bytes, limit %d) read %d bytes, want %d", tc.size, tc.limit, read, want)
		}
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
