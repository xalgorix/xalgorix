package browser

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gorilla/websocket"
)

// The embedded background.js must carry exactly one bridge URL placeholder,
// so every launch's copy is wired to its own channel and the embedded file
// never dials a shared address.
func TestEmbeddedBackgroundHasOneBridgePlaceholder(t *testing.T) {
	data, err := fs.ReadFile(extensionFS, "extension/background.js")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), extensionBridgeURLPlaceholder); n != 1 {
		t.Fatalf("background.js has %d bridge URL placeholders, want 1", n)
	}
	if strings.Contains(string(data), "ws://127.0.0.1:38401") {
		t.Fatal("background.js still dials the shared bridge address directly")
	}
}

func testExtensionFS(background string) fstest.MapFS {
	return fstest.MapFS{
		"extension/manifest.json": {Data: []byte(`{"manifest_version":3}`)},
		"extension/background.js": {Data: []byte(background)},
		"extension/content.js":    {Data: []byte("// content")},
	}
}

func launchDirs(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), extensionCopyPrefix) {
			out = append(out, e.Name())
		}
	}
	return out
}

// Each launch gets its own private copy wired to its own channel URL; the
// copy is removed when the browser closes.
func TestWriteExtensionCopy(t *testing.T) {
	root := filepath.Join(t.TempDir(), "extension")
	src := testExtensionFS(`const WS_URL = "` + extensionBridgeURLPlaceholder + `";`)
	urlA := "ws://127.0.0.1:38401/ext?token=" + strings.Repeat("a", 64)
	urlB := "ws://127.0.0.1:38401/ext?token=" + strings.Repeat("b", 64)

	dirA, err := writeExtensionCopy("", root, src, urlA)
	if err != nil {
		t.Fatalf("writeExtensionCopy: %v", err)
	}
	dirB, err := writeExtensionCopy("", root, src, urlB)
	if err != nil {
		t.Fatalf("writeExtensionCopy: %v", err)
	}
	if dirA == dirB {
		t.Fatal("two launches share one extension copy")
	}
	for dir, want := range map[string]string{dirA: urlA, dirB: urlB} {
		if !strings.HasPrefix(filepath.Base(dir), extensionCopyPrefix) {
			t.Fatalf("copy dir %s lacks the %q prefix", dir, extensionCopyPrefix)
		}
		bg, err := os.ReadFile(filepath.Join(dir, "background.js"))
		if err != nil {
			t.Fatal(err)
		}
		if got := string(bg); got != `const WS_URL = "`+want+`";` {
			t.Fatalf("background.js in %s = %q", dir, got)
		}
		for _, name := range []string{"manifest.json", "content.js"} {
			if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
				t.Fatalf("%s missing from copy: %v", name, err)
			}
		}
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("copy dir %s is readable by other users (%v, %v)", dir, info.Mode(), err)
		}
		if info, err := os.Stat(filepath.Join(dir, "background.js")); err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("background.js in %s is readable by other users", dir)
		}
	}

	removeExtensionCopy(dirA)
	if _, err := os.Stat(dirA); !os.IsNotExist(err) {
		t.Fatalf("extension copy not removed: %v", err)
	}
	if _, err := os.Stat(dirB); err != nil {
		t.Fatalf("removing one copy touched another: %v", err)
	}

	// Only launch copies are ever removed.
	other := filepath.Join(root, "keep")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	removeExtensionCopy(other)
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("removeExtensionCopy deleted a directory it did not create: %v", err)
	}
}

// A copy that cannot be wired to its channel is not written at all (the
// browser then launches without the extension).
func TestWriteExtensionCopy_Refuses(t *testing.T) {
	good := `const WS_URL = "` + extensionBridgeURLPlaceholder + `";`
	url := "ws://127.0.0.1:38401/ext?token=" + strings.Repeat("c", 64)
	noManifest := testExtensionFS(good)
	delete(noManifest, "extension/manifest.json")
	noBackground := testExtensionFS(good)
	delete(noBackground, "extension/background.js")

	for _, tc := range []struct {
		name string
		src  fs.FS
		url  string
	}{
		{"no manifest", noManifest, url},
		{"no background.js", noBackground, url},
		{"no placeholder", testExtensionFS(`const WS_URL = "ws://127.0.0.1:38401/ext";`), url},
		{"two placeholders", testExtensionFS(good + good), url},
		{"empty url", testExtensionFS(good), ""},
		{"quote in url", testExtensionFS(good), `ws://x/ext";alert(1);"`},
	} {
		root := filepath.Join(t.TempDir(), "extension")
		if dir, err := writeExtensionCopy("", root, tc.src, tc.url); err == nil {
			t.Fatalf("%s: copy written to %s", tc.name, dir)
		}
		if left := launchDirs(t, root); len(left) != 0 {
			t.Fatalf("%s: left partial copies behind: %v", tc.name, left)
		}
	}
}

// Tearing a browser down retires its channel (its token is refused from then
// on) and deletes its copy of the extension.
func TestResetBrowserRetiresExtensionChannel(t *testing.T) {
	b, token := startTestBridge(t)
	connectMockExtension(t, b, token)
	dir, err := writeExtensionCopy("", filepath.Join(t.TempDir(), "extension"),
		testExtensionFS(`const WS_URL = "`+extensionBridgeURLPlaceholder+`";`), b.ChannelURL(token))
	if err != nil {
		t.Fatal(err)
	}
	const scan = "test-extchan-reset"
	s := getBrowserStoreByID(scan)
	t.Cleanup(func() {
		browserStoresMu.Lock()
		delete(browserStores, scan)
		browserStoresMu.Unlock()
	})
	s.extMu.Lock()
	s.extChannel, s.extDir = token, dir
	s.extMu.Unlock()

	s.mu.Lock()
	resetBrowserConnectionLocked(scan, s)
	s.mu.Unlock()

	if ExtensionConnected(scan) || b.IsConnected(token) {
		t.Fatal("channel still connected after the browser was torn down")
	}
	if extensionChannelFor(scan) != "" {
		t.Fatal("store still names the retired channel")
	}
	if conn, _, err := dialChannel(b, token, http.Header{}); err == nil {
		conn.Close()
		t.Fatal("retired channel token still admitted")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("extension copy not removed: %v", err)
	}
}

// Regression for page_agent: a scan reaches only the extension inside its
// own browser. While another scan's browser has a connected extension, a
// scan without one is "not connected" (and falls back to DevTools) instead
// of being handed the other browser.
func TestExtensionCommandsUseOwnScansBrowser(t *testing.T) {
	b, chanB := startTestBridge(t)
	const scanA, scanB = "test-extchan-scan-a", "test-extchan-scan-b"
	sB := getBrowserStoreByID(scanB)
	sB.extMu.Lock()
	sB.extChannel = chanB
	sB.extMu.Unlock()
	getBrowserStoreByID(scanA) // a scan whose browser runs without the extension
	t.Cleanup(func() {
		browserStoresMu.Lock()
		delete(browserStores, scanA)
		delete(browserStores, scanB)
		browserStoresMu.Unlock()
	})

	connB := connectMockExtension(t, b, chanB)
	gotB := make(chan ExtCommand, 4)
	go func() {
		for {
			_, msg, err := connB.ReadMessage()
			if err != nil {
				close(gotB)
				return
			}
			var cmd ExtCommand
			_ = json.Unmarshal(msg, &cmd)
			gotB <- cmd
			resp, _ := json.Marshal(ExtResponse{RequestID: cmd.RequestID, Result: json.RawMessage(`"from-b"`)})
			_ = connB.WriteMessage(websocket.TextMessage, resp)
		}
	}()

	for _, scan := range []string{scanA, "test-extchan-no-store"} {
		if ExtensionConnected(scan) {
			t.Fatalf("%s counts as connected through another scan's browser", scan)
		}
		if _, err := SendExtensionCommandWithTimeout(scan, "type_text", map[string]string{"text": "secret"}, time.Second); err == nil ||
			!strings.Contains(err.Error(), "extension not connected") {
			t.Fatalf("%s: command was not refused: %v", scan, err)
		}
	}
	select {
	case cmd := <-gotB:
		t.Fatalf("another scan's command reached scan B's browser: %+v", cmd)
	case <-time.After(200 * time.Millisecond):
	}

	if !ExtensionConnected(scanB) {
		t.Fatal("scan B's own extension not seen as connected")
	}
	result, err := SendExtensionCommand(scanB, "discover", nil)
	if err != nil || string(result) != `"from-b"` {
		t.Fatalf("scan B's own command: result=%s err=%v", result, err)
	}
}
