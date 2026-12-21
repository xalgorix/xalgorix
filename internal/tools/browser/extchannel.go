package browser

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// extensionBridgeURLPlaceholder stands for the bridge URL in the embedded
// background.js. Each launch's copy of the extension gets its own channel
// URL in its place (see writeExtensionCopy), so the embedded file never
// dials the bridge itself.
const extensionBridgeURLPlaceholder = "__XALGORIX_BRIDGE_URL__"

// extensionCopyPrefix names the per-launch extension directories.
const extensionCopyPrefix = "launch-"

// removeExtensionCopy deletes a launch's copy of the extension. It touches
// only directories writeExtensionCopy creates.
func removeExtensionCopy(dir string) {
	if dir == "" {
		return
	}
	if !strings.HasPrefix(filepath.Base(dir), extensionCopyPrefix) {
		log.Printf("[browser] not removing %s: not an extension copy", dir)
		return
	}
	if err := os.RemoveAll(dir); err != nil {
		log.Printf("[browser] remove extension copy %s: %v", dir, err)
	}
}

// extensionChannelFor returns the bridge channel of ctxID's own browser, or
// "" when that scan has no browser running with the extension.
func extensionChannelFor(ctxID string) string {
	browserStoresMu.RLock()
	s, ok := browserStores[ctxID]
	browserStoresMu.RUnlock()
	if !ok {
		return ""
	}
	s.extMu.Lock()
	defer s.extMu.Unlock()
	return s.extChannel
}

// ExtensionConnected reports whether the extension inside ctxID's own
// browser is connected to the bridge. Another scan's browser never counts.
func ExtensionConnected(ctxID string) bool {
	return GetBridge().IsConnected(extensionChannelFor(ctxID))
}

// SendExtensionCommand sends a command to the extension inside ctxID's own
// browser and waits for its answer (15s timeout).
func SendExtensionCommand(ctxID, command string, args interface{}) (json.RawMessage, error) {
	return SendExtensionCommandWithTimeout(ctxID, command, args, 15*time.Second)
}

// SendExtensionCommandWithTimeout is SendExtensionCommand with a custom
// timeout. Without a connected extension in ctxID's browser it fails with
// "extension not connected"; it never falls back to another browser.
func SendExtensionCommandWithTimeout(ctxID, command string, args interface{}, timeout time.Duration) (json.RawMessage, error) {
	return GetBridge().SendCommandWithTimeout(extensionChannelFor(ctxID), command, args, timeout)
}
