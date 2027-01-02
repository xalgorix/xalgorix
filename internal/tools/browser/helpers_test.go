package browser

import (
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// SetSessionPathForCtx configures the session directory for a specific context.
func SetSessionPathForCtx(ctxID, dir string) {
	s := getBrowserStoreByID(ctxID)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessionDir = dir
}

func browserActionWithContext(ctxID string, args map[string]string) (tools.Result, error) {
	return withBrowserTransportRecovery(ctxID, func() (tools.Result, error) {
		return dispatchBrowserAction(ctxID, args)
	})
}

func discoverClientRoutesAtURL(ctxID, rawURL, proxy string) (tools.Result, error) {
	return withBrowserTransportRecovery(ctxID, func() (tools.Result, error) {
		return discoverClientRoutesAtURLAction(ctxID, rawURL, proxy)
	})
}
