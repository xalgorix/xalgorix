package browser

import (
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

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
