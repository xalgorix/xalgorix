package proxy

import (
	"context"

	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// sendRequest runs send_request without guards and without a work directory,
// so it never saves a file: a large body is returned inline.
func sendRequest(args map[string]string) (tools.Result, error) {
	return sendRequestGuarded(context.Background(), nil, nil, "", args)
}
