package httpclient

import (
	"context"

	"github.com/xalgord/xalgorix/v4/internal/tools"
)

func execute(args map[string]string) (tools.Result, error) {
	return executeWithContext(context.Background(), "", nil, nil, args)
}
