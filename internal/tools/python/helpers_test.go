package python

import (
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

func executePython(args map[string]string) (tools.Result, error) {
	return executePythonForContext(scanctx.Default().ID, args)
}
