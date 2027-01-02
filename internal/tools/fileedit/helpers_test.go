package fileedit

import (
	"path/filepath"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

func resolvePath(path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return config.Get().WorkspacePath(path)
}

func strReplaceEditor(args map[string]string) (tools.Result, error) {
	return runEditorWithPolicy(nil, args)
}

func listFiles(args map[string]string) (tools.Result, error) {
	path := resolvePath(args["path"])
	return listFilesAtPath(path)
}
