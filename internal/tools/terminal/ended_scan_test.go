package terminal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

// A command that is still being set up when its scan stops must not start. It
// used to run until its own timeout, in the data folder.
func TestCommandOfAnEndedScanDoesNotRun(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop func(*scanctx.ScanContext)
	}{
		{"scan stopped", func(sc *scanctx.ScanContext) { sc.Cancel() }},
		{"scan cleaned up", func(sc *scanctx.ScanContext) { scanctx.Deactivate(sc.ID); sc.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			cfg := config.Get()
			workspace := cfg.WorkspaceRoot
			cfg.WorkspaceRoot = dataDir
			t.Cleanup(func() { cfg.WorkspaceRoot = workspace })
			scanDir := filepath.Join(dataDir, "scan")
			if err := os.Mkdir(scanDir, 0o755); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(t.TempDir(), "ran")

			sc := scanctx.New("ended-scan-"+strings.ReplaceAll(tc.name, " ", "-"), scanDir)
			sc.Terminal.SetWorkDir(scanDir)
			scanctx.Activate(sc)
			t.Cleanup(func() { scanctx.Deactivate(sc.ID); sc.Close() })
			if res, err := executeCommandWithContextID(sc.ID, map[string]string{"command": "echo ready"}); err != nil || !strings.Contains(res.Output, "ready") {
				t.Fatalf("a running scan's command: %q, %v", res.Output, err)
			}
			before := entries(t, dataDir)

			tc.stop(sc)
			for name, run := range map[string]func() string{
				"tool call": func() string {
					res, err := executeCommandWithContextID(sc.ID, map[string]string{"command": "touch " + marker})
					if err != nil {
						t.Fatal(err)
					}
					return res.Output
				},
				"past the install check": func() string {
					out, code := runShellWithContext(sc.ID, "touch "+marker)
					if code == 0 {
						t.Error("exit code 0")
					}
					return out
				},
			} {
				if out := run(); !strings.Contains(out, "[CANCELED]") {
					t.Errorf("%s: output = %q, want [CANCELED]", name, out)
				}
				if _, err := os.Stat(marker); err == nil {
					t.Fatalf("%s: the command ran after the scan had stopped", name)
				}
			}
			if after := entries(t, dataDir); after != before {
				t.Errorf("data folder changed from %s to %s", before, after)
			}
		})
	}
}

func entries(t *testing.T, dir string) string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range list {
		names = append(names, e.Name())
	}
	return strings.Join(names, " ")
}
