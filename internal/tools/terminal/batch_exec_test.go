package terminal

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

func newBatchCtx(t *testing.T) *scanctx.ScanContext {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not available")
	}
	t.Setenv("HOME", t.TempDir())
	sc := scanctx.New("batch-exec-"+t.Name(), t.TempDir())
	sc.Terminal.SetWorkDir(sc.ScanDir)
	scanctx.Activate(sc)
	t.Cleanup(func() {
		CleanupContext(sc.ID)
		scanctx.Deactivate(sc.ID)
	})
	return sc
}

func TestBatchExecValidation(t *testing.T) {
	sc := newBatchCtx(t)
	cases := []struct {
		name string
		arg  string
		want string
	}{
		{"missing", "", "commands is required"},
		{"malformed", "not json", "JSON array"},
		{"empty array", "[]", "empty array"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := executeBatch(sc.ID, map[string]string{"commands": tc.arg})
			if err != nil {
				t.Fatalf("unexpected go error: %v", err)
			}
			if !strings.Contains(res.Error, tc.want) {
				t.Fatalf("error = %q, want substring %q", res.Error, tc.want)
			}
		})
	}
}

func TestBatchExecTooMany(t *testing.T) {
	sc := newBatchCtx(t)
	var b strings.Builder
	b.WriteString("[")
	for i := 0; i < batchExecMaxCommands+1; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"echo x"`)
	}
	b.WriteString("]")
	res, err := executeBatch(sc.ID, map[string]string{"commands": b.String()})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if !strings.Contains(res.Error, "too many commands") {
		t.Fatalf("error = %q, want 'too many commands'", res.Error)
	}
}

// TestBatchExecRunsAllLabeled runs several independent commands, including one
// that fails, and checks every command produced a labeled block and the failure
// did not abort the batch.
func TestBatchExecRunsAllLabeled(t *testing.T) {
	sc := newBatchCtx(t)
	cmds := `[
		"echo first-out",
		{"label":"middle","command":"echo mid-out; exit 5"},
		"echo third-out"
	]`
	res, err := executeBatch(sc.ID, map[string]string{"commands": cmds})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if res.Error != "" {
		t.Fatalf("unexpected tool error: %s", res.Error)
	}
	if n, _ := res.Metadata["commands"].(int); n != 3 {
		t.Errorf("commands=%v want 3", res.Metadata["commands"])
	}
	if n, _ := res.Metadata["ran"].(int); n != 3 {
		t.Errorf("ran=%v want 3", res.Metadata["ran"])
	}
	for _, want := range []string{"first-out", "mid-out", "third-out", "=== [1/3]", "=== [2/3] middle", "=== [3/3]"} {
		if !strings.Contains(res.Output, want) {
			t.Errorf("output missing %q:\n%s", want, res.Output)
		}
	}
}

// TestBatchExecPerOutputCap confirms a large command output is truncated with the
// retrieval note, keeping the combined result bounded.
func TestBatchExecPerOutputCap(t *testing.T) {
	sc := newBatchCtx(t)
	// Emit more than the per-output cap of 'a' characters.
	big := batchExecPerOutputCap + 5000
	cmds := `["head -c ` + itoa(big) + ` /dev/zero | tr '\\0' a"]`
	res, err := executeBatch(sc.ID, map[string]string{"commands": cmds})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if !strings.Contains(res.Output, "truncated") || !strings.Contains(res.Output, "read_tool_output") {
		t.Fatalf("expected a truncation note in output, got %d bytes:\n%.200s", len(res.Output), res.Output)
	}
}

// TestBatchExecBlockedCommandDoesNotAbort confirms a destructive command is
// blocked for its own block while the rest of the batch still runs.
func TestBatchExecBlockedCommandDoesNotAbort(t *testing.T) {
	sc := newBatchCtx(t)
	cmds := `["echo before", "rm -rf /", "echo after"]`
	res, err := executeBatch(sc.ID, map[string]string{"commands": cmds})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	for _, want := range []string{"before", "after", "BLOCKED"} {
		if !strings.Contains(res.Output, want) {
			t.Errorf("output missing %q:\n%s", want, res.Output)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
