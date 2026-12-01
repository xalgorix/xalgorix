package agent

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools/terminal"
)

func newBatchExecAgent(t *testing.T, allowLocal bool) *Agent {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not available")
	}
	t.Setenv("HOME", t.TempDir())
	sc := scanctx.New("batchx-"+t.Name(), t.TempDir())
	sc.Terminal.SetWorkDir(sc.ScanDir)
	scanctx.Activate(sc)
	t.Cleanup(func() {
		terminal.CleanupContext(sc.ID)
		scanctx.Deactivate(sc.ID)
	})
	return &Agent{
		localGuard: scopeguard.Config{AllowLocalTargets: allowLocal},
		scanCtx:    sc,
		ctx:        context.Background(),
		targets:    []string{"https://pentest-ground.com:9000"},
		state:      &ScanState{},
	}
}

func TestBatchExecValidation(t *testing.T) {
	ag := newBatchExecAgent(t, true)
	cases := []struct{ name, arg, want string }{
		{"missing", "", "commands is required"},
		{"malformed", "not json", "JSON array"},
		{"empty array", "[]", "empty array"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ag.batchExecTool(map[string]string{"commands": tc.arg})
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
	ag := newBatchExecAgent(t, true)
	var b strings.Builder
	b.WriteString("[")
	for i := 0; i < batchExecMaxCommands+1; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"echo x"`)
	}
	b.WriteString("]")
	res, err := ag.batchExecTool(map[string]string{"commands": b.String()})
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
	ag := newBatchExecAgent(t, true)
	cmds := `[
		"echo first-out",
		{"label":"middle","command":"echo mid-out; exit 5"},
		"echo third-out"
	]`
	res, err := ag.batchExecTool(map[string]string{"commands": cmds})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if res.Error != "" {
		t.Fatalf("unexpected tool error: %s", res.Error)
	}
	if n, _ := res.Metadata["ran"].(int); n != 3 {
		t.Errorf("ran=%v want 3 (output:\n%s)", res.Metadata["ran"], res.Output)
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
	ag := newBatchExecAgent(t, true)
	big := batchExecPerOutputCap + 5000
	cmds := `["head -c ` + itoaBX(big) + ` /dev/zero | tr '\\0' a"]`
	res, err := ag.batchExecTool(map[string]string{"commands": cmds})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if !strings.Contains(res.Output, "truncated") || !strings.Contains(res.Output, "read_tool_output") {
		t.Fatalf("expected a truncation note, got %d bytes:\n%.200s", len(res.Output), res.Output)
	}
}

// TestBatchExecScopeGuardPerCommand is the parity test for the reworked design:
// each sub-command passes the SAME out-of-scope guard the main dispatch loop
// applies, so a batched command aimed at the operator's own machine is blocked
// per command (not executed) while an in-scope command in the same batch runs.
func TestBatchExecScopeGuardPerCommand(t *testing.T) {
	ag := newBatchExecAgent(t, false) // do NOT allow local targets
	cmds := `["echo in-scope-ran", "curl -s http://127.0.0.1:9999/"]`
	res, err := ag.batchExecTool(map[string]string{"commands": cmds})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if !strings.Contains(res.Output, "in-scope-ran") {
		t.Errorf("in-scope command should have run:\n%s", res.Output)
	}
	if !strings.Contains(res.Output, "OUT-OF-SCOPE") && !strings.Contains(res.Output, "operator's machine") {
		t.Fatalf("loopback command must be blocked by the scope guard:\n%s", res.Output)
	}
	if b, _ := res.Metadata["blocked"].(int); b != 1 {
		t.Errorf("blocked=%v want 1", res.Metadata["blocked"])
	}
	if r, _ := res.Metadata["ran"].(int); r != 1 {
		t.Errorf("ran=%v want 1 (only the in-scope command)", res.Metadata["ran"])
	}
}

// TestBatchExecNormalizesLikeTerminal proves batched commands are put through the
// same normalization a lone terminal_execute command gets: with scan headers
// configured, the shared normalizeTerminalCommand injects them into a curl.
func TestBatchExecNormalizesLikeTerminal(t *testing.T) {
	ag := newBatchExecAgent(t, true)
	cfg := config.Get()
	old := cfg.ScanHeaders
	cfg.ScanHeaders = []string{"X-Bug-Bounty: parity-test"}
	t.Cleanup(func() { cfg.ScanHeaders = old })

	got, _ := ag.normalizeTerminalCommand("curl -s https://pentest-ground.com:9000/")
	if !strings.Contains(got, "X-Bug-Bounty: parity-test") {
		t.Fatalf("normalizeTerminalCommand did not inject the scan header: %q", got)
	}
}

// TestBatchExecBlockedCommandDoesNotAbort confirms a destructive command is
// blocked (by the inner terminal guard) for its own block while the rest run.
func TestBatchExecBlockedCommandDoesNotAbort(t *testing.T) {
	ag := newBatchExecAgent(t, true)
	cmds := `["echo before", "rm -rf /", "echo after"]`
	res, err := ag.batchExecTool(map[string]string{"commands": cmds})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	for _, want := range []string{"before", "after", "BLOCKED"} {
		if !strings.Contains(res.Output, want) {
			t.Errorf("output missing %q:\n%s", want, res.Output)
		}
	}
}

func itoaBX(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
