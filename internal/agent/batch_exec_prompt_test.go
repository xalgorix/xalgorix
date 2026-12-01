package agent

import (
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

// TestBatchExecPromptSectionGated ensures the batch_exec methodology nudge
// appears only when the flag is on, so a flag-off build ships no extra tokens.
func TestBatchExecPromptSectionGated(t *testing.T) {
	if s := (&Agent{cfg: &config.Config{BatchExec: false}}).batchExecPromptSection(); s != "" {
		t.Errorf("flag off must yield no prompt section, got %q", s)
	}
	if s := (&Agent{}).batchExecPromptSection(); s != "" {
		t.Errorf("nil cfg must yield no prompt section, got %q", s)
	}
	on := (&Agent{cfg: &config.Config{BatchExec: true}}).batchExecPromptSection()
	if !strings.Contains(on, "batch_exec") || !strings.Contains(on, "BATCH INDEPENDENT COMMANDS") {
		t.Errorf("flag on must mention batch_exec: %q", on)
	}
}
