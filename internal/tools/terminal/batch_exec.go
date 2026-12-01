// Package terminal — batch_exec.go implements batch_exec: run several
// INDEPENDENT shell commands in one tool call instead of one terminal_execute
// per command.
//
// Each agent iteration is one LLM request, and the analysis/recon loop spends
// most of a scan's iterations running one command, reading it, then running the
// next. When a group of commands do NOT depend on each other's output (probe
// five endpoints, check three files, run four parsers over already-saved data),
// the agent can send them together: batch_exec runs each through the exact same
// guarded path as terminal_execute (destructive-command block, process guard,
// scope, auto-install, per-command timeout, the heavy-tool limit) and returns
// one labeled, per-command result block — collapsing N LLM round trips into one.
//
// It is NOT for dependent chains: if a command needs a previous command's
// output to be built, keep using terminal_execute so the agent can read the
// first result before writing the next. Commands run sequentially, so the scan's
// resource and heavy-tool limits are unchanged.
//
// Gated behind XALGORIX_BATCH_EXEC (default off) via RegisterBatchExec, so it
// ships dark for an A/B on request count before use.
package terminal

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// batchExecMaxCommands bounds one call so a single batch cannot run unbounded.
const batchExecMaxCommands = 10

// batchExecPerOutputCap bounds each command's output in the combined result so
// the whole result stays readable; the full combined result is still archived by
// the bounded-context layer and retrievable via read_tool_output.
const batchExecPerOutputCap = 8000

// batchExecItem is one command in the batch. The agent may pass a plain string
// or an object with an optional label.
type batchExecItem struct {
	Label   string `json:"label,omitempty"`
	Command string `json:"command"`
}

// UnmarshalJSON accepts either a bare command string or a {label, command} object.
func (b *batchExecItem) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "\"") {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		b.Command = s
		return nil
	}
	type raw batchExecItem
	var r raw
	if err := json.Unmarshal(data, &r); err != nil {
		return err
	}
	*b = batchExecItem(r)
	return nil
}

// RegisterBatchExec adds the batch_exec tool. It is registered only when the
// caller opts in (XALGORIX_BATCH_EXEC), mirroring the other behavior-changing,
// A/B-gated tools.
func RegisterBatchExec(r *tools.Registry) {
	r.Register(&tools.Tool{
		Name:        "batch_exec",
		Description: "Run several INDEPENDENT shell commands in ONE call instead of one terminal_execute per command — use it to collapse a group of unrelated probes or parsers (e.g. curl five endpoints, grep three saved responses, run four analysis scripts) into a single step. Each command runs through the same sandbox and guards as terminal_execute (destructive-command block, process guard, per-command timeout, auto-install, the heavy-tool limit) and the result is one labeled block per command, including failures. Commands run sequentially, so resource limits are unchanged. Do NOT use it for dependent steps: if a command's input must be built from a previous command's output, use terminal_execute so you can read the first result before writing the next. Max 10 commands per call.",
		Parameters: []tools.Parameter{
			{Name: "commands", Description: `JSON array of 1-10 INDEPENDENT shell commands. Each item is a command string, or an object {"label":"short tag","command":"..."} to label its output block. Example: ["curl -s -I https://t/a","curl -s -I https://t/b"].`, Required: true},
		},
		Execute: func(args map[string]string) (tools.Result, error) {
			return executeBatch(r.GetScanContextID(), args)
		},
	})
}

func executeBatch(contextID string, args map[string]string) (tools.Result, error) {
	raw := strings.TrimSpace(args["commands"])
	if raw == "" {
		return tools.Result{Error: "commands is required — pass a JSON array of independent shell command strings."}, nil
	}
	var items []batchExecItem
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return tools.Result{Error: fmt.Sprintf("commands must be a JSON array of command strings or {label, command} objects: %v", err)}, nil
	}
	if len(items) == 0 {
		return tools.Result{Error: "commands is an empty array — pass at least one command."}, nil
	}
	if len(items) > batchExecMaxCommands {
		return tools.Result{Error: fmt.Sprintf("too many commands (%d) — batch_exec runs at most %d per call; split the list or chain dependent steps with terminal_execute.", len(items), batchExecMaxCommands)}, nil
	}

	var out strings.Builder
	ran := 0
	for i, it := range items {
		cmd := strings.TrimSpace(it.Command)
		label := strings.TrimSpace(it.Label)
		header := fmt.Sprintf("=== [%d/%d]", i+1, len(items))
		if label != "" {
			header += " " + label
		} else {
			header += " " + firstLine(cmd, 100)
		}
		out.WriteString(header + "\n")
		if cmd == "" {
			out.WriteString("(skipped: empty command)\n\n")
			continue
		}
		res, err := executeCommandWithContextID(contextID, map[string]string{"command": cmd})
		ran++
		body := res.Output
		if err != nil {
			body = "error: " + err.Error()
		}
		out.WriteString(capText(body, batchExecPerOutputCap) + "\n\n")
	}

	return tools.Result{
		Output: strings.TrimRight(out.String(), "\n"),
		Metadata: map[string]any{
			"batch_exec": true,
			"commands":   len(items),
			"ran":        ran,
		},
	}, nil
}

// firstLine returns the first line of s, trimmed to max runes with an ellipsis.
func firstLine(s string, max int) string {
	if nl := strings.IndexByte(s, '\n'); nl >= 0 {
		s = s[:nl]
	}
	return capRunes(strings.TrimSpace(s), max)
}

// capText bounds a command's output block, noting how much was omitted.
func capText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	omitted := len(s) - max
	return s[:max] + fmt.Sprintf("\n…[%d bytes truncated — the full combined result is retrievable via read_tool_output]", omitted)
}

func capRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}
