// Package agent — batch_exec.go implements batch_exec: run several INDEPENDENT
// shell commands in one tool call instead of one terminal_execute per command.
//
// Each agent iteration is one LLM request, and the analysis/recon loop spends
// most of a scan's iterations running one command, reading it, then running the
// next. When a group of commands do NOT depend on each other's output (probe
// several endpoints, grep several saved responses, run several parsers),
// batch_exec sends them together and returns one labeled block per command,
// collapsing N LLM round trips into one.
//
// Parity with terminal_execute is the whole point of this living in the agent
// package: each sub-command is put through the SAME pre-dispatch pipeline a lone
// terminal_execute call gets — the ordered block guards (activity policy, phase,
// auth prerequisite, out-of-scope, target boundary) via firstToolBlock, then the
// rate-policy/scan-header/dirbuster normalization via normalizeTerminalCommand —
// before it runs through the terminal executor. A command that a guard refuses is
// reported in its own block and skipped; it never aborts the batch. Commands run
// sequentially, so resource and heavy-tool limits are unchanged.
//
// It is NOT for dependent chains: when a command's input must be built from a
// previous command's output, terminal_execute is used so the agent can read the
// first result before writing the next.
//
// Gated behind XALGORIX_BATCH_EXEC (default off).
package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/tools"
	"github.com/xalgord/xalgorix/v4/internal/tools/terminal"
)

const (
	batchExecMaxCommands  = 10
	batchExecPerOutputCap = 8000
)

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

func (a *Agent) registerBatchExecTool(reg *tools.Registry) {
	reg.Register(&tools.Tool{
		Name:        "batch_exec",
		Description: "Run several INDEPENDENT shell commands in ONE call instead of one terminal_execute per command — use it to collapse a group of unrelated probes or parsers (e.g. curl five endpoints, grep three saved responses, run four analysis scripts) into a single step. Each command passes the same scope/rate/activity guards and the same sandbox as terminal_execute, and gets the same rate-limit and scan-header normalization; the result is one labeled block per command, including any that are blocked or fail. Commands run sequentially, so resource limits are unchanged. Use it for quick independent probes; run a single heavy or long scan (nmap, nuclei, sqlmap, ffuf and other content-discovery tools) as its own terminal_execute, not inside a batch. Do NOT use it for dependent steps: if a command's input must be built from a previous command's output, use terminal_execute so you can read the first result before writing the next. Max 10 commands per call.",
		Parameters: []tools.Parameter{
			{Name: "commands", Description: `JSON array of 1-10 INDEPENDENT shell commands. Each item is a command string, or an object {"label":"short tag","command":"..."} to label its output block. Example: ["curl -s -I https://t/a","curl -s -I https://t/b"].`, Required: true},
		},
		Execute: a.batchExecTool,
	})
}

func (a *Agent) batchExecTool(args map[string]string) (tools.Result, error) {
	raw := strings.TrimSpace(args["commands"])
	if raw == "" {
		return tools.Result{Error: "commands is required — pass a JSON array of independent shell command strings."}, nil
	}
	var items []batchExecItem
	if err := decodeToolListArg(raw, &items, "commands"); err != nil {
		return tools.Result{Error: fmt.Sprintf("commands must be a JSON array of command strings or {label, command} objects: %v", err)}, nil
	}
	if len(items) == 0 {
		return tools.Result{Error: "commands is an empty array — pass at least one command."}, nil
	}
	if len(items) > batchExecMaxCommands {
		return tools.Result{Error: fmt.Sprintf("too many commands (%d) — batch_exec runs at most %d per call; split the list or chain dependent steps with terminal_execute.", len(items), batchExecMaxCommands)}, nil
	}

	contextID := ""
	if a.scanCtx != nil {
		contextID = a.scanCtx.ID
	}

	var out strings.Builder
	ran, blocked := 0, 0
	for i, it := range items {
		cmd := strings.TrimSpace(it.Command)
		label := strings.TrimSpace(it.Label)
		header := fmt.Sprintf("=== [%d/%d]", i+1, len(items))
		if label != "" {
			header += " " + label
		} else {
			header += " " + batchExecFirstLine(cmd, 100)
		}
		out.WriteString(header + "\n")
		if cmd == "" {
			out.WriteString("(skipped: empty command)\n\n")
			continue
		}

		// Same pre-dispatch block guards the main loop applies to every tool
		// call — evaluated per sub-command as terminal_execute, so a batched
		// command cannot slip past scope/activity/boundary checks. Use the
		// side-effect-free variant so checking many sub-commands does not inflate
		// the agent's per-call consecutive-blocked-call counter.
		if reason, isBlocked := a.firstToolBlockReason("terminal_execute", map[string]string{"command": cmd}); isBlocked {
			blocked++
			out.WriteString(batchExecCap(reason, batchExecPerOutputCap) + "\n\n")
			continue
		}

		// Same normalization a lone terminal_execute command gets: rate policy,
		// scan/attribution headers, dirbuster runtime cap, flag fixups.
		normalized, _ := a.normalizeTerminalCommand(cmd)

		res, err := terminal.ExecuteCommandForContext(contextID, normalized)
		ran++
		body := res.Output
		if err != nil {
			body = "error: " + err.Error()
		}
		out.WriteString(batchExecCap(body, batchExecPerOutputCap) + "\n\n")
	}

	return tools.Result{
		Output: strings.TrimRight(out.String(), "\n"),
		Metadata: map[string]any{
			"batch_exec": true,
			"commands":   len(items),
			"ran":        ran,
			"blocked":    blocked,
		},
	}, nil
}

// batchExecFirstLine returns the first line of s, trimmed to max runes with an
// ellipsis, for a readable per-command header.
func batchExecFirstLine(s string, max int) string {
	if nl := strings.IndexByte(s, '\n'); nl >= 0 {
		s = s[:nl]
	}
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// batchExecCap bounds a command's output block, noting how much was omitted. The
// full combined result is archived and retrievable via read_tool_output.
func batchExecCap(s string, max int) string {
	if len(s) <= max {
		return s
	}
	omitted := len(s) - max
	return s[:max] + fmt.Sprintf("\n…[%d bytes truncated — the full combined result is retrievable via read_tool_output]", omitted)
}
