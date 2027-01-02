// Package tui runs a scan from the command line and prints its progress.
package tui

import (
	"fmt"
	"net"
	"path/filepath"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

// ─── Banner ───────────────────────────────────────────────────────────────────

const Banner = `
 ██╗  ██╗ █████╗ ██╗      ██████╗  ██████╗ ██████╗ ██╗██╗  ██╗
 ╚██╗██╔╝██╔══██╗██║     ██╔════╝ ██╔═══██╗██╔══██╗██║╚██╗██╔╝
  ╚███╔╝ ███████║██║     ██║  ███╗██║   ██║██████╔╝██║ ╚███╔╝
  ██╔██╗ ██╔══██║██║     ██║   ██║██║   ██║██╔══██╗██║ ██╔██╗
 ██╔╝ ██╗██║  ██║███████╗╚██████╔╝╚██████╔╝██║  ██║██║██╔╝ ██╗
 ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝╚═╝  ╚═╝`

func toolIcon(name string) string {
	switch {
	case strings.Contains(name, "terminal"):
		return "⚡"
	case strings.Contains(name, "browser"):
		return "🌐"
	case strings.Contains(name, "file") || strings.Contains(name, "str_replace") || strings.Contains(name, "list_files") || strings.Contains(name, "search_files"):
		return "📝"
	case strings.Contains(name, "request") || strings.Contains(name, "proxy"):
		return "🔗"
	case strings.Contains(name, "python"):
		return "🐍"
	case strings.Contains(name, "note"):
		return "📌"
	case strings.Contains(name, "report"):
		return "🐛"
	case strings.Contains(name, "finish"):
		return "✅"
	case strings.Contains(name, "search"):
		return "🔍"
	case strings.Contains(name, "agent"):
		return "🤖"
	default:
		return "🔧"
	}
}

func severityIcon(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "🔴"
	case "high":
		return "🟠"
	case "medium":
		return "🟡"
	case "low":
		return "🟢"
	default:
		return "🔵"
	}
}

// ─── CLI Fallback ─────────────────────────────────────────────────────────────

// SplashText builds the splash screen text for non-interactive mode.
func SplashText(version string) string {
	var b strings.Builder
	b.WriteString(Banner)
	b.WriteString("\n\n")
	b.WriteString(fmt.Sprintf("  Welcome to Xalgorix! v%s\n", version))
	b.WriteString("  Autonomous AI Pentesting Engine\n\n")
	return b.String()
}

// FormatEvent formats an agent event for CLI display.
func FormatEvent(evt agent.Event) string {
	switch evt.Type {
	case "thinking":
		return fmt.Sprintf("  ◈ %s\n", evt.Content)
	case "tool_call":
		icon := toolIcon(evt.ToolName)
		var b strings.Builder
		b.WriteString(fmt.Sprintf(" %s %s\n", icon, evt.ToolName))
		for k, v := range evt.ToolArgs {
			if len(v) > 120 {
				v = v[:120] + "..."
			}
			b.WriteString(fmt.Sprintf("   %s: %s\n", k, v))
		}
		return b.String()
	case "tool_result":
		output := evt.ToolResult.Output
		if evt.ToolResult.Error != "" {
			output = "ERROR: " + evt.ToolResult.Error
		}
		if len(output) > 500 {
			output = output[:500] + "..."
		}
		return fmt.Sprintf("   → %s\n", output)
	case "error":
		return fmt.Sprintf("  ⚠ Error: %s\n", evt.Content)
	case "finished":
		return fmt.Sprintf("\n  ✅ Agent finished: %s\n", evt.Content)
	default:
		return ""
	}
}

// FormatVulnSummary formats the final vulnerability summary.
func FormatVulnSummary() string {
	vulns := reporting.GetVulnerabilities()
	if len(vulns) == 0 {
		return "  No vulnerabilities found.\n"
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("\n  ═══ Vulnerabilities Found: %d ═══\n\n", len(vulns)))
	for _, v := range vulns {
		icon := severityIcon(v.Severity)
		b.WriteString(fmt.Sprintf("  %s [%s] %s — %s\n", icon, v.ID, v.Title, strings.ToUpper(v.Severity)))
		if v.Endpoint != "" {
			b.WriteString(fmt.Sprintf("     Endpoint: %s\n", v.Endpoint))
		}
		if v.CVSS > 0 {
			b.WriteString(fmt.Sprintf("     CVSS: %.1f\n", v.CVSS))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// FormatCostNote prints an honest end-of-scan LLM-usage line plus a low-key
// pointer to the hosted service. Self-hosting is free to run, but the tokens the
// agent just spent were billed to the operator's own LLM provider — a cost
// that's otherwise invisible until the provider invoice arrives. Surfacing the
// count makes it visible, and points at the outcome-based hosted alternative.
// Returns "" when there were no tokens to report (e.g. a run that never called
// the model), so it stays silent when there's nothing honest to say.
func FormatCostNote(cfg *config.Config, totalTokens int, costUSD float64) string {
	if totalTokens <= 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("\n  ═══ LLM usage this scan: ~%s tokens ═══\n\n", humanizeTokens(totalTokens)))
	if isLocalProvider(cfg) {
		b.WriteString("  Ran on your local model — no API bill, just your own compute and time.\n")
	} else if costUSD > 0 {
		b.WriteString(fmt.Sprintf("  Your LLM provider reported a charge of $%.4f for those tokens.\n", costUSD))
	} else {
		b.WriteString("  Those tokens were billed to your own LLM provider.\n")
	}
	b.WriteString("  The hosted cloud runs the same exploit-verified scan for 1 credit per\n")
	b.WriteString("  live host — no API keys, no token bills, infra + OOB managed for you:\n")
	b.WriteString("    → https://www.xalgorix.com/hosted-vs-self-hosted\n")
	return b.String()
}

// humanizeTokens renders a token count compactly (2.34M / 812k / 640).
func humanizeTokens(n int) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.2fM", float64(n)/1_000_000)
	case n >= 1_000:
		return fmt.Sprintf("%.0fk", float64(n)/1_000)
	default:
		return fmt.Sprintf("%d", n)
	}
}

// isLocalProvider reports whether the active LLM runs locally (Ollama or a
// loopback endpoint), so the cost note doesn't wrongly claim a provider bill.
func isLocalProvider(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	if cfg.OllamaCompatible || strings.EqualFold(strings.TrimSpace(cfg.LLMProvider), "ollama") {
		return true
	}
	model := strings.ToLower(cfg.LLM)
	base := strings.ToLower(cfg.APIBase)
	return strings.HasPrefix(model, "ollama/") ||
		strings.Contains(model, "ollama") ||
		strings.Contains(base, "11434") ||
		strings.Contains(base, "localhost") ||
		strings.Contains(base, "127.0.0.1")
}

// RunCLI runs Xalgorix in non-interactive CLI mode.
func RunCLI(version string, cfg *config.Config, targets []string, instruction, codeScan string) {
	fmt.Print(SplashText(version))

	// Code-first scans make the source the subject. "review" runs without a
	// live target; "provision" builds & runs the source on a loopback port the
	// scope guard allowlists for this run, then DASTs it.
	guard := scopeguard.Config{BindAddr: "127.0.0.1", Port: 0}
	codeMode := agent.CodeScanNone
	switch strings.ToLower(strings.TrimSpace(codeScan)) {
	case "review", "sast", "source":
		codeMode = agent.CodeScanReview
		if len(targets) == 0 {
			targets = []string{"code://" + cliCodeLabel(cfg.SourceRepo)}
		}
		fmt.Printf("  Source review (no live target): %s\n", cfg.SourceRepo)
	case "provision", "run", "dast":
		codeMode = agent.CodeScanProvision
		port := cliPickLoopbackPort()
		guard.AllowLoopbackPorts = []int{port}
		targets = []string{fmt.Sprintf("http://127.0.0.1:%d", port)}
		fmt.Printf("  Provision + DAST from source: %s (target http://127.0.0.1:%d)\n", cfg.SourceRepo, port)
	}
	if codeMode == agent.CodeScanNone {
		fmt.Printf("  Targets: %s\n", strings.Join(targets, ", "))
	}
	if instruction != "" {
		fmt.Printf("  Instructions: %s\n", instruction)
	}
	fmt.Println()

	events := make(chan agent.Event, 256)
	// CLI mode has no dashboard listener; localGuard defaults keep the
	// loopback / RFC1918 / link-local rejection active without firing
	// the listener-port rule.
	ag := agent.NewAgent(cfg, "XalgorixAgent", events, guard)
	if codeMode != agent.CodeScanNone {
		ag.SetCodeScanMode(codeMode)
	}

	done := make(chan struct{})
	// The terminal "finished" event carries the run's cumulative token total.
	// Capturing it here is race-free: the goroutine writes it before close(done),
	// and RunCLI only reads it after <-done.
	var totalTokens int
	go func() {
		defer close(done)
		for evt := range events {
			fmt.Print(FormatEvent(evt))
			if rootFinished(evt, ag.ID) {
				totalTokens = evt.TotalTokens
				return
			}
		}
	}()

	ag.Run(targets, instruction)
	close(events)
	<-done

	fmt.Print(FormatVulnSummary())
	fmt.Print(FormatCostNote(cfg, totalTokens, ag.ScanCostUSD()))
}

// rootFinished reports whether evt ends the CLI run. Subagents forward their own "finished"
// event on the same channel when their lane completes; stopping there hid the rest of the
// root agent's work and reported a subagent's partial token total as the scan's.
func rootFinished(evt agent.Event, rootID string) bool {
	return evt.Type == "finished" && (evt.AgentID == "" || evt.AgentID == rootID)
}

// cliPickLoopbackPort returns a free loopback TCP port for a provision scan.
// Falls back to 8137 if the OS probe fails (the agent will still try to bind).
func cliPickLoopbackPort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 8137
	}
	addr, ok := l.Addr().(*net.TCPAddr)
	_ = l.Close()
	if !ok {
		return 8137
	}
	return addr.Port
}

// cliCodeLabel derives a short label from a repo URL/path for the synthesized
// "code://<label>" review target.
func cliCodeLabel(repo string) string {
	r := strings.TrimSuffix(strings.TrimSpace(repo), "/")
	r = strings.TrimSuffix(r, ".git")
	base := filepath.Base(r)
	if base == "" || base == "." || base == "/" {
		return "source"
	}
	return base
}
