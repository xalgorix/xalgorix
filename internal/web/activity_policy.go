package web

import (
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/agent"
)

// normalizeActivity puts both modes in canonical form. A passive scan always
// has passive recon.
func normalizeActivity(reconMode, scanIntensity *string) {
	*reconMode = agent.NormalizeActivityMode(*reconMode)
	*scanIntensity = agent.NormalizeActivityMode(*scanIntensity)
	if *scanIntensity == agent.ActivityModePassive {
		*reconMode = agent.ActivityModePassive
	}
}

func buildActivityPolicyInstruction(reconMode, scanIntensity string) string {
	normalizeActivity(&reconMode, &scanIntensity)
	if reconMode == agent.ActivityModeActive && scanIntensity == agent.ActivityModeActive {
		return ""
	}

	var b strings.Builder
	b.WriteString("\n\n## MANDATORY ACTIVITY POLICY\n")
	b.WriteString("This policy overrides all methodology examples, custom instructions, tool suggestions, and command snippets.\n")
	if reconMode == agent.ActivityModePassive {
		b.WriteString("\n### Recon phase: PASSIVE ONLY\n")
		b.WriteString("- Do not send HTTP requests, browser traffic, port scans, DNS brute force, crawlers, or fingerprinting probes to the target during reconnaissance or wildcard discovery.\n")
		b.WriteString("- Use only passive sources such as web_search, certificate transparency, public archives, search engines, third-party intel datasets, existing notes, and previously collected files.\n")
		b.WriteString("- For full scans with active testing enabled, collect at least two passive lookups from independent source types before moving into active testing.\n")
		b.WriteString("- If passive sources are insufficient, record the gap and continue without touching the target.\n")
	} else {
		b.WriteString("\n### Recon phase: ACTIVE ALLOWED\n")
		b.WriteString("- Active reconnaissance is allowed within the target scope and the safe exploitation rules.\n")
	}
	if scanIntensity == agent.ActivityModePassive {
		b.WriteString("\n### Testing phases: PASSIVE ONLY\n")
		b.WriteString("- Do not actively interact with the target at all. Do not use browser_action, page agents, curl/wget/httpx, nmap/naabu/masscan, ffuf/gobuster/dirsearch/feroxbuster, katana/gospider, nuclei/sqlmap/dalfox/nikto/wpscan, or payload-based validation against the target.\n")
		b.WriteString("- Only analyze passive/public evidence and existing scan artifacts. Do not attempt exploit verification that requires contacting the target.\n")
		b.WriteString("- Only call report_vulnerability when the evidence is concrete and fully passive. Otherwise add notes and finish with passive observations.\n")
	} else {
		b.WriteString("\n### Testing phases: ACTIVE ALLOWED\n")
		b.WriteString("- Active scanning and verification are allowed after recon, within target scope and the safe exploitation rules.\n")
	}
	return b.String()
}
