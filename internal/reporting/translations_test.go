package reporting

import (
	"regexp"
	"strings"
	"testing"
)

func TestTranslationsKeepTheirPlaceholders(t *testing.T) {
	verb := regexp.MustCompile(`%[.\d]*[a-z]`)
	for language, labels := range translations {
		for english, label := range labels {
			want, got := verb.FindAllString(english, -1), verb.FindAllString(label, -1)
			if strings.Join(got, " ") != strings.Join(want, " ") {
				t.Errorf("%s: %q has the placeholders %q, want %q", language, label, got, want)
			}
		}
	}
}

// Every label of the report has a translation: what the Chinese report still
// shows in Latin letters comes from the scan or is a name.
func TestChineseReportHasNoEnglishLabels(t *testing.T) {
	full := Vuln{
		Title: "0", Severity: "critical", Endpoint: "0", CVSS: 9.8, CVSSVector: "0", Description: "0", Impact: "0",
		Method: "0", CVE: "0", CWE: "CWE-89", OWASP: "A03", TechnicalAnalysis: "0", PoCDescription: "0", PoCScript: "0",
		Remediation: "0", Fix: "0", ExploitationProof: "0", VerificationMethod: "0", Verified: true,
	}
	vulns := []Vuln{full, full, full, full, full}
	for i, severity := range []string{"high", "medium", "low", "info"} {
		vulns[i+1].Severity = severity
		vulns[i+1].Verified = false
	}
	scan := &Scan{ID: "0", Target: "0", Status: "finished", StartedAt: "2026-01-02T04:00:00Z", Vulns: vulns,
		PhaseStatus: map[string]string{"1": "completed", "2": "not_applicable", "3": "blocked", "4": "not_selected", "5": "active"},
		Phases:      []int{6, 7}, PhasesWorked: []int{6},
		Events: []Event{
			{Type: "tool_call", ToolName: "terminal_execute", ToolArgs: map[string]string{"command": "curl " + strings.Repeat("http://192.0.2.7/0 ", 1)}},
			{Type: "tool_result", Output: "a.example. 300 IN A 192.0.2.7\n80/tcp open http nginx"},
		}}
	for i := range 45 {
		scan.Events[0].ToolArgs["command"] += " http://192.0.2.7/" + strings.Repeat("0", i+2)
	}

	known := regexp.MustCompile(`^(Xalgorix|XALGORIX|CVSS|CVE|CWE|OWASP|ID|CWE-89|SQL Injection|http://192.*|.*a\.example.*|.*192\.0\.2\.7.*|.*80/tcp.*|[Nn]ginx|` +
		`\d{4}-\d\d-\d\d.*|[FA]-?\d\d|https://github\.com/xalgorix/xalgorix|CWE-89.*)$`)
	latin := regexp.MustCompile(`[A-Za-z]{2}`)
	han := regexp.MustCompile(`\p{Han}`)
	seen := map[string]bool{}
	for _, p := range chineseReport(t, scan) {
		text := strings.TrimSpace(p.text)
		if latin.MatchString(text) && !han.MatchString(text) && !known.MatchString(text) && !seen[text] {
			seen[text] = true
			t.Errorf("page %d shows %q in English", p.page, text)
		}
	}
}
