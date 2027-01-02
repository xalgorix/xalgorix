package reporting

import (
	"strings"
	"testing"
	"time"
)

// Finding fields have no length limit. A report with values a few hundred
// kilobytes long took over six minutes, because titles and table cells were
// cut one character at a time and every cut measured the whole value again.
func TestReportHandlesVeryLongFindingFields(t *testing.T) {
	scan := layoutScan(Vuln{
		Title:       strings.Repeat("Reflected XSS in the search box ", 6000), // about 190 KB
		Severity:    "high",
		CVSS:        8.1,
		CVE:         strings.Repeat("CVE-2024-12345 ", 12000), // about 180 KB
		CWE:         strings.Repeat("CWE-79 ", 20000),
		OWASP:       strings.Repeat("A03:2021 Injection ", 8000),
		Description: strings.Repeat("x **kwargs ", 3000),
	})
	forEachReportLanguage(t, scan, func(t *testing.T, texts []pdfText, _ func(string) string) {
		found := false
		for _, p := range texts {
			if strings.HasPrefix(p.text, "#1  Reflected XSS") && strings.HasSuffix(p.text, "...") {
				found = true
			}
		}
		if !found {
			t.Error("the finding card does not show the shortened title")
		}
	})
}

func TestReportWithVeryLongFieldsIsFast(t *testing.T) {
	scan := layoutScan(Vuln{
		Title:    strings.Repeat("Reflected XSS in the search box ", 6000),
		Severity: "high",
		CVE:      strings.Repeat("CVE-2024-12345 ", 12000),
	})
	start := time.Now()
	forEachReportLanguage(t, scan, func(*testing.T, []pdfText, func(string) string) {})
	if elapsed := time.Since(start); elapsed > 20*time.Second {
		t.Errorf("the two reports took %v", elapsed)
	}
}
