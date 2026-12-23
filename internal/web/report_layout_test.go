package web

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/go-pdf/fpdf"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

// pdfText is one string drawn on a report page. x, y and w are millimeters
// from the top-left corner of the page.
type pdfText struct {
	page    int
	x, y, w float64
	font    string
	text    string
}

func (p pdfText) right() float64 { return p.x + p.w }

const (
	reportRightEdge  = 200.0 // right edge of the cards and tables
	reportBottomEdge = 280.0 // top of the page footer
)

var (
	pdfStreamRe = regexp.MustCompile(`(?s)stream\n(.*?)\nendstream`)
	pdfFontRe   = regexp.MustCompile(`/F([0-9a-f]{40}) (\d+) 0 R`)
	pdfBaseRe   = regexp.MustCompile(`(\d+) 0 obj\n<</Type /Font\n/BaseFont /([A-Za-z-]+)`)
	pdfOpRe     = regexp.MustCompile(`(?s)BT /F([0-9a-f]{40}) ([0-9.]+) Tf ET|BT ([0-9.-]+) ([0-9.-]+) Td \(((?:[^\\)]|\\.)*)\)\s*Tj ET`)
	pdfEscapeRe = regexp.MustCompile(`(?s)\\(.)`)
)

// readPDFText returns every string of a core-font PDF with its position,
// width and font, in drawing order.
func readPDFText(t *testing.T, path string) []pdfText {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	nameByObject := map[string]string{}
	for _, m := range pdfBaseRe.FindAllStringSubmatch(string(raw), -1) {
		nameByObject[m[1]] = m[2]
	}
	nameByID := map[string]string{}
	for _, m := range pdfFontRe.FindAllStringSubmatch(string(raw), -1) {
		nameByID[m[1]] = nameByObject[m[2]]
	}

	measure := fpdf.New("P", "mm", "A4", "")
	const ptPerMM = 72.0 / 25.4
	num := func(s string) float64 {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			t.Fatalf("bad number %q in PDF: %v", s, err)
		}
		return f
	}

	var out []pdfText
	page := 0
	for _, m := range pdfStreamRe.FindAllSubmatch(raw, -1) {
		zr, err := zlib.NewReader(bytes.NewReader(m[1]))
		if err != nil {
			continue // not a compressed stream
		}
		content, err := io.ReadAll(zr)
		if err != nil || !bytes.Contains(content, []byte("BT ")) {
			continue // not a page
		}
		page++
		font := ""
		for _, op := range pdfOpRe.FindAllStringSubmatch(string(content), -1) {
			if op[1] != "" {
				font = nameByID[op[1]]
				family, style, _ := strings.Cut(font, "-")
				style = strings.NewReplacer("Bold", "B", "Oblique", "I").Replace(style)
				measure.SetFont(family, style, num(op[2]))
				continue
			}
			text := pdfEscapeRe.ReplaceAllString(op[5], "$1")
			out = append(out, pdfText{
				page: page, x: num(op[3]) / ptPerMM, y: 297 - num(op[4])/ptPerMM,
				w: measure.GetStringWidth(text), font: font, text: text,
			})
		}
	}
	if err := measure.Error(); err != nil {
		t.Fatalf("measuring report text: %v", err)
	}
	if len(out) == 0 {
		t.Fatal("no text found in the report")
	}
	return out
}

// findPDFText returns the only string equal to text, or fails.
func findPDFText(t *testing.T, texts []pdfText, text string) pdfText {
	t.Helper()
	var found []pdfText
	for _, p := range texts {
		if p.text == text {
			found = append(found, p)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%q is drawn %d times, want once", text, len(found))
	}
	return found[0]
}

// pdfRow returns the strings on the same line as p, left to right.
func pdfRow(texts []pdfText, p pdfText) []pdfText {
	var row []pdfText
	for _, q := range texts {
		if q.page == p.page && q.y > p.y-0.5 && q.y < p.y+0.5 {
			row = append(row, q)
		}
	}
	return row
}

// forEachReportRenderer runs fn against both report renderers: the one the
// download uses for English, and the one it uses for every other language.
// The second runs without a language so that it draws with the core fonts,
// whatever fonts the machine has.
func forEachReportRenderer(t *testing.T, scan *ScanRecord, fn func(t *testing.T, texts []pdfText)) {
	t.Helper()
	t.Run("english", func(t *testing.T) {
		dir := t.TempDir()
		s := &Server{dataDir: dir, cfg: &config.Config{Language: config.DefaultLanguage}}
		path, err := s.generateReportAt(scan, dir)
		if err != nil {
			t.Fatal(err)
		}
		fn(t, readPDFText(t, path))
	})
	t.Run("localized", func(t *testing.T) {
		s := &Server{dataDir: t.TempDir()}
		path, err := s.generateReport(scan)
		if err != nil {
			t.Fatal(err)
		}
		fn(t, readPDFText(t, path))
	})
}

func layoutScan(vulns ...VulnSummary) *ScanRecord {
	return &ScanRecord{
		ID: "layout", Name: "Acme Shop", Target: "https://shop.acme.example", Status: "finished",
		StartedAt: "2026-01-02T04:00:00Z", FinishedAt: "2026-01-02T06:12:09Z", Vulns: vulns,
	}
}

func TestReportFindingsSummaryColumnsFit(t *testing.T) {
	scan := layoutScan(
		VulnSummary{Title: "Search injection", Severity: "critical", CVSS: 9.8, CWE: "CWE-89", OWASP: "A03:2021 Injection"},
		VulnSummary{Title: "Order lookup", Severity: "high", CVSS: 8.1, CWE: "CWE-639", OWASP: "A01:2021 Broken Access Control"},
		VulnSummary{Title: "Session cookie", Severity: "medium", CVSS: 5.9, CWE: "CWE-326 Inadequate Encryption Strength",
			CVE: "CVE-2020-10001, CVE-2020-10002", OWASP: "A07:2021 - Identification and Authentication Failures"},
		VulnSummary{Title: "WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW", Severity: "low", CVSS: 3.7,
			OWASP: "API4:2023 Unrestricted Resource Consumption"},
	)
	forEachReportRenderer(t, scan, func(t *testing.T, texts []pdfText) {
		for _, p := range texts {
			if p.right() > reportRightEdge {
				t.Errorf("page %d: %q ends at %.1f mm, past the right edge at %.0f mm", p.page, p.text, p.right(), reportRightEdge)
			}
		}
		for i, severity := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"} {
			id := fmt.Sprintf("F-%02d", i+1)
			var row []pdfText
			for _, p := range texts {
				if p.text != id {
					continue
				}
				if r := pdfRow(texts, p); len(r) == 7 && r[2].text == severity {
					row = r
				}
			}
			if row == nil {
				t.Fatalf("no Findings Summary row for %s", id)
			}
			for c := 1; c < len(row); c++ {
				if row[c-1].right() > row[c].x {
					t.Errorf("%s: %q runs into the next column %q", id, row[c-1].text, row[c].text)
				}
			}
			want := []string{"A03", "A01", "A07", ""}[i]
			if got := row[6].text; want != "" && got != want {
				t.Errorf("%s: OWASP column shows %q, want %q", id, got, want)
			}
		}
	})
}

func TestReportRendersMarkdownInFindings(t *testing.T) {
	prose := "The `search` parameter of **GET /products** is not escaped.\n\n" +
		"## Root cause\n" +
		"- **buildQuery()** joins `raw input`\n" +
		"- payload 1/**/UNION/**/SELECT and __import__('os') pass the filter\n\n" +
		"```python\ncursor.execute(\"SELECT 1\")\n```"
	scan := layoutScan(VulnSummary{
		Title: "Search injection", Severity: "critical", CVSS: 9.8, CWE: "CWE-89", OWASP: "A03",
		Description: prose, Impact: prose, TechnicalAnalysis: prose, PoCDescription: prose, Remediation: prose, Fix: prose,
	})
	const sections = 6
	forEachReportRenderer(t, scan, func(t *testing.T, texts []pdfText) {
		fonts := map[string][]string{}
		payloads := 0
		for _, p := range texts {
			key := strings.TrimSpace(p.text)
			fonts[key] = append(fonts[key], p.font)
			if strings.Contains(p.text, "1/**/UNION/**/SELECT and __import__('os') pass") {
				payloads++
				continue
			}
			for _, marker := range []string{"**", "`", "## "} {
				if strings.Contains(p.text, marker) {
					t.Errorf("page %d: Markdown marker %q is printed in %q", p.page, marker, p.text)
				}
			}
		}
		if payloads != sections {
			t.Errorf("the payload text is intact in %d sections, want %d", payloads, sections)
		}
		for text, want := range map[string]string{
			"GET /products":              "Helvetica-Bold",
			"Root cause":                 "Helvetica-Bold",
			"buildQuery()":               "Helvetica-Bold",
			"search":                     "Courier",
			"raw input":                  "Courier",
			`cursor.execute("SELECT 1")`: "Courier",
		} {
			got := fonts[text]
			if len(got) != sections {
				t.Errorf("%q is drawn %d times, want %d", text, len(got), sections)
			}
			for _, font := range got {
				if font != want {
					t.Errorf("%q is drawn in %s, want %s", text, font, want)
				}
			}
		}
	})
}

func TestReportOWASPCoverageCountsFindings(t *testing.T) {
	scan := layoutScan(
		VulnSummary{Title: "One", Severity: "critical", CVSS: 9.8, OWASP: "A03:2021 Injection"},
		VulnSummary{Title: "Two", Severity: "high", CVSS: 7.4, OWASP: "A03:2021 - Injection"},
		VulnSummary{Title: "Three", Severity: "high", CVSS: 7.4, OWASP: "A03"},
		VulnSummary{Title: "Four", Severity: "high", CVSS: 8.1, OWASP: "A01:2021 Broken Access Control"},
		VulnSummary{Title: "Five", Severity: "low", CVSS: 3.1, OWASP: "Security Misconfiguration"},
	)
	want := map[string]string{"A01": "1", "A03": "3", "A05": "1"}
	forEachReportRenderer(t, scan, func(t *testing.T, texts []pdfText) {
		for _, cat := range owaspCategories {
			row := pdfRow(texts, findPDFText(t, texts, cat.Name))
			count, status := "0", "CLEAR"
			if n := want[cat.ID]; n != "" {
				count, status = n, "FOUND"
			}
			if len(row) != 4 || row[0].text != cat.ID || row[2].text != count || row[3].text != status {
				t.Errorf("%s row is %+v, want %s findings and %s", cat.ID, row, count, status)
			}
		}
	})
}

func TestReportFindingsSummaryStartsOnPageWithRoom(t *testing.T) {
	timestampsPage := func(texts []pdfText) int {
		page := 0
		for _, p := range texts {
			if strings.HasPrefix(strings.TrimSpace(p.text), "Vuln #") {
				page = p.page
			}
		}
		return page
	}
	makeVulns := func(n int) []VulnSummary {
		vulns := make([]VulnSummary, n)
		for i := range vulns {
			vulns[i] = VulnSummary{Title: fmt.Sprintf("Finding number %d", i+1), Severity: "medium", CVSS: 5, OWASP: "A05"}
		}
		return vulns
	}

	t.Run("few findings", func(t *testing.T) {
		forEachReportRenderer(t, layoutScan(makeVulns(5)...), func(t *testing.T, texts []pdfText) {
			got, want := findPDFText(t, texts, "Findings Summary").page, timestampsPage(texts)
			if got != want {
				t.Errorf("Findings Summary starts on page %d, but page %d has room under the timestamps", got, want)
			}
		})
	})

	// However many rows the timestamps take, the summary must stay readable:
	// its heading, table header and first rows on one page, and nothing drawn
	// over the page footer.
	for n := 1; n <= 20; n++ {
		t.Run(fmt.Sprintf("%d findings", n), func(t *testing.T) {
			forEachReportRenderer(t, layoutScan(makeVulns(n)...), func(t *testing.T, texts []pdfText) {
				heading := findPDFText(t, texts, "Findings Summary")
				rows := 0
				for _, p := range texts {
					if !strings.HasPrefix(p.text, "F-") || len(pdfRow(texts, p)) != 7 {
						continue
					}
					if p.y > reportBottomEdge {
						t.Errorf("page %d: row %s is drawn at %.1f mm, over the footer", p.page, p.text, p.y)
					}
					if p.page == heading.page {
						rows++
					}
				}
				if want := min(n, 5); rows < want {
					t.Errorf("%d summary rows share a page with the heading, want at least %d", rows, want)
				}
			})
		})
	}
}
