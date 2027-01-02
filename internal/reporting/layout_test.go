package reporting

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"

	"github.com/go-pdf/fpdf"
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
	pdfEscapeRe = regexp.MustCompile(`(?s)\\.`)
)

// pdfUnescape decodes a string of a page: raw bytes for the core fonts, UTF-16
// for an embedded one.
func pdfUnescape(s string, embedded bool) string {
	s = pdfEscapeRe.ReplaceAllStringFunc(s, func(e string) string {
		if e == `\r` {
			return "\r"
		}
		return e[1:]
	})
	if !embedded {
		return s
	}
	units := make([]uint16, len(s)/2)
	for i := range units {
		units[i] = uint16(s[2*i])<<8 | uint16(s[2*i+1])
	}
	return string(utf16.Decode(units))
}

// readPDFText returns every string of a report with its position, width and
// font, in drawing order. The font is empty for the embedded CJK font.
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

	core, cjk := fpdf.New("P", "mm", "A4", ""), newCanvas()
	cjk.localize("zh-CN")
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
		if err != nil || !bytes.Contains(content, []byte(" Tf ET")) {
			continue // not a page
		}
		page++
		font := ""
		measure := core
		for _, op := range pdfOpRe.FindAllStringSubmatch(string(content), -1) {
			if op[1] != "" {
				if font = nameByID[op[1]]; font == "" {
					measure = cjk.Fpdf
					cjk.SetFont("", "", num(op[2]))
					continue
				}
				measure = core
				family, style, _ := strings.Cut(font, "-")
				style = strings.NewReplacer("Bold", "B", "Oblique", "I").Replace(style)
				measure.SetFont(family, style, num(op[2]))
				continue
			}
			text := pdfUnescape(op[5], font == "")
			out = append(out, pdfText{
				page: page, x: num(op[3]) / ptPerMM, y: 297 - num(op[4])/ptPerMM,
				w: measure.GetStringWidth(text), font: font, text: text,
			})
		}
	}
	for _, measure := range []*fpdf.Fpdf{core, cjk.Fpdf} {
		if err := measure.Error(); err != nil {
			t.Fatalf("measuring report text: %v", err)
		}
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

// forEachReportLanguage runs fn on the report in English and in Chinese. tr
// returns the label that the report shows for an English one.
func forEachReportLanguage(t *testing.T, scan *Scan, fn func(t *testing.T, texts []pdfText, tr func(string) string)) {
	t.Helper()
	t.Run("english", func(t *testing.T) { fn(t, englishReport(t, scan), (&canvas{}).tr) })
	t.Run("chinese", func(t *testing.T) { fn(t, chineseReport(t, scan), (&canvas{labels: translations["zh-CN"]}).tr) })
}

func layoutScan(vulns ...Vuln) *Scan {
	return &Scan{
		ID: "layout", Name: "Acme Shop", Target: "https://shop.acme.example", Status: "finished",
		StartedAt: "2026-01-02T04:00:00Z", FinishedAt: "2026-01-02T06:12:09Z", Vulns: vulns,
	}
}

func TestReportFindingsSummaryColumnsFit(t *testing.T) {
	scan := layoutScan(
		Vuln{Title: "Search injection", Severity: "critical", CVSS: 9.8, CWE: "CWE-89", OWASP: "A03:2021 Injection"},
		Vuln{Title: "Order lookup", Severity: "high", CVSS: 8.1, CWE: "CWE-639", OWASP: "A01:2021 Broken Access Control"},
		Vuln{Title: "Session cookie", Severity: "medium", CVSS: 5.9, CWE: "CWE-326 Inadequate Encryption Strength",
			CVE: "CVE-2020-10001, CVE-2020-10002", OWASP: "A07:2021 - Identification and Authentication Failures"},
		Vuln{Title: "WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW", Severity: "low", CVSS: 3.7,
			OWASP: "API4:2023 Unrestricted Resource Consumption"},
	)
	forEachReportLanguage(t, scan, func(t *testing.T, texts []pdfText, tr func(string) string) {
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
				if r := pdfRow(texts, p); len(r) == 7 && r[2].text == tr(severity) {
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
	scan := layoutScan(Vuln{
		Title: "Search injection", Severity: "critical", CVSS: 9.8, CWE: "CWE-89", OWASP: "A03",
		Description: prose, Impact: prose, TechnicalAnalysis: prose, PoCDescription: prose, Remediation: prose, Fix: prose,
	})
	const sections = 6
	texts := englishReport(t, scan)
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
}

func TestReportOWASPCoverageCountsFindings(t *testing.T) {
	scan := layoutScan(
		Vuln{Title: "One", Severity: "critical", CVSS: 9.8, OWASP: "A03:2021 Injection"},
		Vuln{Title: "Two", Severity: "high", CVSS: 7.4, OWASP: "A03:2021 - Injection"},
		Vuln{Title: "Three", Severity: "high", CVSS: 7.4, OWASP: "A03"},
		Vuln{Title: "Four", Severity: "high", CVSS: 8.1, OWASP: "A01:2021 Broken Access Control"},
		Vuln{Title: "Five", Severity: "low", CVSS: 3.1, OWASP: "Security Misconfiguration"},
	)
	want := map[string]string{"A01": "1", "A03": "3", "A05": "1"}
	forEachReportLanguage(t, scan, func(t *testing.T, texts []pdfText, tr func(string) string) {
		for _, cat := range OWASPCategories {
			row := pdfRow(texts, findPDFText(t, texts, tr(cat.Name)))
			count, status := "0", "CLEAR"
			if n := want[cat.ID]; n != "" {
				count, status = n, "FOUND"
			}
			if len(row) != 4 || row[0].text != cat.ID || row[2].text != count || row[3].text != tr(status) {
				t.Errorf("%s row is %+v, want %s findings and %s", cat.ID, row, count, status)
			}
		}
	})
}

func TestReportFindingsSummaryStartsOnPageWithRoom(t *testing.T) {
	timestampsPage := func(texts []pdfText) int {
		page := 0
		for _, p := range texts {
			if _, rest, ok := strings.Cut(p.text, " #"); ok && strings.Contains(rest, "Finding number") {
				page = p.page
			}
		}
		return page
	}
	makeVulns := func(n int) []Vuln {
		vulns := make([]Vuln, n)
		for i := range vulns {
			vulns[i] = Vuln{Title: fmt.Sprintf("Finding number %d", i+1), Severity: "medium", CVSS: 5, OWASP: "A05"}
		}
		return vulns
	}

	t.Run("few findings", func(t *testing.T) {
		forEachReportLanguage(t, layoutScan(makeVulns(5)...), func(t *testing.T, texts []pdfText, tr func(string) string) {
			got, want := findPDFText(t, texts, tr("Findings Summary")).page, timestampsPage(texts)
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
			forEachReportLanguage(t, layoutScan(makeVulns(n)...), func(t *testing.T, texts []pdfText, tr func(string) string) {
				var heading pdfText
				for _, p := range texts { // a new page also shows the name in its top corner
					if p.text == tr("Findings Summary") {
						heading = p
					}
				}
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

// useTestCJKFont makes Chinese reports use a font that is always available:
// one that ships with fpdf. It has no Chinese characters, so it draws them as
// boxes, but they get the width they have in a Chinese font, one em.
func useTestCJKFont(t *testing.T) {
	t.Helper()
	// Ask the binary where fpdf's source is. The go command cannot tell: it
	// looks for modules below HOME, which TestMain moves.
	source, _ := runtime.FuncForPC(reflect.ValueOf(fpdf.New).Pointer()).FileLine(0)
	font, err := os.ReadFile(filepath.Join(filepath.Dir(source), "font", "DejaVuSansCondensed.ttf"))
	if err != nil {
		t.Fatal(err)
	}
	table := func(name string) []byte {
		for i := range int(binary.BigEndian.Uint16(font[4:])) {
			if entry := font[12+16*i:]; string(entry[:4]) == name {
				return font[binary.BigEndian.Uint32(entry[8:]):]
			}
		}
		t.Fatalf("the test font has no %s table", name)
		return nil
	}
	// The first glyph stands for every missing one. Its width becomes the em size.
	copy(table("hmtx")[:2], table("head")[18:20])

	path := filepath.Join(t.TempDir(), "font.ttf")
	if err := os.WriteFile(path, font, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XALGORIX_PDF_CJK_FONT", path)
	resetCJKFont()
	t.Cleanup(resetCJKFont)

	pdf := newCanvas()
	pdf.localize("zh-CN")
	pdf.SetFont("Helvetica", "", 10)
	if got, want := pdf.GetStringWidth("安全"), 2*10*25.4/72; math.Abs(got-want) > 0.01 {
		t.Fatalf("two Chinese characters are %.2f mm wide in the test font, want %.2f mm", got, want)
	}
}

// resetCJKFont makes the next report look for its font again.
func resetCJKFont() { cjkFontOnce, cjkFontBytes = sync.Once{}, nil }

func englishReport(t *testing.T, scan *Scan) []pdfText {
	t.Helper()
	return reportText(t, scan, "")
}

func chineseReport(t *testing.T, scan *Scan) []pdfText {
	t.Helper()
	useTestCJKFont(t)
	return reportText(t, scan, "zh-CN")
}

// reportText renders a report and reads its text.
func reportText(t *testing.T, scan *Scan, language string) []pdfText {
	t.Helper()
	path, err := Generate(scan, Options{ScanDir: t.TempDir(), Language: language})
	if err != nil {
		t.Fatal(err)
	}
	return readPDFText(t, path)
}

// setStrings sets every string that v holds, at any depth.
func setStrings(v reflect.Value, text string) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(text)
	case reflect.Struct:
		for i := range v.NumField() {
			setStrings(v.Field(i), text)
		}
	case reflect.Slice:
		for i := range v.Len() {
			setStrings(v.Index(i), text)
		}
	case reflect.Map:
		for _, key := range v.MapKeys() {
			if v.Type().Elem().Kind() == reflect.String {
				v.SetMapIndex(key, reflect.ValueOf(text))
			}
		}
	}
}

// PDF fonts end at U+FFFF, and fpdf panics on anything above, such as emoji.
func TestChineseReportAcceptsEmoji(t *testing.T) {
	const emoji = "https://a.example/🔥"
	count := func(texts []pdfText) int {
		n := 0
		for _, p := range texts {
			n += strings.Count(p.text, "https://a.example/?")
		}
		return n
	}

	t.Run("title", func(t *testing.T) {
		scan := layoutScan(Vuln{Title: emoji, Severity: "high", CVSS: 8.1})
		// Timestamps, Findings Summary, Vulnerability Details and CWE table.
		if got := count(chineseReport(t, scan)); got != 4 {
			t.Errorf("the title is drawn %d times, want 4", got)
		}
		if got := scan.Vulns[0].Title; got != emoji {
			t.Errorf("the report changed the title in the scan record to %q", got)
		}
	})
	t.Run("every field", func(t *testing.T) {
		scan := layoutScan(Vuln{CVSS: 9.8}, Vuln{Verified: true})
		scan.PhaseStatus = map[string]string{"1": ""}
		scan.PhaseReasons = map[string]string{"1": ""}
		scan.Events = []Event{{ToolArgs: map[string]string{"command": ""}}}
		setStrings(reflect.ValueOf(scan).Elem(), emoji)
		scan.ID = "emoji"
		scan.PhaseStatus["1"] = "blocked"
		scan.Events[0].Type, scan.Events[0].ToolName = "tool_call", "terminal_execute"
		if got := count(chineseReport(t, scan)); got < 30 {
			t.Errorf("the text around the emoji is drawn %d times, want it in every field", got)
		}
	})
}

// fpdf's MultiCell drops the Chinese character at which it breaks a line.
func TestChineseReportKeepsEveryCharacter(t *testing.T) {
	long := strings.Repeat("攻击者无需登录即可读取其他用户的订单与地址信息", 8)
	scan := layoutScan(Vuln{Title: "越权访问", Severity: "high", CVSS: 8.1, PoCScript: long, ExploitationProof: long})
	scan.CompanyName = "示例电子商务科技有限公司华东区域安全运营中心"
	scan.Target = "https://shop.acme.example/订单查询"
	scan.Events = []Event{{Type: "tool_result", Output: "acme.example. 300 IN TXT \"" + long[:len("攻")*50] + "\""}}

	texts := chineseReport(t, scan)
	squeeze := func(s string) string { return strings.Join(strings.Fields(s), "") }
	var all strings.Builder
	for _, p := range texts {
		all.WriteString(squeeze(p.text))
	}
	want := map[string]string{
		"company name": scan.CompanyName,
		"narrative":    "对 " + scan.Target + " 的自动化渗透测试共发现 1 个漏洞",
		"DNS record":   "acme.example. TXT \"" + long[:len("攻")*50] + "\"",
		"proof":        long,
	}
	for english, chinese := range translations["zh-CN"] {
		if len(english) > 100 && !strings.Contains(english, "%") {
			want[english[:40]] = chinese
		}
	}
	for name, text := range want {
		if !strings.Contains(all.String(), squeeze(text)) {
			t.Errorf("%s: the report lost part of %q", name, text)
		}
	}
	for _, p := range texts {
		if p.right() > reportRightEdge {
			t.Errorf("page %d: %q ends at %.1f mm, past the right edge at %.0f mm", p.page, p.text, p.right(), reportRightEdge)
		}
	}
}

// The box behind a code block is as tall as its text, wherever on the page it
// starts, and the next section starts below it. The limit on the lines counts
// them after Chinese text wraps.
func TestReportCodeFitsItsBox(t *testing.T) {
	line := strings.Repeat("打印返回的订单数量并与正常请求比较", 5) + "\n"
	for before := 0; before < 60; before += 6 {
		scan := layoutScan(Vuln{Title: "Order lookup", Severity: "high", CVSS: 8.1,
			Description: strings.Repeat("text\n", before) + "text", PoCScript: strings.Repeat(line, 40), ExploitationProof: "id"})
		t.Run(fmt.Sprint(before), func(t *testing.T) {
			forEachReportLanguage(t, scan, func(t *testing.T, texts []pdfText, tr func(string) string) {
				label := func(name string) pdfText { return findPDFText(t, texts, strings.ToUpper(tr(name))) }
				first, last, next := label("PoC Script"), findPDFText(t, texts, "... (truncated)"), label("Exploitation Proof")
				if last.page != first.page || last.y > reportBottomEdge {
					t.Errorf("the code runs from page %d at %.0f mm to page %d at %.0f mm", first.page, first.y, last.page, last.y)
				}
				if next.page == last.page && next.y < last.y {
					t.Errorf("the next section starts at %.0f mm, above the end of the code at %.0f mm", next.y, last.y)
				}
			})
		})
	}
}

// A URL that takes two lines must not start on one page and end on the next.
func TestReportKeepsWrappedURLTogether(t *testing.T) {
	var command strings.Builder
	for i := range 40 {
		fmt.Fprintf(&command, "curl https://shop.acme.example/%02d?q=%s\n", i, strings.Repeat("a", 100))
	}
	for skip := range 2 { // whichever line of a URL the page ends on
		scan := layoutScan()
		scan.Events = []Event{{Type: "tool_call", ToolName: "terminal_execute",
			ToolArgs: map[string]string{"command": strings.Repeat("curl http://a.example\n", skip) + command.String()}}}
		texts := englishReport(t, scan)
		pages := 0
		for i, p := range texts[1:] {
			if p.page != texts[i].page && strings.Contains(p.text, "aaaa") {
				pages++
				if !strings.HasPrefix(p.text, "https://") {
					t.Errorf("page %d starts with the end of a URL: %q", p.page, p.text)
				}
			}
		}
		if pages == 0 {
			t.Error("no URL list continues on another page")
		}
	}
}

func TestReportURLListsStayOnThePage(t *testing.T) {
	long := "https://shop.acme.example/api/v2/orders?filter=" + strings.Repeat("status%3Dopen%26", 18) + "end"
	huge := "https://shop.acme.example/search?q=" + strings.Repeat("A", 5000)
	short := "https://shop.acme.example/login"
	scan := layoutScan()
	scan.Events = []Event{{
		Type: "tool_call", ToolName: "terminal_execute",
		ToolArgs: map[string]string{"command": "curl " + long + "\ncurl " + huge + "\ncurl " + short},
	}}
	forEachReportLanguage(t, scan, func(t *testing.T, texts []pdfText, _ func(string) string) {
		var all strings.Builder
		for _, p := range texts {
			all.WriteString(p.text)
			if p.right() > reportRightEdge {
				t.Errorf("page %d: text ends at %.1f mm, past the right edge at %.0f mm: %.60q", p.page, p.right(), reportRightEdge, p.text)
			}
		}
		// Each URL is in "Observed URLs & Endpoints" and in "Tested Endpoints & URLs".
		for _, u := range []string{long, short} {
			if got := strings.Count(all.String(), u); got != 2 {
				t.Errorf("%.60q is printed in full %d times, want 2", u, got)
			}
		}
	})
}

func TestReportExploitationProofHasNoMarkdown(t *testing.T) {
	proof := "**SQL injection in the search field:**\n" +
		"```http\nGET /products?q=1/**/OR/**/1 HTTP/1.1\n```\n" +
		"**Vulnerable code:**\n" +
		"```python\n**not a label:** kept\nrun(**kwargs)\n```\n" +
		"password=**** role=**admin**"
	scan := layoutScan(Vuln{Title: "Search injection", Severity: "critical", CVSS: 9.8, ExploitationProof: proof})
	want := []string{
		"SQL injection in the search field:",
		"GET /products?q=1/**/OR/**/1 HTTP/1.1",
		"Vulnerable code:",
		"**not a label:** kept",
		"run(**kwargs)",
		"password=**** role=**admin**",
	}
	texts := englishReport(t, scan)
	var got []string
	for i, p := range texts {
		if p.text == "EXPLOITATION PROOF" {
			for _, line := range texts[i+1:] {
				if line.font != "Courier" {
					break
				}
				got = append(got, line.text)
			}
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the box prints\n%q\nwant\n%q", got, want)
	}
}
