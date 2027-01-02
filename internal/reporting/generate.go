package reporting

import (
	"bytes"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/go-pdf/fpdf"
)

// naText is the ASCII placeholder used where a value is absent (CVSS/CVE/CWE
// columns, etc.). It replaces the em dash previously used as a literal — the
// core-font (cp1252) PDF renderer would otherwise emit mojibake for it.
const naText = "-"

// asciiPunct maps the non-ASCII punctuation/symbols the LLM commonly emits to
// safe ASCII equivalents. The PDF is rendered with fpdf's standard Helvetica/
// Courier fonts, which are single-byte (cp1252): writing raw UTF-8 bytes makes
// an em dash "—" (0xE2 0x80 0x94) render as "â€". Transliterating to ASCII up
// front keeps the exported PDF readable and mojibake-free while leaving the
// HTML report (real UTF-8) untouched.
var asciiPunct = map[rune]string{
	'‐': "-", '‑': "-", '‒': "-", '–': "-", '—': "-",
	'―': "-", '−': "-",
	'‘': "'", '’': "'", '‚': "'", '‛': "'",
	'′': "'", '‵': "'",
	'“': "\"", '”': "\"", '„': "\"", '‟': "\"",
	'″': "\"", '‶': "\"", '«': "\"", '»': "\"",
	'‹': "'", '›': "'",
	'…': "...", '•': "*", '·': "*", '‣': "*", '◦': "*",
	'→': "->", '⇒': "=>", '←': "<-", '⇐': "<=",
	'↔': "<->", '⇔': "<=>",
	'\u00A0': " ", '\u2009': " ", '\u200A': " ", '\u202F': " ", '\u2007': " ",
	'×': "x", '⁄': "/",
	'✓': "[x]", '✔': "[x]", '✅': "[x]",
	'✗': "[!]", '✘': "[!]", '❌': "[!]", '⚠': "[!]",
}

// sanitizeForPDF transliterates non-ASCII text to an ASCII-safe form so the
// core-font PDF renderer never produces mojibake. ASCII (including newlines
// and tabs) passes through untouched; known punctuation/symbols are mapped to
// ASCII equivalents; any remaining printable non-ASCII rune becomes '?' and
// non-printable runes are dropped.
func sanitizeForPDF(s string) string {
	if s == "" {
		return s
	}
	isASCII := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			isASCII = false
			break
		}
	}
	if isASCII {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r < 0x80:
			b.WriteRune(r)
		case asciiPunct[r] != "":
			b.WriteString(asciiPunct[r])
		case r == '\uFEFF' || unicode.Is(unicode.Mn, r):
			// BOM / combining marks: drop.
		case unicode.IsPrint(r):
			b.WriteByte('?')
		}
	}
	return b.String()
}

// CleanScan returns a copy of scan with clean applied to every text a report
// draws. It never mutates the caller's struct.
func CleanScan(scan *Scan, clean func(string) string) *Scan {
	each := func(fields ...*string) {
		for _, field := range fields {
			*field = clean(*field)
		}
	}
	values := func(m map[string]string) map[string]string {
		out := make(map[string]string, len(m))
		for key, value := range m {
			out[key] = clean(value)
		}
		return out
	}

	c := *scan
	each(&c.ID, &c.Name, &c.Target, &c.StartedAt, &c.FinishedAt, &c.Status, &c.CompanyName)
	c.PhaseReasons = values(scan.PhaseReasons)
	c.Vulns = slices.Clone(scan.Vulns)
	for i := range c.Vulns {
		v := &c.Vulns[i]
		each(&v.Title, &v.Severity, &v.Target, &v.Endpoint, &v.CVSSVector, &v.Description, &v.Impact,
			&v.Method, &v.CVE, &v.CWE, &v.OWASP, &v.TechnicalAnalysis, &v.PoCDescription, &v.PoCScript,
			&v.Remediation, &v.Fix, &v.ExploitationProof, &v.VerificationMethod)
	}
	c.Events = slices.Clone(scan.Events)
	for i := range c.Events {
		e := &c.Events[i]
		each(&e.Content, &e.ToolName, &e.Output, &e.Error)
		e.ToolArgs = values(e.ToolArgs)
	}
	return &c
}

// Options configures a single Generate invocation.
//
// LogoPath is an OPTIONAL pre-resolved, pre-validated absolute path to a
// PNG/JPEG logo for trusted local callers. The web layer supplies LogoData
// and LogoType (png/jpeg) instead, so the renderer cannot reopen a user path.
// LogoData takes precedence over LogoPath. With neither, branding uses initials.
//
// ScanDir is the per-scan working directory. When non-empty the report
// is written to <ScanDir>/<filename>; otherwise it is written to
// <FallbackDir>/<filename>. The naming and fallback rules match the
// previous (*Server).generateReport behavior exactly.
//
// FallbackDir is consulted only when ScanDir is empty.
type Options struct {
	LogoPath    string
	LogoData    []byte
	LogoType    string
	ScanDir     string
	FallbackDir string
}

// Generate renders the branded PDF report for scan and writes it to disk.
// It returns the absolute output path on success.
//
// Visual design: rounded, hairline-bordered cards on a dark canvas, a
// small outline-icon language, and a page chrome (breadcrumb + footer)
// repeated on every page. This mirrors the Xalgorix product's own report
// mockups rather than being an original layout — see the design review
// thread that produced it for the reference pages. The palette (colors,
// severity coding) is unchanged from ThemePalette; only how it is applied
// changed.
func Generate(scan *Scan, opts Options) (string, error) {
	// The PDF is rendered with fpdf's core cp1252 fonts, which mojibake raw
	// UTF-8. Work from an ASCII-transliterated copy so every downstream write
	// is safe; the caller's original struct (used by the UTF-8 HTML report) is
	// left untouched.
	scan = CleanScan(scan, sanitizeForPDF)
	mappings := make([]Mappings, len(scan.Vulns))
	for i, v := range scan.Vulns {
		mappings[i] = InferMappings(v)
	}

	pdf := newCanvas()
	drawCover(pdf, scan, opts)
	drawSummary(pdf, scan)
	drawMethodology(pdf, scan)
	drawRecon(pdf, scan)
	drawTimestamps(pdf, scan)
	if len(scan.Vulns) > 0 {
		drawFindingsTable(pdf, scan, mappings)
		drawFindings(pdf, scan, mappings)
	}
	drawEndpoints(pdf, scan)
	drawDisclaimer(pdf)
	if len(scan.Vulns) > 0 {
		drawReferenceIndex(pdf, scan, mappings)
	}

	outPath := OutputPath(scan.ID, opts.ScanDir, opts.FallbackDir)
	if err := pdf.OutputFileAndClose(outPath); err != nil {
		return "", fmt.Errorf("failed to generate PDF: %w", err)
	}

	return outPath, nil
}

// OutputPath returns where the PDF of a scan is written: in scanDir, or in
// fallbackDir when there is none. A scan without an ID takes the name of its
// directory.
func OutputPath(scanID, scanDir, fallbackDir string) string {
	if strings.TrimSpace(scanID) == "" && scanDir != "" {
		scanID = filepath.Base(scanDir)
	}
	if strings.TrimSpace(scanID) == "" {
		scanID = "scan"
	}
	dir := scanDir
	if dir == "" {
		dir = fallbackDir
	}
	return filepath.Join(dir, fmt.Sprintf("xalgorix_report_%s.pdf", scanID))
}

func drawCover(pdf *canvas, scan *Scan, opts Options) {
	// AddPage() already ran paintPage via SetHeaderFunc (canvas fill +
	// texture); only thicken the top accent bar for the cover's bolder
	// brand treatment, don't repaint over the texture.
	pdf.AddPage()
	pdf.drawRect(0, 0, pageW, 3, accent)

	pdf.SetXY(marginX, 16)
	pdf.SetFont("Helvetica", "B", 20)
	pdf.setColor(white)
	pdf.CellFormat(150, 8, "Xalgorix", "", 1, "L", false, 0, "")
	pdf.SetX(marginX)
	pdf.SetFont("Helvetica", "", 8.5)
	pdf.setColor(gray)
	pdf.CellFormat(150, 5, "Autonomous AI-powered security assessment", "", 1, "L", false, 0, "")

	titleW := cardW
	if opts.LogoPath != "" || len(opts.LogoData) > 0 {
		titleW = cardW - 66
		pdf.logo(opts, marginX+cardW-58, 40, 58)
	}

	pdf.SetXY(marginX, 42)
	pdf.SetFont("Helvetica", "B", 30)
	pdf.setColor(white)
	pdf.MultiCell(titleW, 12, "SECURITY\nASSESSMENT", "", "L", false)
	pdf.SetX(marginX)
	pdf.setColor(accent)
	pdf.CellFormat(titleW, 12, "REPORT", "", 1, "L", false, 0, "")
	pdf.drawRect(marginX, pdf.GetY()+2, 34, 1, accent)
	pdf.Ln(8)

	pdf.SetX(marginX)
	pdf.iconCircled("globe", marginX+3, pdf.GetY()+3, 3, accent, accent)
	pdf.SetXY(marginX+9, pdf.GetY())
	pdf.SetFont("Helvetica", "", 10)
	pdf.setColor(white)
	pdf.CellFormat(titleW-9, 6.5, DisplayText(BrandName(scan), "Target", 60), "", 1, "L", false, 0, "")
	pdf.SetX(marginX)
	pdf.iconCircled("link", marginX+3, pdf.GetY()+3, 3, accent, accent)
	pdf.SetXY(marginX+9, pdf.GetY())
	pdf.SetFont("Courier", "", 8.5)
	pdf.setColor(accent)
	pdf.CellFormat(titleW-9, 6.5, DisplayText(scan.Target, "No target recorded", 70), "", 1, "L", false, 0, "")
	pdf.Ln(4)

	coverScore := RiskScore(scan.Vulns)
	coverLabel := RiskLabel(coverScore)
	coverColor := sevColor(strings.ToLower(coverLabel))

	statY := pdf.GetY() + 4
	statGap := 6.0
	statW := (cardW - 3*statGap) / 4.0
	statH := 30.0
	coverStats := []struct {
		iconKind, label, value string
		color                  [3]int
	}{
		{"check", "STATUS", strings.ToUpper(DisplayText(scan.Status, "unknown", 14)), accent},
		{"shield", "RISK", coverLabel, coverColor},
		{"target", "FINDINGS", fmt.Sprintf("%d", len(scan.Vulns)), red},
		{"calendar", "STARTED", FormatDate(ParseTime(scan.StartedAt)), white},
	}
	for i, s := range coverStats {
		x := marginX + float64(i)*(statW+statGap)
		pdf.card(x, statY, statW, statH, border)
		pdf.iconCircled(s.iconKind, x+statW/2, statY+9, 4.4, s.color, s.color)
		pdf.SetXY(x+2, statY+16.5)
		pdf.SetFont("Helvetica", "", 7)
		pdf.setColor(gray)
		pdf.CellFormat(statW-4, 4, s.label, "", 1, "C", false, 0, "")
		pdf.hairline(x+statW/2-6, statY+21.5, x+statW/2+6, border)
		pdf.SetXY(x+2, statY+23.5)
		pdf.SetFont("Helvetica", "B", 11)
		pdf.setColor(s.color)
		pdf.CellFormat(statW-4, 6, s.value, "", 0, "C", false, 0, "")
	}

	scanIDY := statY + statH + 8
	pdf.card(marginX, scanIDY, cardW, 20, border)
	pdf.iconCircled("scanCorners", marginX+14, scanIDY+10, 7, accent, accent)
	pdf.vline(marginX+25, scanIDY+4, scanIDY+16, border)
	pdf.SetXY(marginX+31, scanIDY+4)
	pdf.SetFont("Helvetica", "B", 7.5)
	pdf.setColor(gray)
	pdf.CellFormat(130, 4, "SCAN ID", "", 1, "L", false, 0, "")
	pdf.SetXY(marginX+31, scanIDY+9.5)
	pdf.SetFont("Courier", "", 9.5)
	pdf.setColor(white)
	pdf.CellFormat(130, 5, DisplayText(scan.ID, "not recorded", 60), "", 0, "L", false, 0, "")
	pdf.icon("copy", marginX+cardW-16, scanIDY+6, 8, gray)

	pdf.SetY(258)
	pdf.hairline(marginX, pdf.GetY(), marginX+cardW, border)
	pdf.Ln(6)
	pdf.SetFont("Helvetica", "B", 9)
	pdf.setColor(accent)
	pdf.CellFormat(20, 5, "XALGORIX", "", 0, "L", false, 0, "")
	pdf.SetFont("Helvetica", "", 8)
	pdf.setColor(gray)
	pdf.CellFormat(160, 5, "  |  AUTONOMOUS AI-POWERED SECURITY ASSESSMENT", "", 1, "L", false, 0, "")
	pdf.SetFillColor(accent[0], accent[1], accent[2])
	pdf.Polygon([]fpdf.PointType{
		{X: marginX + cardW - 8, Y: 266}, {X: marginX + cardW, Y: 266}, {X: marginX + cardW, Y: 274},
	}, "F")
	pdf.drawRect(0, 294, pageW, 3, accent)
}

// logo draws the customer's logo centered in a size x size box at (x, y).
func (pdf *canvas) logo(opts Options, x, y, size float64) {
	path := opts.LogoPath
	var info *fpdf.ImageInfoType
	if len(opts.LogoData) > 0 {
		path = "uploaded-report-logo"
		info = pdf.RegisterImageOptionsReader(path, fpdf.ImageOptions{ImageType: opts.LogoType}, bytes.NewReader(opts.LogoData))
	} else {
		info = pdf.RegisterImage(path, "")
	}
	if info == nil || info.Height() <= 0 || info.Width() <= 0 {
		return
	}
	w := size
	h := info.Height() * w / info.Width()
	if h > size {
		h = size
		w = info.Width() * h / info.Height()
	}
	pdf.ImageOptions(path, x+(size-w)/2, y+(size-h)/2, w, h, false, fpdf.ImageOptions{}, 0, "")
}

func drawSummary(pdf *canvas, scan *Scan) {
	pdf.newPage()
	pdf.pageHeader("Executive Summary", "Executive Summary", accent)

	type statCard struct {
		label, value, iconKind string
		color                  [3]int
	}

	// The rollup is delegated to RollupSeverities so the cover-page numbers
	// stay in lock-step with the value returned to API callers (e.g. the
	// cloud Reports list endpoint).
	rollup := RollupSeverities(scan.Vulns)

	cards := []statCard{
		{"Total Vulnerabilities", fmt.Sprintf("%d", len(scan.Vulns)), "target", accent},
		{"Critical", fmt.Sprintf("%d", rollup.Critical), sevIcon("critical"), red},
		{"High", fmt.Sprintf("%d", rollup.High), sevIcon("high"), orange},
		{"Medium", fmt.Sprintf("%d", rollup.Medium), sevIcon("medium"), amber},
		{"Low", fmt.Sprintf("%d", rollup.Low), sevIcon("low"), greenLow},
		{"Info", fmt.Sprintf("%d", rollup.Info), sevIcon(""), gray},
	}

	gap := 6.0
	sw := (cardW - 2*gap) / 3.0
	sh := 22.0
	y0 := pdf.GetY()
	for i, c := range cards {
		col := i % 3
		row := i / 3
		x := marginX + float64(col)*(sw+gap)
		cy := y0 + float64(row)*(sh+gap)
		pdf.card(x, cy, sw, sh, border)
		pdf.iconCircled(c.iconKind, x+8, cy+7, 4, c.color, c.color)
		pdf.SetXY(x+14, cy+4.5)
		pdf.SetFont("Helvetica", "", 8)
		pdf.setColor(gray)
		pdf.CellFormat(sw-16, 5, c.label, "", 1, "L", false, 0, "")
		pdf.SetXY(x+5, cy+12.5)
		pdf.SetFont("Helvetica", "B", 16)
		pdf.setColor(c.color)
		pdf.CellFormat(sw-10, 8, c.value, "", 0, "L", false, 0, "")
	}
	pdf.SetY(y0 + 2*(sh+gap) + 6)

	// ── Overall risk — one card, two halves ──
	score := RiskScore(scan.Vulns)
	label := RiskLabel(score)
	riskColor := sevColor(strings.ToLower(label))

	riskY := pdf.GetY()
	pdf.card(marginX, riskY, cardW, 24, riskColor)
	halfW := cardW / 2.0
	pdf.iconCircled("target", marginX+12, riskY+12, 6, riskColor, riskColor)
	pdf.SetXY(marginX+22, riskY+6)
	pdf.SetFont("Helvetica", "", 8.5)
	pdf.setColor(gray)
	pdf.CellFormat(halfW-22, 5, "OVERALL RISK SCORE", "", 1, "L", false, 0, "")
	pdf.SetXY(marginX+22, riskY+12)
	pdf.SetFont("Helvetica", "B", 19)
	pdf.setColor(riskColor)
	pdf.CellFormat(halfW-22, 9, fmt.Sprintf("%.1f / 10", score), "", 0, "L", false, 0, "")

	pdf.vline(marginX+halfW, riskY+4, riskY+20, border)
	pdf.iconCircled("shield", marginX+halfW+14, riskY+12, 6, riskColor, riskColor)
	pdf.SetXY(marginX+halfW+24, riskY+6)
	pdf.SetFont("Helvetica", "", 8.5)
	pdf.setColor(gray)
	pdf.CellFormat(halfW-26, 5, "RISK LEVEL", "", 1, "L", false, 0, "")
	pdf.SetXY(marginX+halfW+24, riskY+12)
	pdf.SetFont("Helvetica", "B", 19)
	pdf.setColor(riskColor)
	pdf.CellFormat(halfW-26, 9, label, "", 0, "L", false, 0, "")
	pdf.SetY(riskY + 24 + 8)

	// ── Executive Risk Narrative ──
	pdf.headingWithIcon("shield", "Risk Assessment", accent, 13)
	pdf.SetFont("Helvetica", "", 9)
	pdf.setColor(white)
	pdf.SetX(marginX)
	pdf.MultiCell(cardW, 4.5, RiskNarrative(scan, rollup, score, label), "", "L", false)
	pdf.Ln(6)

	// Scan metadata
	pdf.headingWithIcon("search", "Scan Details", accent, 13)

	startTime, endTime := ParseTime(scan.StartedAt), ParseTime(scan.FinishedAt)
	metaItems := [][3]string{
		{"globe", "Target", scan.Target},
		{"check", "Status", strings.ToUpper(scan.Status)},
		{"clock", "Duration", FormatDuration(startTime, endTime)},
		{"refresh", "Iterations", fmt.Sprintf("%d", scan.Iterations)},
		{"terminal", "Tool Calls", fmt.Sprintf("%d", scan.ToolCalls)},
		{"database", "Total Tokens", fmt.Sprintf("%d", scan.TotalTokens)},
		{"calendar", "Started", FormatTimestamp(startTime)},
		{"calendarCheck", "Finished", FormatTimestamp(endTime)},
	}
	pdf.paginatedRows(9, len(metaItems), border, func(ry float64, i int) {
		m := metaItems[i]
		pdf.icon(m[0], textX-1, ry+2, 5, gray)
		pdf.SetXY(textX+7, ry+2.2)
		pdf.SetFont("Helvetica", "", 8.5)
		pdf.setColor(gray)
		pdf.CellFormat(42, 5, m[1], "", 0, "L", false, 0, "")
		pdf.SetFont("Helvetica", "", 8.5)
		pdf.setColor(white)
		pdf.CellFormat(textW-7-42, 5, DisplayText(m[2], naText, 90), "", 0, "L", false, 0, "")
	})
}

// RiskNarrative puts the result of the scan in words.
func RiskNarrative(scan *Scan, rollup SeverityCounts, score float64, label string) string {
	narrative := fmt.Sprintf(
		"The automated penetration test of %s identified %d vulnerabilities "+
			"(%d critical, %d high, %d medium, %d low, %d informational). ",
		scan.Target, len(scan.Vulns), rollup.Critical, rollup.High, rollup.Medium, rollup.Low, rollup.Info,
	)
	switch {
	case rollup.Critical > 0 || rollup.High > 0:
		narrative += fmt.Sprintf(
			"The overall risk is assessed as %s (%.1f/10). Immediate remediation is recommended for the %d critical "+
				"and %d high severity findings, as they may allow unauthorized access, data exfiltration, or service disruption. ",
			label, score, rollup.Critical, rollup.High,
		)
	case rollup.Medium > 0:
		narrative += fmt.Sprintf(
			"The overall risk is assessed as %s (%.1f/10). While no critical or high-severity issues were found, "+
				"the %d medium findings should be addressed in the next maintenance cycle to reduce attack surface. ",
			label, score, rollup.Medium,
		)
	default:
		narrative += fmt.Sprintf(
			"The overall risk is assessed as %s (%.1f/10). The target demonstrates a strong security posture "+
				"with only low-severity or informational findings. Continuous monitoring is recommended. ",
			label, score,
		)
	}
	return narrative
}

func drawMethodology(pdf *canvas, scan *Scan) {
	pdf.newPage()
	pdf.pageHeader("Testing Methodology", "Testing Methodology", accent)

	pdf.SetFont("Helvetica", "", 9)
	pdf.setColor(white)
	pdf.SetX(marginX)
	pdf.MultiCell(cardW, 4.5, "Xalgorix follows a comprehensive 22-phase penetration testing methodology "+
		"aligned with OWASP, PTES, and industry best practices. Each phase is executed by an autonomous AI agent "+
		"with tool access to terminal, browser, and specialized security utilities.", "", "L", false)
	pdf.Ln(5)

	rows := MethodologyRows(scan)
	const statusW = 27.0 // fits the longest status, NOT APPLICABLE
	pdf.paginatedRows(8.4, len(rows), border, func(ry float64, i int) {
		p := rows[i]
		col, textCol := methodologyColors(p.Status)
		pdf.SetXY(textX, ry+2.1)
		pdf.SetFont("Helvetica", "B", 8.5)
		pdf.setColor(col)
		pdf.CellFormat(9, 5, fmt.Sprintf("%02d", p.Num), "", 0, "L", false, 0, "")
		pdf.setColor(border)
		pdf.SetFont("Helvetica", "", 8.5)
		pdf.CellFormat(4, 5, "|", "", 0, "L", false, 0, "")
		pdf.setColor(textCol)
		label := fmt.Sprintf("Phase %d: %s", p.Num, p.Name)
		if p.Reason != "" {
			label += " - " + p.Reason
		}
		label = FitText(pdf.GetStringWidth, DisplayText(label, naText, 100), textW-9-4-statusW)
		pdf.CellFormat(textW-9-4-statusW, 5, label, "", 0, "L", false, 0, "")
		pdf.SetFont("Helvetica", "B", 7.3)
		pdf.setColor(col)
		pdf.CellFormat(statusW, 5, p.Status, "", 0, "R", false, 0, "")
	})

	pdf.SetFont("Helvetica", "", 7.5)
	pdf.setColor(gray)
	pdf.SetX(marginX)
	pdf.drawRect(marginX+2, pdf.GetY()+1.2, 2.6, 2.6, accent)
	pdf.SetX(marginX + 8)
	pdf.CellFormat(40, 5, "= Completed / Executed", "", 0, "L", false, 0, "")
	pdf.drawRect(marginX+56, pdf.GetY()+1.2, 2.6, 2.6, gray)
	pdf.SetX(marginX + 62)
	pdf.CellFormat(40, 5, "= Not applicable / Not selected", "", 0, "L", false, 0, "")
	pdf.drawRect(marginX+112, pdf.GetY()+1.2, 2.6, 2.6, red)
	pdf.SetX(marginX + 118)
	pdf.CellFormat(35, 5, "= Blocked", "", 1, "L", false, 0, "")
}

// methodologyColors returns the marker and text color of a phase status.
func methodologyColors(status string) (marker, text [3]int) {
	switch status {
	case MethodologyStatusCompleted, MethodologyStatusExecuted:
		return accent, white
	case MethodologyStatusNotApplicable:
		return gray, gray
	case MethodologyStatusBlocked:
		return red, white
	case MethodologyStatusNotSelected:
		return gray, gray
	default: // SELECTED / PENDING
		return border, white
	}
}

func drawRecon(pdf *canvas, scan *Scan) {
	recon := CollectReconSummary(scan.Events)
	if !recon.HasData() {
		return
	}

	pdf.newPage()
	pdf.pageHeader("Reconnaissance Findings", "Reconnaissance Findings", accent)

	pdf.SetFont("Helvetica", "", 9)
	pdf.setColor(white)
	pdf.SetX(marginX)
	pdf.MultiCell(cardW, 4.5, "The following non-exploit reconnaissance observations were extracted from the scan feed and tool outputs. These are included for attack-surface documentation and operational handoff.", "", "L", false)
	pdf.Ln(5)

	pdf.listCard("globe", "DNS Records", recon.DNSRecords, 1, accent)
	pdf.listCard("globe", "Resolved IP Addresses", recon.IPAddresses, 1, accent)
	pdf.listCard("terminal", "Open Ports & Services", recon.Ports, 1, accent)
	pdf.listCard("chip", "Detected Technologies", recon.Technologies, 3, accent)
	pdf.listCard("link", "Observed URLs & Endpoints", recon.URLs, 1, accent)
}

// drawTimestamps lists the times Blue Team operators need to find the scan in
// their own logs.
func drawTimestamps(pdf *canvas, scan *Scan) {
	pdf.Ln(4)
	pdf.breakIfNeeded(220)
	pdf.headingWithIcon("clock", "Blue Team Reference Timestamps", accent, 15)

	pdf.SetFont("Helvetica", "", 8)
	pdf.setColor(gray)
	pdf.SetX(marginX)
	pdf.MultiCell(cardW, 4, "The following RFC3339 timestamps enable Blue Team operators to correlate "+
		"scan activity with SIEM/log sources for use-case development and alert tuning.", "", "L", false)
	pdf.Ln(4)

	tsItems := [][2]string{
		{"Scan Start", scan.StartedAt},
		{"Scan End", scan.FinishedAt},
	}
	for i, v := range scan.Vulns[:min(len(scan.Vulns), 20)] { // more would fill pages
		tsItems = append(tsItems, [2]string{
			fmt.Sprintf("Vuln #%d: %s", i+1, v.Title),
			scan.StartedAt,
		})
	}
	pdf.paginatedRows(7.6, len(tsItems), border, func(ry float64, i int) {
		ts := tsItems[i]
		pdf.SetXY(textX, ry+1.9)
		pdf.SetFont("Helvetica", "", 7.6)
		pdf.setColor(gray)
		pdf.CellFormat(118, 5, ClipRunes(ts[0], 68), "", 0, "L", false, 0, "")
		pdf.SetFont("Courier", "", 7.6)
		pdf.setColor(accent)
		pdf.CellFormat(textW-118, 5, ts[1], "", 0, "L", false, 0, "")
	})
}

func drawFindingsTable(pdf *canvas, scan *Scan, mappings []Mappings) {
	// The timestamps above often fill only part of their page. Continue
	// there when the heading and the first rows fit.
	summaryH := 38 + 8*float64(min(len(scan.Vulns), 5))
	if pdf.roomLeft() < summaryH {
		pdf.newPage()
		pdf.pageHeader("Findings Summary", "Findings Summary", accent)
	} else {
		pdf.headingWithIcon("target", "Findings Summary", accent, 15)
	}

	pdf.SetFont("Helvetica", "", 8)
	pdf.setColor(white)
	pdf.SetX(marginX)
	pdf.MultiCell(cardW, 4, "The following table summarizes all findings with their security framework mappings (CWE, OWASP Top 10 2021). Detailed write-ups follow in the Vulnerability Details section.", "", "L", false)
	pdf.Ln(4)

	cols := []tableCol{
		{"ID", 12, "L"},
		{"Finding", 63, "L"},
		{"Severity", 20, "C"},
		{"CVSS", 13, "C"},
		{"CVE", 32, "L"},
		{"CWE", 18, "L"},
		{"OWASP", 20, "L"},
	}
	pdf.paginatedTable(accent, cols, len(scan.Vulns), func(row, col int) (string, [3]int) {
		v := scan.Vulns[row]
		m := mappings[row]
		switch col {
		case 0:
			return fmt.Sprintf("F-%02d", row+1), gray
		case 1:
			return DisplayText(v.Title, "", 42), white
		case 2:
			return strings.ToUpper(v.Severity), sevColor(v.Severity)
		case 3:
			if v.CVSS > 0 {
				return fmt.Sprintf("%.1f", v.CVSS), white
			}
			return naText, white
		case 4:
			if v.CVE == "" {
				return naText, gray
			}
			return DisplayText(v.CVE, naText, 22), gray
		case 5:
			if m.CWEID == "" {
				return naText, accent
			}
			return m.CWEID, accent
		default:
			if m.OWASP == "" {
				return naText, gray
			}
			return m.OWASP, gray
		}
	})
}

// findingSection is one titled block of a finding's card: prose, or code in a
// dark box.
type findingSection struct {
	label, icon string
	height      float64 // kicker row and content
	prose       Prose
	code        string
	codeH       float64 // 0 for prose
}

func drawFindings(pdf *canvas, scan *Scan, mappings []Mappings) {
	pdf.newPage()
	pdf.pageHeader("Vulnerability Details", "Vulnerability Details", accent)
	for i, v := range scan.Vulns {
		drawFinding(pdf, i+1, v, mappings[i])
	}
}

// drawFinding draws one finding. It computes every block's height first, so the
// finding can be split across page-chunk cards (mirroring paginatedRows and
// paginatedTable) instead of ever falling back to an unboxed layout.
func drawFinding(pdf *canvas, num int, v Vuln, m Mappings) {
	sections := findingSections(pdf, v)
	heights := []float64{findingHeaderHeight(v, m)}
	for _, sec := range sections {
		heights = append(heights, sec.height)
	}

	// Leave enough headroom that the header block always lands fully on the
	// page it starts on.
	if pdf.roomLeft() < heights[0]+10 {
		pdf.newPage()
	}

	// Block 0 is the header, block i is sections[i-1].
	for next := 0; next < len(heights); {
		first, top, used := next, pdf.GetY(), 0.0
		for next < len(heights) && (used == 0 || top+used+heights[next] <= footY) {
			used += heights[next]
			next++
		}
		pdf.card(marginX, top, cardW, used, sevColor(v.Severity))

		y := top + 4
		for i := first; i < next; i++ {
			if i == 0 {
				y = drawFindingHeader(pdf, y, num, v, m)
			} else {
				y = drawFindingSection(pdf, y, sections[i-1])
			}
		}

		pdf.SetY(top + used)
		if next < len(heights) {
			pdf.newPage()
		}
	}
	pdf.SetY(pdf.GetY() + 6)
}

// findingSections lays out the parts of a finding that have content.
func findingSections(pdf *canvas, v Vuln) []findingSection {
	var sections []findingSection
	prose := func(label, icon, content string) {
		if content == "" {
			return
		}
		laid := LayoutProse(pdf.Fpdf, content, cardW-16, 9)
		sections = append(sections, findingSection{label: label, icon: icon, prose: laid, height: 7 + laid.Height(5) + 4})
	}
	code := func(label, icon, content string) {
		if content == "" {
			return
		}
		content = PrepareCodeBlock(content, 34, 96)
		h := min(max(float64(strings.Count(content, "\n")+1)*4+6, 15), 120)
		sections = append(sections, findingSection{label: label, icon: icon, code: content, codeH: h, height: 7 + h + 4})
	}
	code("Endpoint", "link", v.Endpoint)
	prose("Description", "doc", v.Description)
	prose("Impact", "exclaim", v.Impact)
	prose("Technical Analysis", "chip", v.TechnicalAnalysis)
	prose("Proof of Concept", "search", v.PoCDescription)
	code("PoC Script", "terminal", v.PoCScript)
	code("Exploitation Proof", "target", EvidenceText(v.ExploitationProof))
	prose("Remediation", "check", v.Remediation)
	prose("Suggested Fix", "check", v.Fix)
	return sections
}

// findingHeaderHeight returns the height drawFindingHeader needs.
func findingHeaderHeight(v Vuln, m Mappings) float64 {
	h := 11.0 // title + badge row
	if v.VerificationMethod != "" {
		h += 5
	}
	if hasScoreRow(v) {
		h += 6
	}
	if hasMappingRow(m) {
		h += 6
	}
	return h + 4 // breathing room before first section
}

func hasScoreRow(v Vuln) bool       { return v.CVSS > 0 || v.CVE != "" || v.Method != "" }
func hasMappingRow(m Mappings) bool { return m.CWEID != "" || m.OWASP != "" }

// drawFindingHeader draws the title, severity badge, verification line, scores
// and mappings of a finding. It returns the Y its first section starts at.
func drawFindingHeader(pdf *canvas, y float64, num int, v Vuln, m Mappings) float64 {
	const x, badgeW = marginX + 4, 26.0
	sc := sevColor(v.Severity)

	pdf.SetXY(x, y)
	pdf.SetFont("Helvetica", "B", 11)
	maxTitleW := cardW - 8 - 30
	title := FitText(pdf.GetStringWidth, fmt.Sprintf("#%d  %s", num, v.Title), maxTitleW)
	pdf.setColor(white)
	pdf.CellFormat(maxTitleW, 7, title, "", 0, "L", false, 0, "")

	pdf.SetFont("Helvetica", "B", 8)
	pdf.drawRect(marginX+cardW-4-badgeW, y-1, badgeW, 6, sc)
	pdf.SetXY(marginX+cardW-4-badgeW, y-1)
	pdf.SetTextColor(255, 255, 255)
	pdf.CellFormat(badgeW, 6, strings.ToUpper(v.Severity), "", 0, "C", false, 0, "")

	y += 8
	pdf.hairline(x, y, marginX+cardW-4, border)
	y += 3

	if v.VerificationMethod != "" {
		pdf.SetXY(x, y)
		pdf.SetFont("Helvetica", "I", 7)
		method := strings.ToUpper(v.VerificationMethod)
		if v.Verified {
			pdf.setColor(accent)
			pdf.CellFormat(cardW-8, 4.5, fmt.Sprintf("Verified via: %s", method), "", 1, "L", false, 0, "")
		} else {
			pdf.SetTextColor(200, 120, 0)
			pdf.CellFormat(cardW-8, 4.5, fmt.Sprintf("UNVERIFIED - manual review required (reported via %s)", method), "", 1, "L", false, 0, "")
		}
		y += 5
	}
	if hasScoreRow(v) {
		pdf.SetXY(x, y)
		drawScoreRow(pdf, v)
		y += 6
	}
	if hasMappingRow(m) {
		pdf.SetXY(x, y)
		drawMappingRow(pdf, m)
		y += 6
	}
	return y + 2
}

// drawScoreRow writes the CVSS score, CVE and HTTP method of a finding.
func drawScoreRow(pdf *canvas, v Vuln) {
	if v.CVSS > 0 {
		pdf.setColor(gray)
		pdf.SetFont("Helvetica", "", 8)
		pdf.CellFormat(13, 5, "CVSS", "", 0, "L", false, 0, "")
		pdf.setColor(sevColor(v.Severity))
		pdf.SetFont("Helvetica", "B", 8)
		pdf.CellFormat(13, 5, fmt.Sprintf("%.1f", v.CVSS), "", 0, "L", false, 0, "")
		if v.CVSSVector != "" {
			pdf.setColor(gray)
			pdf.SetFont("Helvetica", "", 7)
			pdf.CellFormat(58, 5, v.CVSSVector, "", 0, "L", false, 0, "")
		}
	}
	if v.CVE != "" {
		pdf.setColor(gray)
		pdf.SetFont("Helvetica", "", 8)
		pdf.CellFormat(10, 5, "CVE", "", 0, "L", false, 0, "")
		pdf.setColor(white)
		pdf.CellFormat(45, 5, DisplayText(v.CVE, "", 40), "", 0, "L", false, 0, "")
	}
	if v.Method != "" {
		pdf.setColor(gray)
		pdf.SetFont("Helvetica", "", 8)
		pdf.CellFormat(16, 5, "Method", "", 0, "L", false, 0, "")
		pdf.setColor(white)
		pdf.CellFormat(20, 5, v.Method, "", 0, "L", false, 0, "")
	}
}

// drawMappingRow draws the CWE badge with its name and the OWASP badge.
func drawMappingRow(pdf *canvas, m Mappings) {
	badge := func(text string) {
		w := pdf.GetStringWidth(text) + 6
		pdf.SetFont("Helvetica", "B", 7)
		pdf.drawRect(pdf.GetX(), pdf.GetY(), w, 5.5, mutedBg)
		pdf.setColor(accent)
		pdf.CellFormat(w, 5.5, text, "", 0, "C", false, 0, "")
	}
	if m.CWEID != "" {
		badge(m.CWEID)
		if m.CWEName != "" {
			pdf.SetX(pdf.GetX() + 2)
			pdf.SetFont("Helvetica", "", 7)
			pdf.setColor(gray)
			pdf.CellFormat(62, 5.5, ClipRunes(m.CWEName, 30), "", 0, "L", false, 0, "")
		}
	}
	if m.OWASP != "" {
		label := m.OWASP
		if m.OWASPName != "" {
			label = m.OWASP + " - " + m.OWASPName
		}
		badge(label)
	}
}

// ClipRunes shortens text to at most n characters, ending in "..." when cut.
func ClipRunes(text string, n int) string {
	if runes := []rune(text); len(runes) > n {
		return string(runes[:n-3]) + "..."
	}
	return text
}

// drawFindingSection draws one section at y and returns where the next starts.
func drawFindingSection(pdf *canvas, y float64, sec findingSection) float64 {
	pdf.iconCircled(sec.icon, marginX+4+2.6, y+2.6, 2.6, accent, accent)
	pdf.SetXY(marginX+11, y)
	pdf.SetFont("Helvetica", "B", 8)
	pdf.setColor(accent)
	pdf.CellFormat(cardW-15, 5, strings.ToUpper(sec.label), "", 1, "L", false, 0, "")
	y += 6

	if sec.codeH == 0 {
		pdf.SetY(y)
		sec.prose.Draw(pdf.Fpdf, marginX+8, 5, white, softWhite)
		return pdf.GetY() + 4
	}
	pdf.drawRect(marginX+8, y, cardW-16, sec.codeH, codeBg)
	pdf.SetXY(marginX+11, y+3)
	pdf.SetFont("Courier", "", 7)
	if sec.label == "Exploitation Proof" {
		pdf.setColor([3]int{255, 200, 100})
	} else {
		pdf.setColor(gray)
	}
	pdf.MultiCell(cardW-22, 4, sec.code, "", "L", false)
	return y + sec.codeH + 4
}

// TestedEndpoints returns the distinct URLs the scan's commands requested, in
// the order they first appear.
func TestedEndpoints(scan *Scan) []string {
	endpointSet := make(map[string]bool)
	var endpoints []string
	for _, evt := range scan.Events {
		if evt.Type == "tool_call" && evt.ToolName == "terminal_execute" {
			if strings.Contains(evt.ToolArgs["command"], "http") {
				lines := strings.Split(evt.ToolArgs["command"], "\n")
				for _, line := range lines {
					if strings.Contains(line, "http://") || strings.Contains(line, "https://") {
						for _, word := range strings.Fields(line) {
							if strings.Contains(word, "http") {
								u := ExtractURL(word)
								if u != "" && !endpointSet[u] {
									endpointSet[u] = true
									endpoints = append(endpoints, u)
								}
							}
						}
					}
				}
			}
		}
	}
	return endpoints
}

func drawEndpoints(pdf *canvas, scan *Scan) {
	endpoints := TestedEndpoints(scan)
	if len(endpoints) == 0 {
		return
	}
	pdf.newPage()
	pdf.pageHeader("Tested Endpoints & URLs", "Tested Endpoints", accent)

	displayEndpoints := endpoints
	more := 0
	if len(displayEndpoints) > 40 {
		more = len(displayEndpoints) - 40
		displayEndpoints = displayEndpoints[:40]
	}
	pdf.listCard("link", fmt.Sprintf("%d endpoints observed", len(endpoints)), displayEndpoints, 1, accent)
	if more > 0 {
		pdf.SetFont("Helvetica", "", 8.5)
		pdf.setColor(gray)
		pdf.SetX(marginX)
		pdf.CellFormat(cardW, 5, fmt.Sprintf("... and %d more endpoints", more), "", 1, "L", false, 0, "")
	}
}

func drawDisclaimer(pdf *canvas) {
	pdf.newPage()
	pdf.pageHeader("Disclaimer", "Legal", red)

	disclaimer := `This penetration test was conducted by Xalgorix, an autonomous AI-powered security assessment tool. The findings in this report are based on automated testing and manual verification where possible.

IMPORTANT NOTICES:

* Scope: This assessment was limited to the target systems explicitly listed in this report. Any systems or services outside the defined scope were not tested.

* False Positives: While Xalgorix attempts to verify findings before reporting, some findings may require manual validation. We recommend validating all critical and high-severity findings before taking remediation actions.

* Limitations: Automated testing cannot discover all vulnerabilities. Manual testing, code review, and other complementary security activities are recommended for comprehensive security coverage.

* Legal: This assessment was conducted with authorization from the target owner. Unauthorized security testing is illegal. Ensure you have proper authorization before testing any system.

* Report Accuracy: This report is provided "as is" without warranties of any kind. The testing methodology and findings are based on the tools and techniques available at the time of testing.

* Remediation: For any vulnerabilities found, follow industry best practices for remediation. Consult with security professionals for complex vulnerabilities.

Generated by Xalgorix - Autonomous AI Pentesting Engine
https://github.com/xalgorix/xalgorix`

	pdf.SetFont("Helvetica", "", 10)
	pdf.setColor(white)
	pdf.SetX(marginX)
	pdf.MultiCell(cardW, 5, disclaimer, "", "L", false)
}

// drawReferenceIndex closes the report with the findings grouped by CWE, OWASP
// category and PTES phase.
func drawReferenceIndex(pdf *canvas, scan *Scan, mappings []Mappings) {
	owaspCounts, ptesCounts := CountMappings(mappings)

	pdf.newPage()
	pdf.pageHeader("Reference Index", "Reference Index", accent)

	pdf.SetFont("Helvetica", "", 8)
	pdf.setColor(white)
	pdf.SetX(marginX)
	pdf.MultiCell(cardW, 4, "The mappings below are inferred from each finding's vulnerability class and are provided as a consolidated index for traceability and compliance reporting.", "", "L", false)
	pdf.Ln(5)

	pdf.headingWithIcon("chip", "CWE Reference Table", accent, 12)
	cweCols := []tableCol{
		{"Finding", 14, "L"},
		{"CWE", 20, "L"},
		{"CWE Name", 72, "L"},
		{"Finding Title", 72, "L"},
	}
	pdf.paginatedTable(accent, cweCols, len(scan.Vulns), func(row, col int) (string, [3]int) {
		v := scan.Vulns[row]
		m := mappings[row]
		switch col {
		case 0:
			return fmt.Sprintf("F-%02d", row+1), gray
		case 1:
			if m.CWEID == "" {
				return naText, accent
			}
			return m.CWEID, accent
		case 2:
			if m.CWEName == "" {
				return naText, white
			}
			return DisplayText(m.CWEName, naText, 46), white
		default:
			return DisplayText(v.Title, "", 36), gray
		}
	})

	pdf.breakIfNeeded(210)
	drawOWASPCoverage(pdf, owaspCounts)
	if len(ptesCounts) > 0 {
		pdf.breakIfNeeded(220)
		drawPTESMapping(pdf, ptesCounts)
	}
}

func drawOWASPCoverage(pdf *canvas, owaspCounts map[string]int) {
	pdf.headingWithIcon("shield", "OWASP Top 10 (2021) Coverage", accent, 12)
	owaspCols := []tableCol{
		{"ID", 16, "L"},
		{"OWASP Category", 108, "L"},
		{"Findings", 24, "C"},
		{"Status", 30, "C"},
	}
	pdf.paginatedTable(accent, owaspCols, len(OWASPCategories), func(row, col int) (string, [3]int) {
		cat := OWASPCategories[row]
		count := owaspCounts[cat.ID]
		has := count > 0
		switch col {
		case 0:
			if has {
				return cat.ID, accent
			}
			return cat.ID, gray
		case 1:
			if has {
				return cat.Name, white
			}
			return cat.Name, gray
		case 2:
			if has {
				return fmt.Sprintf("%d", count), red
			}
			return "0", gray
		default:
			if has {
				return "FOUND", red
			}
			return "CLEAR", accent
		}
	})
}

func drawPTESMapping(pdf *canvas, ptesCounts map[string]int) {
	pdf.headingWithIcon("target", "PTES Phase Mapping", accent, 12)
	ptesCols := []tableCol{
		{"PTES Phase", 98, "L"},
		{"Findings", 34, "C"},
		{"Status", 46, "C"},
	}
	pdf.paginatedTable(accent, ptesCols, len(PTESPhases), func(row, col int) (string, [3]int) {
		phase := PTESPhases[row]
		count := ptesCounts[phase]
		has := count > 0
		switch col {
		case 0:
			if has {
				return phase, white
			}
			return phase, gray
		case 1:
			if has {
				return fmt.Sprintf("%d", count), accent
			}
			return "0", gray
		default:
			if has {
				return "TESTED", accent
			}
			return naText, gray
		}
	})
}
