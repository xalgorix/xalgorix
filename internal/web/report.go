package web

import (
	"bytes"
	"cmp"
	"fmt"
	"image"
	_ "image/jpeg" // register JPEG decoder for image.Decode on uploaded logos
	_ "image/png"  // register PNG decoder for image.Decode on uploaded logos
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-pdf/fpdf"

	"github.com/xalgord/xalgorix/v4/internal/reporting"
)

// reportInitials returns up to two letters to draw where a report has no logo.
func reportInitials(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "XT"
	}
	parts := strings.FieldsFunc(value, func(r rune) bool {
		return r == ' ' || r == '-' || r == '_' || r == '.' || r == '/' || r == ':'
	})
	initials := ""
	for _, part := range parts {
		for _, r := range part {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
				if r >= 'a' && r <= 'z' {
					r -= 'a' - 'A'
				}
				initials += string(r)
				break
			}
		}
		if len(initials) >= 2 {
			break
		}
	}
	if initials == "" {
		return "XT"
	}
	return initials
}

func supportedReportLogoExt(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".png", ".jpg", ".jpeg":
		return true
	default:
		return false
	}
}

const maxReportLogoBytes = 5 << 20

// loadReportLogo reads an uploaded logo through a directory-bound handle.
// Renderers receive the validated bytes, never a path to reopen after validation.
func (s *Server) loadReportLogo(logoPath string) ([]byte, string) {
	logoPath = strings.TrimSpace(logoPath)
	if logoPath == "" || strings.TrimSpace(s.dataDir) == "" {
		return nil, ""
	}
	logosDir, err := filepath.Abs(filepath.Join(s.dataDir, "logos"))
	if err != nil {
		return nil, ""
	}
	name := logoPath
	if strings.HasPrefix(logoPath, "/uploads/logos/") {
		name = strings.TrimPrefix(logoPath, "/uploads/logos/")
	} else if filepath.IsAbs(logoPath) {
		// Keep legacy saved absolute paths only when they name an upload.
		name, err = filepath.Rel(logosDir, logoPath)
		if err != nil {
			return nil, ""
		}
	}
	if !filepath.IsLocal(name) || strings.ContainsAny(name, "/\\:\x00") || !supportedReportLogoExt(name) {
		return nil, ""
	}
	root, err := os.OpenRoot(logosDir)
	if err != nil {
		return nil, ""
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(name)
	if err != nil {
		return nil, ""
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxReportLogoBytes {
		return nil, ""
	}
	data, err := io.ReadAll(io.LimitReader(file, maxReportLogoBytes+1))
	if err != nil || len(data) > maxReportLogoBytes {
		return nil, ""
	}
	_, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || (format != "png" && format != "jpeg") {
		return nil, ""
	}
	return data, format
}

// pdfTheme holds the colors of this layout: the product theme, with the green
// accent (#10b981) it has always been drawn in.
var pdfTheme = func() reporting.Palette {
	palette := reporting.ThemePalette()
	palette.Accent = [3]int{16, 185, 129}
	return palette
}()

// generateReport renders the report in the configured output language and
// writes it to the scan directory. It returns the path of the PDF.
func (s *Server) generateReport(record *ScanRecord) (string, error) {
	scan := reporting.CleanScan(toReportingScan(record), reporting.PDFText)
	language := ""
	if s.cfg != nil {
		language = s.cfg.Language
	}
	mappings := make([]reporting.Mappings, len(scan.Vulns))
	for i, v := range scan.Vulns {
		mappings[i] = reporting.InferMappings(v)
	}

	pdf := newReportPDF(language)
	pdf.SetAutoPageBreak(true, 20)
	// fpdf can create pages implicitly when MultiCell content crosses a page
	// boundary. Paint every implicit page before content lands on it.
	pdf.SetHeaderFunc(pdf.paintPage)

	logo, logoType := s.loadReportLogo(record.LogoPath)
	pdf.drawCover(scan, logo, logoType)
	pdf.drawSummary(scan)
	pdf.drawMethodology(scan)
	pdf.drawRecon(scan)
	pdf.drawTimestamps(scan)
	if len(scan.Vulns) > 0 {
		pdf.drawFindingsTable(scan, mappings)
		pdf.drawFindings(scan, mappings)
	}
	pdf.drawEndpoints(scan)
	pdf.drawDisclaimer()
	if len(scan.Vulns) > 0 {
		pdf.drawReferenceIndex(scan, mappings)
	}

	outPath := reporting.OutputPath(scan.ID, s.currentScanDir, s.dataDir)
	if err := pdf.OutputFileAndClose(outPath); err != nil {
		return "", fmt.Errorf("failed to generate PDF: %w", err)
	}
	return outPath, nil
}

// tr localizes a static English report label into the configured output
// language (no-op for English). Section headings, table headers and boilerplate
// go through it; dynamic and technical values are left untouched.
func (pdf *reportPDF) tr(text string) string { return reportTr(pdf.language, text) }

func (pdf *reportPDF) setColor(c [3]int) { pdf.SetTextColor(c[0], c[1], c[2]) }

func (pdf *reportPDF) drawRect(x, y, w, h float64, c [3]int) {
	pdf.SetFillColor(c[0], c[1], c[2])
	pdf.Rect(x, y, w, h, "F")
}

func (pdf *reportPDF) drawStrokeRect(x, y, w, h float64, c [3]int) {
	pdf.SetDrawColor(c[0], c[1], c[2])
	pdf.Rect(x, y, w, h, "D")
}

// fitCell shortens table text to the width of its cell.
func (pdf *reportPDF) fitCell(text string, w float64) string {
	return reporting.FitText(pdf.GetStringWidth, text, w-2*pdf.GetCellMargin())
}

func (pdf *reportPDF) paintPage() {
	pdf.drawRect(0, 0, 210, 297, pdfTheme.BG)
	pdf.drawRect(0, 0, 210, 1.5, pdfTheme.Accent)
}

func (pdf *reportPDF) newPage() {
	pdf.AddPage()
	pdf.paintPage()
	pdf.SetY(15)
}

// breakAfter starts a new page when the cursor is below y.
func (pdf *reportPDF) breakAfter(y float64) {
	if pdf.GetY() > y {
		pdf.newPage()
	}
}

// pageTitle writes the big title of a page with a line of width lineW under it.
func (pdf *reportPDF) pageTitle(title string, color [3]int, lineW, gap float64) {
	pdf.SetFont("Helvetica", "B", 22)
	pdf.setColor(color)
	pdf.CellFormat(190, 12, pdf.tr(title), "", 1, "L", false, 0, "")
	pdf.drawRect(10, pdf.GetY()+2, lineW, 0.8, pdfTheme.Accent)
	pdf.Ln(gap)
}

// heading writes a section title in the middle of a page.
func (pdf *reportPDF) heading(title string) {
	pdf.SetFont("Helvetica", "B", 16)
	pdf.setColor(pdfTheme.Accent)
	pdf.CellFormat(190, 10, pdf.tr(title), "", 1, "L", false, 0, "")
	pdf.drawRect(10, pdf.GetY()+1, 50, 0.8, pdfTheme.Accent)
	pdf.Ln(6)
}

// subheading writes the title of a table.
func (pdf *reportPDF) subheading(title string, color [3]int) {
	pdf.SetFont("Helvetica", "B", 13)
	pdf.setColor(color)
	pdf.CellFormat(190, 8, pdf.tr(title), "", 1, "L", false, 0, "")
	pdf.Ln(2)
}

// reportColumn is one column of a table header.
type reportColumn struct {
	title string
	w     float64
	align string
}

func (pdf *reportPDF) tableHeader(columns ...reportColumn) {
	y := pdf.GetY()
	pdf.drawRect(10, y, 190, 8, pdfTheme.Card)
	pdf.SetFont("Helvetica", "B", 7)
	pdf.setColor(pdfTheme.Accent)
	pdf.SetXY(12, y+1)
	for _, c := range columns {
		pdf.CellFormat(c.w, 6, pdf.tr(c.title), "", 0, c.align, false, 0, "")
	}
	pdf.Ln(8)
}

// rowBackground paints the background of table row i; every other row is
// lighter.
func (pdf *reportPDF) rowBackground(i int, h float64) {
	color := pdfTheme.BG
	if i%2 == 0 {
		color = pdfTheme.Card
	}
	pdf.drawRect(10, pdf.GetY(), 190, h, color)
}

// reportSevColor returns the color of a severity.
func reportSevColor(sev string) [3]int {
	switch strings.ToLower(sev) {
	case "critical":
		return pdfTheme.Critical
	case "high":
		return pdfTheme.High
	case "medium":
		return pdfTheme.Medium
	case "low":
		return pdfTheme.Low
	default:
		return pdfTheme.Subtle
	}
}

// pick returns yes when the condition holds and no otherwise.
func pick[T any](condition bool, yes, no T) T {
	if condition {
		return yes
	}
	return no
}

// drawLogo draws the customer's logo in a framed box, or the brand's initials
// without one.
func (pdf *reportPDF) drawLogo(x, y, w, h float64, logo []byte, logoType, brandName string) {
	pdf.drawRect(x, y, w, h, pdfTheme.Muted)
	pdf.drawStrokeRect(x, y, w, h, pdfTheme.Border)
	if len(logo) > 0 {
		const name = "uploaded-report-logo"
		info := pdf.RegisterImageOptionsReader(name, fpdf.ImageOptions{ImageType: logoType}, bytes.NewReader(logo))
		if info != nil && info.Height() > 0 && info.Width() > 0 {
			imgW := w - 6
			imgH := info.Height() * imgW / info.Width()
			if maxH := h - 6; imgH > maxH {
				imgH = maxH
				imgW = info.Width() * imgH / info.Height()
			}
			pdf.ImageOptions(name, x+(w-imgW)/2, y+(h-imgH)/2, imgW, imgH, false, fpdf.ImageOptions{}, 0, "")
			return
		}
	}
	pdf.SetFont("Helvetica", "B", 16)
	pdf.setColor(pdfTheme.FG)
	pdf.SetXY(x, y+h/2-4)
	pdf.CellFormat(w, 8, reportInitials(brandName), "", 0, "C", false, 0, "")
}

func (pdf *reportPDF) drawCover(scan *reporting.Scan, logo []byte, logoType string) {
	brandName := reporting.BrandName(scan)
	pdf.AddPage()
	pdf.drawRect(0, 0, 210, 297, pdfTheme.BG)

	pdf.drawRect(0, 0, 210, 3, pdfTheme.Accent)
	pdf.drawRect(14, 28, 182, 82, pdfTheme.Card)
	pdf.drawStrokeRect(14, 28, 182, 82, pdfTheme.Border)
	pdf.drawRect(14, 28, 2, 82, pdfTheme.Accent)
	pdf.drawLogo(26, 44, 38, 38, logo, logoType, brandName)

	pdf.SetXY(74, 41)
	pdf.SetFont("Helvetica", "B", 23)
	pdf.setColor(pdfTheme.FG)
	pdf.MultiCell(112, 9, pdf.tr("Security Assessment Report"), "", "L", false)

	pdf.SetXY(74, 62)
	pdf.SetFont("Helvetica", "B", 14)
	pdf.setColor(pdfTheme.Accent)
	pdf.MultiCell(112, 7, reporting.DisplayText(brandName, pdf.tr("Target"), 60), "", "L", false)

	pdf.SetXY(74, 78)
	pdf.SetFont("Courier", "", 8)
	pdf.setColor(pdfTheme.Subtle)
	pdf.MultiCell(112, 4.5, reporting.DisplayText(scan.Target, pdf.tr("No target recorded"), 95), "", "L", false)

	pdf.SetY(124)
	risk := reporting.RiskLabel(reporting.RiskScore(scan.Vulns))
	cards := []struct {
		label, value string
		color        [3]int
	}{
		{"Status", strings.ToUpper(reporting.DisplayText(scan.Status, "unknown", 18)), pdfTheme.Accent},
		{"Risk", risk, reportSevColor(risk)},
		{"Findings", fmt.Sprintf("%d", len(scan.Vulns)), pdfTheme.Critical},
		{"Started", reporting.FormatDate(reporting.ParseTime(scan.StartedAt)), pdfTheme.Subtle},
	}
	const cardW = 42.5
	for i, c := range cards {
		x := 14 + float64(i)*(cardW+4)
		pdf.drawRect(x, 124, cardW, 27, pdfTheme.Card)
		pdf.drawStrokeRect(x, 124, cardW, 27, pdfTheme.Border)
		pdf.drawRect(x, 124, cardW, 1.2, c.color)
		pdf.SetXY(x+4, 131)
		pdf.SetFont("Helvetica", "", 7.5)
		pdf.setColor(pdfTheme.Subtle)
		pdf.CellFormat(cardW-8, 4, strings.ToUpper(pdf.tr(c.label)), "", 1, "L", false, 0, "")
		pdf.SetXY(x+4, 138)
		pdf.SetFont("Helvetica", "B", 11)
		pdf.setColor(c.color)
		pdf.CellFormat(cardW-8, 6, c.value, "", 0, "L", false, 0, "")
	}

	pdf.SetXY(14, 176)
	pdf.SetFont("Helvetica", "B", 10)
	pdf.setColor(pdfTheme.Subtle)
	pdf.CellFormat(182, 6, pdf.tr("SCAN ID"), "", 1, "L", false, 0, "")
	pdf.SetX(14)
	pdf.SetFont("Courier", "", 10)
	pdf.setColor(pdfTheme.FG)
	pdf.CellFormat(182, 7, reporting.DisplayText(scan.ID, pdf.tr("not recorded"), 90), "", 1, "L", false, 0, "")

	pdf.SetY(248)
	pdf.drawRect(14, pdf.GetY(), 182, 0.3, pdfTheme.Border)
	pdf.Ln(8)
	pdf.SetFont("Helvetica", "B", 10)
	pdf.setColor(pdfTheme.FG)
	pdf.CellFormat(182, 5, "Xalgorix", "", 1, "L", false, 0, "")
	pdf.SetFont("Helvetica", "", 8)
	pdf.setColor(pdfTheme.Subtle)
	pdf.CellFormat(182, 5, pdf.tr("Autonomous AI-powered security assessment"), "", 1, "L", false, 0, "")
	pdf.drawRect(0, 294, 210, 3, pdfTheme.Accent)
}

func (pdf *reportPDF) drawSummary(scan *reporting.Scan) {
	pdf.newPage()
	pdf.pageTitle("Executive Summary", pdfTheme.Accent, 50, 8)

	counts := reporting.RollupSeverities(scan.Vulns)
	cards := []struct {
		label string
		count int
		color [3]int
	}{
		{"Total Vulnerabilities", len(scan.Vulns), pdfTheme.Accent},
		{"Critical", counts.Critical, pdfTheme.Critical},
		{"High", counts.High, pdfTheme.High},
		{"Medium", counts.Medium, pdfTheme.Medium},
		{"Low", counts.Low, pdfTheme.Low},
		{"Info", counts.Info, pdfTheme.Subtle},
	}
	// Two rows of three cards.
	const cardW, cardH, startX = 55.0, 28.0, 12.0
	top := pdf.GetY()
	for i, c := range cards {
		x := startX + float64(i%3)*(cardW+7)
		y := top + float64(i/3)*(cardH+6)
		pdf.drawRect(x, y, cardW, cardH, pdfTheme.Card)
		pdf.drawRect(x, y, cardW, 2, c.color)

		pdf.SetXY(x+4, y+6)
		pdf.SetFont("Helvetica", "", 9)
		pdf.setColor(pdfTheme.Subtle)
		pdf.CellFormat(cardW-8, 5, c.label, "", 1, "L", false, 0, "")

		pdf.SetXY(x+4, y+14)
		pdf.SetFont("Helvetica", "B", 18)
		pdf.setColor(c.color)
		pdf.CellFormat(cardW-8, 10, fmt.Sprintf("%d", c.count), "", 0, "L", false, 0, "")
	}
	pdf.SetY(top + 2*(cardH+6) + 10)

	score := reporting.RiskScore(scan.Vulns)
	label := reporting.RiskLabel(score)
	riskColor := reportSevColor(label)
	riskY := pdf.GetY()
	pdf.drawRect(10, riskY, 190, 22, pdfTheme.Card)
	pdf.drawRect(10, riskY, 190, 2.5, riskColor)
	pdf.SetXY(14, riskY+5)
	pdf.SetFont("Helvetica", "B", 11)
	pdf.setColor(pdfTheme.Subtle)
	pdf.CellFormat(60, 6, pdf.tr("OVERALL RISK SCORE"), "", 0, "L", false, 0, "")
	pdf.SetFont("Helvetica", "B", 22)
	pdf.setColor(riskColor)
	pdf.CellFormat(25, 10, fmt.Sprintf("%.1f", score), "", 0, "L", false, 0, "")
	pdf.SetFont("Helvetica", "B", 14)
	pdf.CellFormat(50, 10, label, "", 0, "L", false, 0, "")
	pdf.SetY(riskY + 26)

	pdf.SetFont("Helvetica", "B", 11)
	pdf.setColor(pdfTheme.FG)
	pdf.CellFormat(190, 7, pdf.tr("Risk Assessment"), "", 1, "L", false, 0, "")
	pdf.SetFont("Helvetica", "", 9)
	pdf.setColor(pdfTheme.FG)
	pdf.SetX(10)
	pdf.MultiCell(190, 4.5, reporting.RiskNarrative(scan, counts, score, label), "", "L", false)
	pdf.Ln(6)

	pdf.subheading("Scan Details", pdfTheme.FG)
	startTime, endTime := reporting.ParseTime(scan.StartedAt), reporting.ParseTime(scan.FinishedAt)
	for i, m := range [][2]string{
		{"Target", scan.Target},
		{"Status", strings.ToUpper(scan.Status)},
		{"Duration", reporting.FormatDuration(startTime, endTime)},
		{"Iterations", fmt.Sprintf("%d", scan.Iterations)},
		{"Tool Calls", fmt.Sprintf("%d", scan.ToolCalls)},
		{"Total Tokens", fmt.Sprintf("%d", scan.TotalTokens)},
		{"Started", reporting.FormatTimestamp(startTime)},
		{"Finished", reporting.FormatTimestamp(endTime)},
	} {
		pdf.rowBackground(i, 8)
		pdf.SetFont("Helvetica", "B", 9)
		pdf.setColor(pdfTheme.Subtle)
		pdf.CellFormat(45, 8, "  "+m[0], "", 0, "L", false, 0, "")
		pdf.SetFont("Helvetica", "", 9)
		pdf.setColor(pdfTheme.FG)
		pdf.CellFormat(145, 8, m[1], "", 1, "L", false, 0, "")
	}
}

// drawMethodology lists the phases. The rows come from the same derived state
// as the English report (engine-evidence phase_status, with a worked-ledger
// fallback for legacy records): the operator's selection alone is never
// presented as execution.
func (pdf *reportPDF) drawMethodology(scan *reporting.Scan) {
	pdf.newPage()
	pdf.pageTitle("Testing Methodology", pdfTheme.Accent, 50, 8)

	pdf.SetFont("Helvetica", "", 9)
	pdf.setColor(pdfTheme.FG)
	pdf.SetX(10)
	pdf.MultiCell(190, 4.5, pdf.tr("Xalgorix follows a comprehensive 22-phase penetration testing methodology "+
		"aligned with OWASP, PTES, and industry best practices. Each phase is executed by an autonomous AI agent "+
		"with tool access to terminal, browser, and specialized security utilities."), "", "L", false)
	pdf.Ln(4)

	for _, p := range reporting.MethodologyRows(scan) {
		pdf.drawPhaseRow(p)
	}

	// Legend
	pdf.Ln(4)
	pdf.SetFont("Helvetica", "", 7)
	pdf.setColor(pdfTheme.Subtle)
	pdf.SetX(10)
	pdf.drawRect(12, pdf.GetY()+1, 3, 3, pdfTheme.Accent)
	pdf.SetX(18)
	pdf.CellFormat(40, 5, pdf.tr("= Completed / Executed"), "", 0, "L", false, 0, "")
	pdf.drawRect(56, pdf.GetY()+1, 3, 3, pdfTheme.Subtle)
	pdf.SetX(62)
	pdf.CellFormat(45, 5, pdf.tr("= Not applicable / Not selected"), "", 0, "L", false, 0, "")
	pdf.drawRect(112, pdf.GetY()+1, 3, 3, pdfTheme.Accent)
	pdf.SetX(118)
	pdf.CellFormat(30, 5, pdf.tr("= Blocked"), "", 1, "L", false, 0, "")
}

func (pdf *reportPDF) drawPhaseRow(p reporting.MethodologyRow) {
	executed := p.Status == reporting.MethodologyStatusCompleted || p.Status == reporting.MethodologyStatusExecuted
	highlighted := executed || p.Status == reporting.MethodologyStatusBlocked
	settled := p.Status == reporting.MethodologyStatusNotApplicable || p.Status == reporting.MethodologyStatusNotSelected

	pdf.breakAfter(270)
	y := pdf.GetY()
	if executed {
		pdf.drawRect(10, y, 190, 7, pdfTheme.Muted)
	} else {
		pdf.rowBackground(p.Num, 7)
	}
	marker := pick(highlighted, pdfTheme.Accent, pdfTheme.Subtle)
	if highlighted {
		pdf.drawRect(10, y, 3, 7, marker)
	}
	pdf.drawRect(14, y+1.5, 4, 4, marker)

	pdf.SetXY(22, y)
	pdf.SetFont("Helvetica", "", 8)
	pdf.setColor(pick(highlighted, pdfTheme.FG, pdfTheme.Subtle))
	label := fmt.Sprintf(pdf.tr("Phase %d: %s"), p.Num, pdf.tr(p.Name))
	if p.Reason != "" && !settled {
		label += " — " + p.Reason
	}
	pdf.CellFormat(145, 7, pdf.fitCell(label, 145), "", 0, "L", false, 0, "")
	pdf.SetFont("Helvetica", "B", 7)
	pdf.setColor(marker)
	pdf.CellFormat(25, 7, pdf.tr(p.Status), "", 1, "R", false, 0, "")
}

func (pdf *reportPDF) drawRecon(scan *reporting.Scan) {
	recon := reporting.CollectReconSummary(scan.Events)
	if !recon.HasData() {
		return
	}
	pdf.newPage()
	pdf.pageTitle("Reconnaissance Findings", pdfTheme.Accent, 62, 8)

	pdf.SetFont("Helvetica", "", 9)
	pdf.setColor(pdfTheme.FG)
	pdf.SetX(10)
	pdf.MultiCell(190, 4.5, pdf.tr("The following non-exploit reconnaissance observations were extracted from the scan feed and tool outputs. These are included for attack-surface documentation and operational handoff."), "", "L", false)
	pdf.Ln(5)

	pdf.drawReconList("DNS Records", recon.DNSRecords)
	pdf.drawReconList("Resolved IP Addresses", recon.IPAddresses)
	pdf.drawReconList("Open Ports & Services", recon.Ports)
	pdf.drawReconList("Detected Technologies", recon.Technologies)
	pdf.drawReconList("Observed URLs & Endpoints", recon.URLs)
}

func (pdf *reportPDF) drawReconList(title string, items []string) {
	if len(items) == 0 {
		return
	}
	pdf.breakAfter(245)
	y := pdf.GetY()
	pdf.drawRect(10, y, 190, 8, pdfTheme.Card)
	pdf.SetXY(14, y+1)
	pdf.SetFont("Helvetica", "B", 9)
	pdf.setColor(pdfTheme.Accent)
	pdf.CellFormat(180, 6, strings.ToUpper(title), "", 1, "L", false, 0, "")
	pdf.Ln(2)
	pdf.SetFont("Courier", "", 7)
	pdf.setColor(pdfTheme.FG)
	for _, item := range items {
		pdf.breakAfter(270)
		pdf.SetX(14)
		pdf.MultiCell(182, 4, "- "+item, "", "L", false)
	}
	pdf.Ln(4)
}

// drawTimestamps lists the times Blue Team operators need to find the scan in
// their own logs.
func (pdf *reportPDF) drawTimestamps(scan *reporting.Scan) {
	pdf.Ln(10)
	pdf.breakAfter(230)
	pdf.heading("Blue Team Reference Timestamps")

	pdf.SetFont("Helvetica", "", 8)
	pdf.setColor(pdfTheme.Subtle)
	pdf.SetX(10)
	pdf.MultiCell(190, 4, pdf.tr("The following RFC3339 timestamps enable Blue Team operators to correlate "+
		"scan activity with SIEM/log sources for use-case development and alert tuning."), "", "L", false)
	pdf.Ln(3)

	rows := [][2]string{
		{pdf.tr("Scan Start"), scan.StartedAt},
		{pdf.tr("Scan End"), scan.FinishedAt},
	}
	for i, v := range scan.Vulns[:min(len(scan.Vulns), 20)] { // more would fill pages
		rows = append(rows, [2]string{fmt.Sprintf("Vuln #%d: %s", i+1, v.Title), scan.StartedAt})
	}
	for i, row := range rows {
		pdf.breakAfter(270)
		pdf.rowBackground(i, 7)
		pdf.SetFont("Helvetica", "B", 7)
		pdf.setColor(pdfTheme.Subtle)
		pdf.CellFormat(120, 7, "  "+reporting.ClipRunes(row[0], 75), "", 0, "L", false, 0, "")
		pdf.SetFont("Courier", "", 7)
		pdf.setColor(pdfTheme.Accent)
		pdf.CellFormat(70, 7, row[1], "", 1, "L", false, 0, "")
	}
}

func (pdf *reportPDF) drawFindingsTable(scan *reporting.Scan, mappings []reporting.Mappings) {
	// The timestamps above often fill only part of their page. Continue
	// there when the heading and the first rows fit.
	height := 50 + 7*float64(min(len(scan.Vulns), 5))
	if pdf.GetY()+height > 275 {
		pdf.newPage()
		pdf.pageTitle("Findings Summary", pdfTheme.Accent, 50, 8)
	} else {
		pdf.Ln(10)
		pdf.heading("Findings Summary")
	}

	pdf.SetFont("Helvetica", "", 8)
	pdf.setColor(pdfTheme.FG)
	pdf.SetX(10)
	pdf.MultiCell(190, 4, pdf.tr("The following table summarizes all findings with their security framework mappings (CWE, OWASP Top 10 2021). Detailed write-ups follow in the Vulnerability Details section."), "", "L", false)
	pdf.Ln(4)

	pdf.tableHeader(reportColumn{"ID", 10, "L"}, reportColumn{"FINDING", 68, "L"}, reportColumn{"SEVERITY", 20, "C"},
		reportColumn{"CVSS", 14, "C"}, reportColumn{"CVE", 38, "L"}, reportColumn{"CWE", 18, "L"}, reportColumn{"OWASP", 20, "L"})

	const none = "—"
	for i, v := range scan.Vulns {
		pdf.breakAfter(268)
		y := pdf.GetY()
		color := reportSevColor(v.Severity)
		pdf.rowBackground(i, 7)
		pdf.drawRect(10, y, 2, 7, color)

		pdf.SetXY(12, y)
		pdf.SetFont("Helvetica", "B", 7)
		pdf.setColor(pdfTheme.Subtle)
		pdf.CellFormat(10, 7, fmt.Sprintf("F-%02d", i+1), "", 0, "L", false, 0, "")

		pdf.SetFont("Helvetica", "", 7)
		pdf.setColor(pdfTheme.FG)
		pdf.CellFormat(68, 7, pdf.fitCell(reporting.ClipRunes(v.Title, 40), 68), "", 0, "L", false, 0, "")

		pdf.SetFont("Helvetica", "B", 7)
		pdf.setColor(color)
		pdf.CellFormat(20, 7, strings.ToUpper(v.Severity), "", 0, "C", false, 0, "")

		pdf.setColor(pdfTheme.FG)
		pdf.SetFont("Helvetica", "", 7)
		cvss := none
		if v.CVSS > 0 {
			cvss = fmt.Sprintf("%.1f", v.CVSS)
		}
		pdf.CellFormat(14, 7, cvss, "", 0, "C", false, 0, "")

		pdf.setColor(pdfTheme.Subtle)
		pdf.CellFormat(38, 7, pdf.fitCell(cmp.Or(reporting.ClipRunes(v.CVE, 22), none), 38), "", 0, "L", false, 0, "")

		pdf.setColor(pdfTheme.Accent)
		pdf.CellFormat(18, 7, pdf.fitCell(cmp.Or(mappings[i].CWEID, none), 18), "", 0, "L", false, 0, "")
		pdf.CellFormat(20, 7, pdf.fitCell(cmp.Or(mappings[i].OWASP, none), 20), "", 1, "L", false, 0, "")
	}
}

func (pdf *reportPDF) drawFindings(scan *reporting.Scan, mappings []reporting.Mappings) {
	pdf.newPage()
	pdf.pageTitle("Vulnerability Details", pdfTheme.Accent, 50, 8)

	for i, v := range scan.Vulns {
		pdf.breakAfter(220) // leave 80mm minimum
		pdf.drawFindingHeader(i+1, v, mappings[i])
		pdf.drawFindingSections(v)
		pdf.Ln(4)
		if i < len(scan.Vulns)-1 {
			pdf.drawRect(30, pdf.GetY(), 150, 0.3, pdfTheme.Card)
			pdf.Ln(6)
		}
	}
}

func (pdf *reportPDF) drawFindingHeader(num int, v reporting.Vuln, m reporting.Mappings) {
	color := reportSevColor(v.Severity)
	y := pdf.GetY()
	pdf.drawRect(10, y, 190, 10, pdfTheme.Card)
	pdf.drawRect(10, y, 3, 10, color)

	// Shorten the title to keep it clear of the severity badge: it starts at
	// x=16 and the badge at x=170, with a 4mm gap.
	const maxTitleW = 150.0
	pdf.SetFont("Helvetica", "B", 10)
	title := reporting.FitText(pdf.GetStringWidth, fmt.Sprintf("#%d  %s", num, v.Title), maxTitleW)
	pdf.SetXY(16, y+1)
	pdf.setColor(pdfTheme.FG)
	pdf.CellFormat(maxTitleW, 8, title, "", 0, "L", false, 0, "")

	pdf.SetXY(170, y+2)
	pdf.SetFont("Helvetica", "B", 8)
	pdf.drawRect(170, y+2, 28, 6, color)
	pdf.SetTextColor(255, 255, 255)
	pdf.CellFormat(28, 6, strings.ToUpper(v.Severity), "", 0, "C", false, 0, "")
	pdf.SetY(y + 12)

	// Only label a finding "Verified" when it was independently confirmed.
	// Otherwise mark it for manual review, so an inconclusive finding is never
	// presented as validated.
	if v.VerificationMethod != "" {
		pdf.SetFont("Helvetica", "I", 7)
		pdf.SetX(14)
		pdf.setColor(pick(v.Verified, pdfTheme.Accent, pdfTheme.Medium))
		text := pick(v.Verified, "Verified via: %s", "UNVERIFIED — manual review required (reported via %s)")
		pdf.CellFormat(0, 5, fmt.Sprintf(pdf.tr(text), strings.ToUpper(v.VerificationMethod)), "", 1, "L", false, 0, "")
	}
	if v.CVSS > 0 {
		pdf.SetFont("Helvetica", "", 8)
		pdf.setColor(pdfTheme.Subtle)
		pdf.SetXY(14, pdf.GetY())
		pdf.CellFormat(15, 5, pdf.tr("CVSS:"), "", 0, "L", false, 0, "")
		pdf.setColor(color)
		pdf.SetFont("Helvetica", "B", 8)
		pdf.CellFormat(15, 5, fmt.Sprintf("%.1f", v.CVSS), "", 0, "L", false, 0, "")
		if v.CVSSVector != "" {
			pdf.setColor(pdfTheme.Subtle)
			pdf.SetFont("Helvetica", "", 7)
			pdf.CellFormat(0, 5, v.CVSSVector, "", 0, "L", false, 0, "")
		}
		pdf.Ln(6)
	}
	if v.CVE != "" || v.Method != "" {
		pdf.SetXY(14, pdf.GetY())
		if v.CVE != "" {
			pdf.drawLabelled("CVE:", 12, reporting.DisplayText(v.CVE, "", 80), 90)
		}
		if v.Method != "" {
			pdf.drawLabelled("Method:", 18, v.Method, 20)
		}
		pdf.Ln(6)
	}
	pdf.drawMappings(m)
	pdf.Ln(1)
}

// drawLabelled writes a gray label and its value on the current line.
func (pdf *reportPDF) drawLabelled(label string, labelW float64, value string, valueW float64) {
	pdf.setColor(pdfTheme.Subtle)
	pdf.SetFont("Helvetica", "", 8)
	pdf.CellFormat(labelW, 5, pdf.tr(label), "", 0, "L", false, 0, "")
	pdf.setColor(pdfTheme.FG)
	pdf.CellFormat(valueW, 5, value, "", 0, "L", false, 0, "")
}

// drawMappings draws the CWE and OWASP badges of a finding.
func (pdf *reportPDF) drawMappings(m reporting.Mappings) {
	if m.CWEID == "" && m.OWASP == "" {
		return
	}
	badge := func(text string) {
		w := pdf.GetStringWidth(text) + 6
		pdf.SetFont("Helvetica", "B", 7)
		pdf.drawRect(pdf.GetX(), pdf.GetY(), w, 5.5, pdfTheme.Muted)
		pdf.setColor(pdfTheme.Accent)
		pdf.CellFormat(w, 5.5, text, "", 0, "C", false, 0, "")
	}
	pdf.SetXY(14, pdf.GetY())
	if m.CWEID != "" {
		badge(m.CWEID)
		pdf.SetX(pdf.GetX() + 2)
		if m.CWEName != "" {
			pdf.SetFont("Helvetica", "", 7)
			pdf.setColor(pdfTheme.Subtle)
			pdf.CellFormat(0, 5.5, reporting.ClipRunes(m.CWEName, 45), "", 0, "L", false, 0, "")
		}
	}
	pdf.Ln(7)
	if m.OWASP != "" {
		label := m.OWASP
		if m.OWASPName != "" {
			label = m.OWASP + " — " + m.OWASPName
		}
		pdf.SetXY(14, pdf.GetY())
		badge(label)
		pdf.Ln(7)
	}
}

// drawFindingSections draws the parts of a finding that have content.
func (pdf *reportPDF) drawFindingSections(v reporting.Vuln) {
	proofColor := [3]int{255, 200, 100} // gold for exploitation proof
	for _, sec := range []struct {
		label, content string
		draw           func(content string)
	}{
		{"ENDPOINT", v.Endpoint, pdf.codeBlock(pdfTheme.Subtle)},
		{"DESCRIPTION", v.Description, pdf.prose},
		{"IMPACT", v.Impact, pdf.prose},
		{"TECHNICAL ANALYSIS", v.TechnicalAnalysis, pdf.prose},
		{"PROOF OF CONCEPT", v.PoCDescription, pdf.prose},
		{"POC SCRIPT", v.PoCScript, pdf.codeBlock(pdfTheme.Subtle)},
		{"EXPLOITATION PROOF", reporting.EvidenceText(v.ExploitationProof), pdf.codeBlock(proofColor)},
		{"REMEDIATION", v.Remediation, pdf.prose},
		{"SUGGESTED FIX", v.Fix, pdf.prose},
	} {
		if sec.content == "" {
			continue
		}
		pdf.breakAfter(250)
		y := pdf.GetY()
		pdf.drawRect(10, y, 190, 8, pdfTheme.Card)
		pdf.SetXY(14, y+1)
		pdf.SetFont("Helvetica", "B", 8)
		pdf.setColor(pdfTheme.Accent)
		pdf.CellFormat(0, 6, sec.label, "", 0, "L", false, 0, "")
		pdf.SetY(y + 9)

		pdf.SetFont("Helvetica", "", 9)
		sec.draw(sec.content)
		pdf.Ln(4)
	}
}

func (pdf *reportPDF) prose(content string) {
	reporting.LayoutProse(pdf, content, 182, 9).Draw(pdf, 14, 5, pdfTheme.FG, pdfTheme.Subtle)
}

// codeBlock returns a function that draws code in a dark box as tall as the
// code needs, up to half a page.
func (pdf *reportPDF) codeBlock(color [3]int) func(content string) {
	return func(content string) {
		y := pdf.GetY()
		pdf.SetFont("Courier", "", 7)
		cols := 96
		if pdf.cjkFamily != "" { // characters differ in width, so count lines after wrapping
			content, cols = strings.Join(pdf.wrap(content, 175), "\n"), math.MaxInt
		}
		content = reporting.PrepareCodeBlock(content, 34, cols)
		h := min(max(float64(strings.Count(content, "\n")+1)*4+6, 15), 150)
		if y+h > 270 {
			pdf.newPage()
			y = pdf.GetY()
		}
		pdf.drawRect(14, y, 182, h, pdfTheme.Code)
		pdf.SetXY(17, y+3)
		pdf.SetFont("Courier", "", 7)
		pdf.setColor(color)
		pdf.MultiCell(175, 4, content, "", "L", false)
	}
}

func (pdf *reportPDF) drawEndpoints(scan *reporting.Scan) {
	endpoints := reporting.TestedEndpoints(scan)
	if len(endpoints) == 0 {
		return
	}
	pdf.newPage()
	pdf.pageTitle("Tested Endpoints & URLs", pdfTheme.Accent, 50, 8)

	const most = 30
	pdf.SetFont("Helvetica", "", 9)
	pdf.setColor(pdfTheme.FG)
	for _, endpoint := range endpoints[:min(len(endpoints), most)] {
		pdf.breakAfter(265)
		pdf.SetFont("Courier", "", 8)
		pdf.setColor(pdfTheme.Subtle)
		for _, line := range reporting.WrapText(pdf.GetStringWidth, "- "+endpoint, 190-2*pdf.GetCellMargin(), reporting.MaxItemLines) {
			pdf.CellFormat(190, 5, line, "", 1, "L", false, 0, "")
		}
	}
	if more := len(endpoints) - most; more > 0 {
		pdf.Ln(2)
		pdf.SetFont("Helvetica", "", 9)
		pdf.setColor(pdfTheme.Subtle)
		pdf.CellFormat(190, 5, fmt.Sprintf("... and %d more endpoints", more), "", 1, "L", false, 0, "")
	}
}

func (pdf *reportPDF) drawDisclaimer() {
	pdf.newPage()
	pdf.pageTitle("Disclaimer", pdfTheme.Critical, 50, 10)
	pdf.SetFont("Helvetica", "", 10)
	pdf.setColor(pdfTheme.FG)
	pdf.MultiCell(182, 5, pdf.tr(reportDisclaimerEN), "", "L", false)
}

// drawReferenceIndex closes the report with the findings grouped by CWE, OWASP
// category and PTES phase.
func (pdf *reportPDF) drawReferenceIndex(scan *reporting.Scan, mappings []reporting.Mappings) {
	pdf.newPage()
	pdf.pageTitle("Reference Index", pdfTheme.Accent, 50, 8)

	pdf.SetFont("Helvetica", "", 8)
	pdf.setColor(pdfTheme.FG)
	pdf.SetX(10)
	pdf.MultiCell(190, 4, pdf.tr("The mappings below are inferred from each finding's vulnerability class and are provided as a consolidated index for traceability and compliance reporting."), "", "L", false)
	pdf.Ln(5)

	owaspCounts, ptesCounts := reporting.CountMappings(mappings)
	pdf.drawCWETable(scan, mappings)
	pdf.Ln(8)
	pdf.breakAfter(200)
	pdf.drawOWASPTable(owaspCounts)
	if len(ptesCounts) > 0 {
		pdf.Ln(8)
		pdf.breakAfter(230)
		pdf.drawPTESTable(ptesCounts)
	}
}

func (pdf *reportPDF) drawCWETable(scan *reporting.Scan, mappings []reporting.Mappings) {
	pdf.subheading("CWE Reference Table", pdfTheme.Accent)
	pdf.tableHeader(reportColumn{"FINDING", 15, "L"}, reportColumn{"CWE", 22, "L"}, reportColumn{"CWE NAME", 80, "L"}, reportColumn{"FINDING TITLE", 63, "L"})
	for i, v := range scan.Vulns {
		pdf.breakAfter(268)
		y := pdf.GetY()
		pdf.rowBackground(i, 7)

		pdf.SetXY(12, y)
		pdf.SetFont("Helvetica", "B", 7)
		pdf.setColor(pdfTheme.Subtle)
		pdf.CellFormat(15, 7, fmt.Sprintf("F-%02d", i+1), "", 0, "L", false, 0, "")

		pdf.setColor(pdfTheme.Accent)
		pdf.CellFormat(22, 7, pdf.fitCell(cmp.Or(mappings[i].CWEID, "—"), 22), "", 0, "L", false, 0, "")

		pdf.setColor(pdfTheme.FG)
		pdf.SetFont("Helvetica", "", 7)
		name := reporting.ClipRunes(cmp.Or(mappings[i].CWEName, "—"), 48)
		pdf.CellFormat(80, 7, pdf.fitCell(name, 80), "", 0, "L", false, 0, "")

		pdf.setColor(pdfTheme.Subtle)
		pdf.CellFormat(63, 7, pdf.fitCell(reporting.ClipRunes(v.Title, 38), 63), "", 1, "L", false, 0, "")
	}
}

func (pdf *reportPDF) drawOWASPTable(counts map[string]int) {
	pdf.subheading("OWASP Top 10 (2021) Coverage", pdfTheme.Accent)
	pdf.tableHeader(reportColumn{"ID", 16, "L"}, reportColumn{"OWASP CATEGORY", 120, "L"}, reportColumn{"FINDINGS", 20, "C"}, reportColumn{"STATUS", 24, "C"})
	for i, cat := range reporting.OWASPCategories {
		y := pdf.GetY()
		count := counts[cat.ID]
		found := count > 0
		pdf.rowBackground(i, 7)
		pdf.drawRect(10, y, 2, 7, pick(found, pdfTheme.Critical, pdfTheme.Accent))

		pdf.SetXY(12, y)
		pdf.SetFont("Helvetica", "B", 7)
		pdf.setColor(pick(found, pdfTheme.Accent, pdfTheme.Subtle))
		pdf.CellFormat(16, 7, cat.ID, "", 0, "L", false, 0, "")

		pdf.SetFont("Helvetica", "", 7)
		pdf.setColor(pick(found, pdfTheme.FG, pdfTheme.Subtle))
		pdf.CellFormat(120, 7, cat.Name, "", 0, "L", false, 0, "")

		pdf.SetFont("Helvetica", "B", 7)
		pdf.setColor(pick(found, pdfTheme.Critical, pdfTheme.Subtle))
		pdf.CellFormat(20, 7, fmt.Sprintf("%d", count), "", 0, "C", false, 0, "")
		if found {
			pdf.SetFont("Helvetica", "B", 6)
			pdf.drawRect(166, y+1, 22, 5, pdfTheme.Critical)
			pdf.SetTextColor(255, 255, 255)
		} else {
			pdf.SetFont("Helvetica", "", 6)
			pdf.setColor(pdfTheme.Accent)
		}
		pdf.SetXY(166, y+1)
		pdf.CellFormat(22, 5, pick(found, pdf.tr("FOUND"), "CLEAR"), "", 0, "C", false, 0, "")
		pdf.Ln(7)
	}
}

func (pdf *reportPDF) drawPTESTable(counts map[string]int) {
	pdf.subheading("PTES Phase Mapping", pdfTheme.Accent)
	pdf.tableHeader(reportColumn{"PTES PHASE", 100, "L"}, reportColumn{"FINDINGS", 30, "C"}, reportColumn{"STATUS", 50, "C"})
	for i, phase := range reporting.PTESPhases {
		y := pdf.GetY()
		count := counts[phase]
		tested := count > 0
		pdf.rowBackground(i, 7)
		pdf.drawRect(10, y, 2, 7, pick(tested, pdfTheme.Accent, pdfTheme.Subtle))

		pdf.SetXY(12, y)
		pdf.SetFont("Helvetica", "", 7)
		pdf.setColor(pick(tested, pdfTheme.FG, pdfTheme.Subtle))
		pdf.CellFormat(100, 7, pdf.tr(phase), "", 0, "L", false, 0, "")

		pdf.SetFont("Helvetica", "B", 7)
		pdf.setColor(pick(tested, pdfTheme.Accent, pdfTheme.Subtle))
		pdf.CellFormat(30, 7, fmt.Sprintf("%d", count), "", 0, "C", false, 0, "")
		pdf.SetFont("Helvetica", pick(tested, "B", ""), 6)
		pdf.setColor(pick(tested, pdfTheme.FG, pdfTheme.Subtle))
		pdf.CellFormat(50, 7, pick(tested, pdf.tr("TESTED"), "—"), "", 0, "C", false, 0, "")
		pdf.Ln(7)
	}
}
