package web

import (
	"bytes"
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

// generateReport creates a professional PDF pentest report for a scan.
func (s *Server) generateReport(record *ScanRecord) (string, error) {
	scan := reporting.CleanScan(toReportingScan(record), reporting.PDFText)

	language := ""
	if s.cfg != nil {
		language = s.cfg.Language
	}
	pdf := newReportPDF(language)
	pdf.SetAutoPageBreak(true, 20)

	// tr localizes a static English report label into the configured output
	// language (no-op for English). Used to translate section headings, table
	// headers, and boilerplate; dynamic/technical values are left untouched.
	tr := func(s string) string { return reportTr(language, s) }

	palette := reporting.ThemePalette()
	palette.Accent = [3]int{16, 185, 129} // #10b981: this layout is drawn in green
	darkBg := palette.BG
	coral := palette.Accent
	teal := palette.Accent
	white := palette.FG
	gray := palette.Subtle
	red := palette.Critical
	orange := palette.High
	amber := palette.Medium
	greenLow := palette.Low
	cyan := palette.Subtle
	sectionBg := palette.Card
	codeBg := palette.Code
	border := palette.Border

	startTime := reporting.ParseTime(scan.StartedAt)
	endTime := reporting.ParseTime(scan.FinishedAt)
	duration := reporting.FormatDuration(startTime, endTime)
	brandName := reporting.BrandName(scan)
	logoData, logoType := s.loadReportLogo(record.LogoPath)
	hasLogo := len(logoData) > 0
	const logoPath = "uploaded-report-logo"

	// Helper: set text color
	setColor := func(c [3]int) {
		pdf.SetTextColor(c[0], c[1], c[2])
	}

	// Helper: draw a colored rect
	drawRect := func(x, y, w, h float64, c [3]int) {
		pdf.SetFillColor(c[0], c[1], c[2])
		pdf.Rect(x, y, w, h, "F")
	}

	// Helper: shorten table text to the width of its cell
	fitCell := func(text string, w float64) string {
		return reporting.FitText(pdf.GetStringWidth, text, w-2*pdf.GetCellMargin())
	}

	drawStrokeRect := func(x, y, w, h float64, c [3]int) {
		pdf.SetDrawColor(c[0], c[1], c[2])
		pdf.Rect(x, y, w, h, "D")
	}

	// fpdf can create pages implicitly when MultiCell content crosses a page
	// boundary. Paint every implicit page before content lands on it.
	pdf.SetHeaderFunc(func() {
		drawRect(0, 0, 210, 297, darkBg)
		drawRect(0, 0, 210, 1.5, coral)
	})

	drawLogoOrInitials := func(x, y, w, h float64) {
		drawRect(x, y, w, h, palette.Muted)
		drawStrokeRect(x, y, w, h, border)
		if hasLogo {
			info := pdf.RegisterImageOptionsReader(logoPath, fpdf.ImageOptions{ImageType: logoType}, bytes.NewReader(logoData))
			if info != nil && info.Height() > 0 && info.Width() > 0 {
				maxW := w - 6
				maxH := h - 6
				imgW := maxW
				imgH := info.Height() * imgW / info.Width()
				if imgH > maxH {
					imgH = maxH
					imgW = info.Width() * imgH / info.Height()
				}
				pdf.ImageOptions(logoPath, x+(w-imgW)/2, y+(h-imgH)/2, imgW, imgH, false, fpdf.ImageOptions{}, 0, "")
				return
			}
		}
		pdf.SetFont("Helvetica", "B", 16)
		setColor(white)
		pdf.SetXY(x, y+h/2-4)
		pdf.CellFormat(w, 8, reportInitials(brandName), "", 0, "C", false, 0, "")
	}

	// Helper: severity color
	sevColor := func(sev string) [3]int {
		switch strings.ToLower(sev) {
		case "critical":
			return red
		case "high":
			return orange
		case "medium":
			return amber
		case "low":
			return greenLow
		default:
			return cyan
		}
	}

	// ─── COVER PAGE ────────────────────────────────────────
	pdf.AddPage()
	drawRect(0, 0, 210, 297, darkBg)

	drawRect(0, 0, 210, 3, coral)
	drawRect(14, 28, 182, 82, sectionBg)
	drawStrokeRect(14, 28, 182, 82, border)
	drawRect(14, 28, 2, 82, coral)
	drawLogoOrInitials(26, 44, 38, 38)

	pdf.SetXY(74, 41)
	pdf.SetFont("Helvetica", "B", 23)
	setColor(white)
	pdf.MultiCell(112, 9, tr("Security Assessment Report"), "", "L", false)

	pdf.SetXY(74, 62)
	pdf.SetFont("Helvetica", "B", 14)
	setColor(coral)
	pdf.MultiCell(112, 7, reporting.DisplayText(brandName, tr("Target"), 60), "", "L", false)

	pdf.SetXY(74, 78)
	pdf.SetFont("Courier", "", 8)
	setColor(gray)
	pdf.MultiCell(112, 4.5, reporting.DisplayText(scan.Target, tr("No target recorded"), 95), "", "L", false)

	pdf.SetY(124)
	coverRisk := reporting.RiskLabel(reporting.RiskScore(scan.Vulns))
	coverCards := []struct {
		label string
		value string
		color [3]int
	}{
		{tr("Status"), strings.ToUpper(reporting.DisplayText(scan.Status, "unknown", 18)), coral},
		{tr("Risk"), coverRisk, sevColor(strings.ToLower(coverRisk))},
		{tr("Findings"), fmt.Sprintf("%d", len(scan.Vulns)), red},
		{tr("Started"), reporting.FormatDate(startTime), gray},
	}
	coverCardW := 42.5
	for i, c := range coverCards {
		x := 14 + float64(i)*(coverCardW+4)
		drawRect(x, 124, coverCardW, 27, sectionBg)
		drawStrokeRect(x, 124, coverCardW, 27, border)
		drawRect(x, 124, coverCardW, 1.2, c.color)
		pdf.SetXY(x+4, 131)
		pdf.SetFont("Helvetica", "", 7.5)
		setColor(gray)
		pdf.CellFormat(coverCardW-8, 4, strings.ToUpper(c.label), "", 1, "L", false, 0, "")
		pdf.SetXY(x+4, 138)
		pdf.SetFont("Helvetica", "B", 11)
		setColor(c.color)
		pdf.CellFormat(coverCardW-8, 6, c.value, "", 0, "L", false, 0, "")
	}

	pdf.SetXY(14, 176)
	pdf.SetFont("Helvetica", "B", 10)
	setColor(gray)
	pdf.CellFormat(182, 6, tr("SCAN ID"), "", 1, "L", false, 0, "")
	pdf.SetX(14)
	pdf.SetFont("Courier", "", 10)
	setColor(white)
	pdf.CellFormat(182, 7, reporting.DisplayText(scan.ID, tr("not recorded"), 90), "", 1, "L", false, 0, "")

	pdf.SetY(248)
	drawRect(14, pdf.GetY(), 182, 0.3, border)
	pdf.Ln(8)
	pdf.SetFont("Helvetica", "B", 10)
	setColor(white)
	pdf.CellFormat(182, 5, "Xalgorix", "", 1, "L", false, 0, "")
	pdf.SetFont("Helvetica", "", 8)
	setColor(gray)
	pdf.CellFormat(182, 5, tr("Autonomous AI-powered security assessment"), "", 1, "L", false, 0, "")
	drawRect(0, 294, 210, 3, coral)

	// ─── EXECUTIVE SUMMARY ─────────────────────────────────
	pdf.AddPage()
	drawRect(0, 0, 210, 297, darkBg)
	drawRect(0, 0, 210, 1.5, coral)

	pdf.SetY(15)
	pdf.SetFont("Helvetica", "B", 22)
	setColor(coral)
	pdf.CellFormat(190, 12, tr("Executive Summary"), "", 1, "L", false, 0, "")
	drawRect(10, pdf.GetY()+2, 50, 0.8, coral)
	pdf.Ln(8)

	// Summary stats cards
	type statCard struct {
		label string
		value string
		color [3]int
	}

	// Count severity
	critCount, highCount, medCount, lowCount, infoCount := 0, 0, 0, 0, 0
	for _, v := range scan.Vulns {
		switch strings.ToLower(v.Severity) {
		case "critical":
			critCount++
		case "high":
			highCount++
		case "medium":
			medCount++
		case "low":
			lowCount++
		default:
			infoCount++
		}
	}

	cards := []statCard{
		{"Total Vulnerabilities", fmt.Sprintf("%d", len(scan.Vulns)), coral},
		{"Critical", fmt.Sprintf("%d", critCount), red},
		{"High", fmt.Sprintf("%d", highCount), orange},
		{"Medium", fmt.Sprintf("%d", medCount), amber},
		{"Low", fmt.Sprintf("%d", lowCount), greenLow},
		{"Info", fmt.Sprintf("%d", infoCount), cyan},
	}

	// Draw stat cards in 2 rows of 3
	cardW := 55.0
	cardH := 28.0
	startX := 12.0
	y := pdf.GetY()
	for i, c := range cards {
		col := i % 3
		row := i / 3
		x := startX + float64(col)*(cardW+7)
		cy := y + float64(row)*(cardH+6)

		drawRect(x, cy, cardW, cardH, sectionBg)
		// Top accent on card
		drawRect(x, cy, cardW, 2, c.color)

		pdf.SetXY(x+4, cy+6)
		pdf.SetFont("Helvetica", "", 9)
		setColor(gray)
		pdf.CellFormat(cardW-8, 5, c.label, "", 1, "L", false, 0, "")

		pdf.SetXY(x+4, cy+14)
		pdf.SetFont("Helvetica", "B", 18)
		setColor(c.color)
		pdf.CellFormat(cardW-8, 10, c.value, "", 0, "L", false, 0, "")
	}

	pdf.SetY(y + 2*(cardH+6) + 10)

	// ── Overall Risk Score ──
	score := reporting.RiskScore(scan.Vulns)
	label := reporting.RiskLabel(score)
	var riskColor [3]int
	switch label {
	case "CRITICAL":
		riskColor = red
	case "HIGH":
		riskColor = orange
	case "MEDIUM":
		riskColor = amber
	case "LOW":
		riskColor = greenLow
	default:
		riskColor = cyan
	}

	riskY := pdf.GetY()
	drawRect(10, riskY, 190, 22, sectionBg)
	drawRect(10, riskY, 190, 2.5, riskColor)
	pdf.SetXY(14, riskY+5)
	pdf.SetFont("Helvetica", "B", 11)
	setColor(gray)
	pdf.CellFormat(60, 6, tr("OVERALL RISK SCORE"), "", 0, "L", false, 0, "")
	pdf.SetFont("Helvetica", "B", 22)
	setColor(riskColor)
	pdf.CellFormat(25, 10, fmt.Sprintf("%.1f", score), "", 0, "L", false, 0, "")
	pdf.SetFont("Helvetica", "B", 14)
	pdf.CellFormat(50, 10, label, "", 0, "L", false, 0, "")
	pdf.SetY(riskY + 26)

	// ── Executive Risk Narrative ──
	pdf.SetFont("Helvetica", "B", 11)
	setColor(white)
	pdf.CellFormat(190, 7, tr("Risk Assessment"), "", 1, "L", false, 0, "")
	pdf.SetFont("Helvetica", "", 9)
	setColor(white)
	narrative := fmt.Sprintf(
		"The automated penetration test of %s identified %d vulnerabilities "+
			"(%d critical, %d high, %d medium, %d low, %d informational). ",
		scan.Target, len(scan.Vulns), critCount, highCount, medCount, lowCount, infoCount,
	)
	if critCount > 0 || highCount > 0 {
		narrative += fmt.Sprintf(
			"The overall risk is assessed as %s (%.1f/10). Immediate remediation is recommended for the %d critical "+
				"and %d high severity findings, as they may allow unauthorized access, data exfiltration, or service disruption. ",
			label, score, critCount, highCount,
		)
	} else if medCount > 0 {
		narrative += fmt.Sprintf(
			"The overall risk is assessed as %s (%.1f/10). While no critical or high-severity issues were found, "+
				"the %d medium findings should be addressed in the next maintenance cycle to reduce attack surface. ",
			label, score, medCount,
		)
	} else {
		narrative += fmt.Sprintf(
			"The overall risk is assessed as %s (%.1f/10). The target demonstrates a strong security posture "+
				"with only low-severity or informational findings. Continuous monitoring is recommended. ",
			label, score,
		)
	}
	pdf.SetX(10)
	pdf.MultiCell(190, 4.5, narrative, "", "L", false)
	pdf.Ln(6)

	// Scan metadata
	pdf.SetFont("Helvetica", "B", 13)
	setColor(white)
	pdf.CellFormat(190, 8, tr("Scan Details"), "", 1, "L", false, 0, "")
	pdf.Ln(2)

	metaItems := [][2]string{
		{"Target", scan.Target},
		{"Status", strings.ToUpper(scan.Status)},
		{"Duration", duration},
		{"Iterations", fmt.Sprintf("%d", scan.Iterations)},
		{"Tool Calls", fmt.Sprintf("%d", scan.ToolCalls)},
		{"Total Tokens", fmt.Sprintf("%d", scan.TotalTokens)},
		{"Started", reporting.FormatTimestamp(startTime)},
		{"Finished", reporting.FormatTimestamp(endTime)},
	}

	for i, m := range metaItems {
		bgColor := darkBg
		if i%2 == 0 {
			bgColor = sectionBg
		}
		drawRect(10, pdf.GetY(), 190, 8, bgColor)
		pdf.SetFont("Helvetica", "B", 9)
		setColor(gray)
		pdf.CellFormat(45, 8, "  "+m[0], "", 0, "L", false, 0, "")
		pdf.SetFont("Helvetica", "", 9)
		setColor(white)
		pdf.CellFormat(145, 8, m[1], "", 1, "L", false, 0, "")
	}

	// ─── METHODOLOGY ──────────────────────────────────────
	pdf.AddPage()
	drawRect(0, 0, 210, 297, darkBg)
	drawRect(0, 0, 210, 1.5, coral)

	pdf.SetY(15)
	pdf.SetFont("Helvetica", "B", 22)
	setColor(coral)
	pdf.CellFormat(190, 12, tr("Testing Methodology"), "", 1, "L", false, 0, "")
	drawRect(10, pdf.GetY()+2, 50, 0.8, coral)
	pdf.Ln(8)

	pdf.SetFont("Helvetica", "", 9)
	setColor(white)
	pdf.SetX(10)
	pdf.MultiCell(190, 4.5, tr("Xalgorix follows a comprehensive 22-phase penetration testing methodology "+
		"aligned with OWASP, PTES, and industry best practices. Each phase is executed by an autonomous AI agent "+
		"with tool access to terminal, browser, and specialized security utilities."), "", "L", false)
	pdf.Ln(4)

	// Honest methodology disposition: the per-phase rows come from the same
	// derived state as internal/reporting (engine-evidence phase_status with
	// a worked-ledger fallback for legacy records) — the operator's
	// selection alone is never presented as execution.
	rows := reporting.MethodologyRows(scan)
	statusLabel := func(status string) string {
		switch status {
		case reporting.MethodologyStatusCompleted:
			return tr("COMPLETED")
		case reporting.MethodologyStatusExecuted:
			return tr("EXECUTED")
		case reporting.MethodologyStatusNotApplicable:
			return tr("NOT APPLICABLE")
		case reporting.MethodologyStatusBlocked:
			return tr("BLOCKED")
		case reporting.MethodologyStatusNotSelected:
			return tr("NOT SELECTED")
		case reporting.MethodologyStatusSelected:
			return tr("SELECTED")
		default:
			return tr("PENDING")
		}
	}
	for _, p := range rows {
		executed := p.Status == reporting.MethodologyStatusCompleted || p.Status == reporting.MethodologyStatusExecuted
		blocked := p.Status == reporting.MethodologyStatusBlocked
		settled := p.Status == reporting.MethodologyStatusNotApplicable || p.Status == reporting.MethodologyStatusNotSelected
		rowY := pdf.GetY()
		if rowY > 270 {
			pdf.AddPage()
			drawRect(0, 0, 210, 297, darkBg)
			drawRect(0, 0, 210, 1.5, coral)
			pdf.SetY(15)
			rowY = pdf.GetY()
		}
		bgColor := darkBg
		if p.Num%2 == 0 {
			bgColor = sectionBg
		}
		if executed {
			bgColor = palette.Muted
		}
		drawRect(10, rowY, 190, 7, bgColor)
		// Status indicator
		switch {
		case executed:
			drawRect(10, rowY, 3, 7, teal)
			drawRect(14, rowY+1.5, 4, 4, teal)
		case blocked:
			drawRect(10, rowY, 3, 7, coral)
			drawRect(14, rowY+1.5, 4, 4, coral)
		default:
			drawRect(14, rowY+1.5, 4, 4, gray)
		}
		pdf.SetXY(22, rowY)
		pdf.SetFont("Helvetica", "", 8)
		switch {
		case executed || blocked:
			setColor(white)
		default:
			setColor(gray)
		}
		label := fmt.Sprintf(tr("Phase %d: %s"), p.Num, tr(p.Name))
		if p.Reason != "" && !settled {
			label += " — " + p.Reason
		}
		pdf.CellFormat(145, 7, fitCell(label, 145), "", 0, "L", false, 0, "")
		pdf.SetFont("Helvetica", "B", 7)
		switch {
		case executed:
			setColor(teal)
		case blocked:
			setColor(coral)
		default:
			setColor(gray)
		}
		pdf.CellFormat(25, 7, statusLabel(p.Status), "", 1, "R", false, 0, "")
	}

	// Legend
	pdf.Ln(4)
	pdf.SetFont("Helvetica", "", 7)
	setColor(gray)
	pdf.SetX(10)
	drawRect(12, pdf.GetY()+1, 3, 3, teal)
	pdf.SetX(18)
	pdf.CellFormat(40, 5, tr("= Completed / Executed"), "", 0, "L", false, 0, "")
	drawRect(56, pdf.GetY()+1, 3, 3, gray)
	pdf.SetX(62)
	pdf.CellFormat(45, 5, tr("= Not applicable / Not selected"), "", 0, "L", false, 0, "")
	drawRect(112, pdf.GetY()+1, 3, 3, coral)
	pdf.SetX(118)
	pdf.CellFormat(30, 5, tr("= Blocked"), "", 1, "L", false, 0, "")

	// ─── RECONNAISSANCE FINDINGS ─────────────────────────
	recon := reporting.CollectReconSummary(scan.Events)
	if recon.HasData() {
		pdf.AddPage()
		drawRect(0, 0, 210, 297, darkBg)
		drawRect(0, 0, 210, 1.5, teal)

		pdf.SetY(15)
		pdf.SetFont("Helvetica", "B", 22)
		setColor(teal)
		pdf.CellFormat(190, 12, tr("Reconnaissance Findings"), "", 1, "L", false, 0, "")
		drawRect(10, pdf.GetY()+2, 62, 0.8, teal)
		pdf.Ln(8)

		pdf.SetFont("Helvetica", "", 9)
		setColor(white)
		pdf.SetX(10)
		pdf.MultiCell(190, 4.5, tr("The following non-exploit reconnaissance observations were extracted from the scan feed and tool outputs. These are included for attack-surface documentation and operational handoff."), "", "L", false)
		pdf.Ln(5)

		drawReconList := func(title string, items []string) {
			if len(items) == 0 {
				return
			}
			if pdf.GetY() > 245 {
				pdf.AddPage()
				drawRect(0, 0, 210, 297, darkBg)
				drawRect(0, 0, 210, 1.5, teal)
				pdf.SetY(15)
			}
			headerY := pdf.GetY()
			drawRect(10, headerY, 190, 8, sectionBg)
			pdf.SetXY(14, headerY+1)
			pdf.SetFont("Helvetica", "B", 9)
			setColor(teal)
			pdf.CellFormat(180, 6, strings.ToUpper(title), "", 1, "L", false, 0, "")
			pdf.Ln(2)
			pdf.SetFont("Courier", "", 7)
			setColor(white)
			for _, item := range items {
				if pdf.GetY() > 270 {
					pdf.AddPage()
					drawRect(0, 0, 210, 297, darkBg)
					drawRect(0, 0, 210, 1.5, teal)
					pdf.SetY(15)
				}
				pdf.SetX(14)
				pdf.MultiCell(182, 4, "- "+item, "", "L", false)
			}
			pdf.Ln(4)
		}

		drawReconList("DNS Records", recon.DNSRecords)
		drawReconList("Resolved IP Addresses", recon.IPAddresses)
		drawReconList("Open Ports & Services", recon.Ports)
		drawReconList("Detected Technologies", recon.Technologies)
		drawReconList("Observed URLs & Endpoints", recon.URLs)
	}

	// ─── BLUE TEAM TIMESTAMPS ─────────────────────────────
	pdf.Ln(10)
	if pdf.GetY() > 230 {
		pdf.AddPage()
		drawRect(0, 0, 210, 297, darkBg)
		drawRect(0, 0, 210, 1.5, coral)
		pdf.SetY(15)
	}
	pdf.SetFont("Helvetica", "B", 16)
	setColor(coral)
	pdf.CellFormat(190, 10, tr("Blue Team Reference Timestamps"), "", 1, "L", false, 0, "")
	drawRect(10, pdf.GetY()+1, 50, 0.8, teal)
	pdf.Ln(6)

	pdf.SetFont("Helvetica", "", 8)
	setColor(gray)
	pdf.SetX(10)
	pdf.MultiCell(190, 4, tr("The following RFC3339 timestamps enable Blue Team operators to correlate "+
		"scan activity with SIEM/log sources for use-case development and alert tuning."), "", "L", false)
	pdf.Ln(3)

	tsItems := [][2]string{
		{tr("Scan Start"), scan.StartedAt},
		{tr("Scan End"), scan.FinishedAt},
	}
	// Add per-vulnerability discovery timestamps
	for i, v := range scan.Vulns {
		if i >= 20 {
			break // Limit to 20 to avoid excessive pages
		}
		ts := scan.StartedAt // fallback
		if v.CVSS > 0 {
			ts = scan.StartedAt
		}
		tsItems = append(tsItems, [2]string{
			fmt.Sprintf("Vuln #%d: %s", i+1, v.Title),
			ts,
		})
	}

	for i, ts := range tsItems {
		if pdf.GetY() > 270 {
			pdf.AddPage()
			drawRect(0, 0, 210, 297, darkBg)
			drawRect(0, 0, 210, 1.5, coral)
			pdf.SetY(15)
		}
		bgColor := darkBg
		if i%2 == 0 {
			bgColor = sectionBg
		}
		drawRect(10, pdf.GetY(), 190, 7, bgColor)
		pdf.SetFont("Helvetica", "B", 7)
		setColor(gray)
		titleStr := ts[0]
		if titleRunes := []rune(titleStr); len(titleRunes) > 75 {
			titleStr = string(titleRunes[:72]) + "..."
		}
		pdf.CellFormat(120, 7, "  "+titleStr, "", 0, "L", false, 0, "")
		pdf.SetFont("Courier", "", 7)
		setColor(teal)
		pdf.CellFormat(70, 7, ts[1], "", 1, "L", false, 0, "")
	}

	// Pre-compute all vuln mappings once for the entire report.
	allMappings := make([]reporting.Mappings, len(scan.Vulns))
	owaspCounts := make(map[string]int)
	ptesCounts := make(map[string]int)
	for i, v := range scan.Vulns {
		allMappings[i] = reporting.InferMappings(v)
		if allMappings[i].OWASP != "" {
			owaspCounts[allMappings[i].OWASP]++
		}
		if allMappings[i].PTES != "" {
			ptesCounts[allMappings[i].PTES]++
		}
	}

	// ─── FINDINGS SUMMARY TABLE ──────────────────────────
	if len(scan.Vulns) > 0 {
		// The timestamps above often fill only part of their page. Continue
		// there when the heading and the first rows fit.
		summaryH := 50 + 7*float64(min(len(scan.Vulns), 5))
		if pdf.GetY()+summaryH > 275 {
			pdf.AddPage()
			drawRect(0, 0, 210, 297, darkBg)
			drawRect(0, 0, 210, 1.5, coral)

			pdf.SetY(15)
			pdf.SetFont("Helvetica", "B", 22)
			setColor(coral)
			pdf.CellFormat(190, 12, tr("Findings Summary"), "", 1, "L", false, 0, "")
			drawRect(10, pdf.GetY()+2, 50, 0.8, coral)
			pdf.Ln(8)
		} else {
			pdf.Ln(10)
			pdf.SetFont("Helvetica", "B", 16)
			setColor(coral)
			pdf.CellFormat(190, 10, tr("Findings Summary"), "", 1, "L", false, 0, "")
			drawRect(10, pdf.GetY()+1, 50, 0.8, teal)
			pdf.Ln(6)
		}

		pdf.SetFont("Helvetica", "", 8)
		setColor(white)
		pdf.SetX(10)
		pdf.MultiCell(190, 4, tr("The following table summarizes all findings with their security framework mappings (CWE, OWASP Top 10 2021). Detailed write-ups follow in the Vulnerability Details section."), "", "L", false)
		pdf.Ln(4)

		// Table header
		thY := pdf.GetY()
		drawRect(10, thY, 190, 8, sectionBg)
		pdf.SetFont("Helvetica", "B", 7)
		setColor(coral)
		pdf.SetXY(12, thY+1)
		pdf.CellFormat(10, 6, "ID", "", 0, "L", false, 0, "")
		pdf.CellFormat(68, 6, tr("FINDING"), "", 0, "L", false, 0, "")
		pdf.CellFormat(20, 6, tr("SEVERITY"), "", 0, "C", false, 0, "")
		pdf.CellFormat(14, 6, "CVSS", "", 0, "C", false, 0, "")
		pdf.CellFormat(38, 6, "CVE", "", 0, "L", false, 0, "")
		pdf.CellFormat(18, 6, "CWE", "", 0, "L", false, 0, "")
		pdf.CellFormat(20, 6, "OWASP", "", 0, "L", false, 0, "")
		pdf.Ln(8)

		// Table rows
		for i, v := range scan.Vulns {
			if pdf.GetY() > 268 {
				pdf.AddPage()
				drawRect(0, 0, 210, 297, darkBg)
				drawRect(0, 0, 210, 1.5, coral)
				pdf.SetY(15)
			}

			mappings := allMappings[i]
			rowY := pdf.GetY()
			rowBg := darkBg
			if i%2 == 0 {
				rowBg = sectionBg
			}
			drawRect(10, rowY, 190, 7, rowBg)

			// Severity accent
			sc := sevColor(v.Severity)
			drawRect(10, rowY, 2, 7, sc)

			pdf.SetXY(12, rowY)
			pdf.SetFont("Helvetica", "B", 7)
			setColor(gray)
			pdf.CellFormat(10, 7, fmt.Sprintf("F-%02d", i+1), "", 0, "L", false, 0, "")

			pdf.SetFont("Helvetica", "", 7)
			setColor(white)
			titleStr := v.Title
			if titleRunes := []rune(titleStr); len(titleRunes) > 40 {
				titleStr = string(titleRunes[:37]) + "..."
			}
			pdf.CellFormat(68, 7, fitCell(titleStr, 68), "", 0, "L", false, 0, "")

			pdf.SetFont("Helvetica", "B", 7)
			pdf.SetTextColor(sc[0], sc[1], sc[2])
			pdf.CellFormat(20, 7, strings.ToUpper(v.Severity), "", 0, "C", false, 0, "")

			setColor(white)
			pdf.SetFont("Helvetica", "", 7)
			cvssStr := "—"
			if v.CVSS > 0 {
				cvssStr = fmt.Sprintf("%.1f", v.CVSS)
			}
			pdf.CellFormat(14, 7, cvssStr, "", 0, "C", false, 0, "")

			setColor(gray)
			cveStr := v.CVE
			if len(cveStr) > 22 {
				cveStr = cveStr[:19] + "..."
			}
			if cveStr == "" {
				cveStr = "—"
			}
			pdf.CellFormat(38, 7, fitCell(cveStr, 38), "", 0, "L", false, 0, "")

			setColor(teal)
			cweStr := mappings.CWEID
			if cweStr == "" {
				cweStr = "—"
			}
			pdf.CellFormat(18, 7, fitCell(cweStr, 18), "", 0, "L", false, 0, "")

			owaspStr := mappings.OWASP
			if owaspStr == "" {
				owaspStr = "—"
			}
			pdf.CellFormat(20, 7, fitCell(owaspStr, 20), "", 1, "L", false, 0, "")
		}

		// ─── VULNERABILITY DETAILS ─────────────────────────────
		pdf.AddPage()
		drawRect(0, 0, 210, 297, darkBg)
		drawRect(0, 0, 210, 1.5, coral)

		pdf.SetY(15)
		pdf.SetFont("Helvetica", "B", 22)
		setColor(coral)
		pdf.CellFormat(190, 12, tr("Vulnerability Details"), "", 1, "L", false, 0, "")
		drawRect(10, pdf.GetY()+2, 50, 0.8, coral)
		pdf.Ln(8)

		for idx, v := range scan.Vulns {
			sc := sevColor(v.Severity)

			// Check if we need a new page (leave 80mm minimum)
			if pdf.GetY() > 220 {
				pdf.AddPage()
				drawRect(0, 0, 210, 297, darkBg)
				drawRect(0, 0, 210, 1.5, coral)
				pdf.SetY(15)
			}

			// Vuln header bar
			headerY := pdf.GetY()
			drawRect(10, headerY, 190, 10, sectionBg)
			drawRect(10, headerY, 3, 10, sc)

			// Truncate title to avoid overlapping with severity badge
			pdf.SetFont("Helvetica", "B", 10)
			maxTitleW := 150.0 // badge starts at x=170, title starts at x=16, leave 4mm gap
			vulnTitle := reporting.FitText(pdf.GetStringWidth, fmt.Sprintf("#%d  %s", idx+1, v.Title), maxTitleW)

			pdf.SetXY(16, headerY+1)
			setColor(white)
			pdf.CellFormat(maxTitleW, 8, vulnTitle, "", 0, "L", false, 0, "")

			// Severity badge
			pdf.SetXY(170, headerY+2)
			pdf.SetFont("Helvetica", "B", 8)
			drawRect(170, headerY+2, 28, 6, sc)
			pdf.SetTextColor(255, 255, 255)
			pdf.CellFormat(28, 6, strings.ToUpper(v.Severity), "", 0, "C", false, 0, "")

			pdf.SetY(headerY + 12)

			// Verification badge — only label a finding "Verified" when it was
			// independently confirmed. Otherwise mark it for manual review so an
			// inconclusive finding is never presented as validated.
			if v.VerificationMethod != "" {
				pdf.SetFont("Helvetica", "I", 7)
				pdf.SetX(14)
				if v.Verified {
					setColor(teal)
					pdf.CellFormat(0, 5, fmt.Sprintf(tr("Verified via: %s"), strings.ToUpper(v.VerificationMethod)), "", 1, "L", false, 0, "")
				} else {
					setColor(amber)
					pdf.CellFormat(0, 5, fmt.Sprintf(tr("UNVERIFIED — manual review required (reported via %s)"), strings.ToUpper(v.VerificationMethod)), "", 1, "L", false, 0, "")
				}
			}

			// Vuln meta — row 1: CVSS + CVSS vector
			if v.CVSS > 0 {
				metaY := pdf.GetY()
				pdf.SetFont("Helvetica", "", 8)
				setColor(gray)
				pdf.SetXY(14, metaY)
				pdf.CellFormat(15, 5, tr("CVSS:"), "", 0, "L", false, 0, "")
				setColor(sc)
				pdf.SetFont("Helvetica", "B", 8)
				pdf.CellFormat(15, 5, fmt.Sprintf("%.1f", v.CVSS), "", 0, "L", false, 0, "")
				if v.CVSSVector != "" {
					setColor(gray)
					pdf.SetFont("Helvetica", "", 7)
					pdf.CellFormat(0, 5, v.CVSSVector, "", 0, "L", false, 0, "")
				}
				pdf.Ln(6)
			}

			// Vuln meta — row 2: CVE + Method
			hasCVEOrMethod := v.CVE != "" || v.Method != ""
			if hasCVEOrMethod {
				meta2Y := pdf.GetY()
				pdf.SetXY(14, meta2Y)
				if v.CVE != "" {
					setColor(gray)
					pdf.SetFont("Helvetica", "", 8)
					pdf.CellFormat(12, 5, tr("CVE:"), "", 0, "L", false, 0, "")
					setColor(white)
					cveText := reporting.DisplayText(v.CVE, "", 80)
					pdf.CellFormat(90, 5, cveText, "", 0, "L", false, 0, "")
				}
				if v.Method != "" {
					setColor(gray)
					pdf.SetFont("Helvetica", "", 8)
					pdf.CellFormat(18, 5, tr("Method:"), "", 0, "L", false, 0, "")
					setColor(white)
					pdf.CellFormat(20, 5, v.Method, "", 0, "L", false, 0, "")
				}
				pdf.Ln(6)
			}

			// Vuln meta — row 3: CWE + OWASP badges
			vulnMappings := allMappings[idx]
			hasMappings := vulnMappings.CWEID != "" || vulnMappings.OWASP != ""
			if hasMappings {
				meta3Y := pdf.GetY()
				pdf.SetXY(14, meta3Y)
				if vulnMappings.CWEID != "" {
					// CWE badge
					badgeW := pdf.GetStringWidth(vulnMappings.CWEID) + 6
					pdf.SetFont("Helvetica", "B", 7)
					drawRect(pdf.GetX(), meta3Y, badgeW, 5.5, palette.Muted)
					setColor(teal)
					pdf.CellFormat(badgeW, 5.5, vulnMappings.CWEID, "", 0, "C", false, 0, "")
					pdf.SetX(pdf.GetX() + 2)
					if vulnMappings.CWEName != "" {
						pdf.SetFont("Helvetica", "", 7)
						setColor(gray)
						nameStr := vulnMappings.CWEName
						if nameRunes := []rune(nameStr); len(nameRunes) > 45 {
							nameStr = string(nameRunes[:42]) + "..."
						}
						pdf.CellFormat(0, 5.5, nameStr, "", 0, "L", false, 0, "")
					}
				}
				pdf.Ln(7)
				if vulnMappings.OWASP != "" {
					pdf.SetXY(14, pdf.GetY())
					owaspLabel := vulnMappings.OWASP
					if vulnMappings.OWASPName != "" {
						owaspLabel = vulnMappings.OWASP + " — " + vulnMappings.OWASPName
					}
					badgeW := pdf.GetStringWidth(owaspLabel) + 6
					pdf.SetFont("Helvetica", "B", 7)
					drawRect(pdf.GetX(), pdf.GetY(), badgeW, 5.5, palette.Muted)
					setColor(coral)
					pdf.CellFormat(badgeW, 5.5, owaspLabel, "", 0, "C", false, 0, "")
					pdf.Ln(7)
				}
			}
			pdf.Ln(1)

			// Sections - only add if content exists
			type section struct {
				label   string
				content string
			}

			sections := []section{}
			if v.Endpoint != "" {
				sections = append(sections, section{"ENDPOINT", v.Endpoint})
			}
			if v.Description != "" {
				sections = append(sections, section{"DESCRIPTION", v.Description})
			}
			if v.Impact != "" {
				sections = append(sections, section{"IMPACT", v.Impact})
			}
			if v.TechnicalAnalysis != "" {
				sections = append(sections, section{"TECHNICAL ANALYSIS", v.TechnicalAnalysis})
			}
			if v.PoCDescription != "" {
				sections = append(sections, section{"PROOF OF CONCEPT", v.PoCDescription})
			}
			if v.PoCScript != "" {
				sections = append(sections, section{"POC SCRIPT", v.PoCScript})
			}
			if proof := reporting.EvidenceText(v.ExploitationProof); proof != "" {
				sections = append(sections, section{"EXPLOITATION PROOF", proof})
			}
			if v.Remediation != "" {
				sections = append(sections, section{"REMEDIATION", v.Remediation})
			}
			if v.Fix != "" {
				sections = append(sections, section{"SUGGESTED FIX", v.Fix})
			}

			for _, sec := range sections {
				if pdf.GetY() > 250 {
					pdf.AddPage()
					drawRect(0, 0, 210, 297, darkBg)
					drawRect(0, 0, 210, 1.5, coral)
					pdf.SetY(15)
				}

				// Section header with dark background for contrast
				secY := pdf.GetY()
				drawRect(10, secY, 190, 8, sectionBg)

				pdf.SetXY(14, secY+1)
				pdf.SetFont("Helvetica", "B", 8)
				setColor(coral)
				pdf.CellFormat(0, 6, sec.label, "", 0, "L", false, 0, "")

				pdf.SetY(secY + 9)

				// Content
				pdf.SetFont("Helvetica", "", 9)
				if sec.label == "POC SCRIPT" || sec.label == "ENDPOINT" || sec.label == "EXPLOITATION PROOF" {
					// Code-style content with dynamic height
					codeY := pdf.GetY()
					pdf.SetFont("Courier", "", 7)
					content, cols := sec.content, 96
					if pdf.cjkFamily != "" { // characters differ in width, so count lines after wrapping
						content, cols = strings.Join(pdf.wrap(content, 175), "\n"), math.MaxInt
					}
					content = reporting.PrepareCodeBlock(content, 34, cols)
					// Calculate dynamic height based on content
					lines := strings.Count(content, "\n") + 1
					blockHeight := float64(lines)*4 + 6 // 4mm per line + padding
					if blockHeight < 15 {
						blockHeight = 15
					}
					if blockHeight > 150 {
						blockHeight = 150 // Cap to prevent page overflow
					}
					// Check if we need a new page for this code block
					if codeY+blockHeight > 270 {
						pdf.AddPage()
						drawRect(0, 0, 210, 297, darkBg)
						drawRect(0, 0, 210, 1.5, coral)
						pdf.SetY(15)
						codeY = pdf.GetY()
					}
					drawRect(14, codeY, 182, blockHeight, codeBg)
					pdf.SetXY(17, codeY+3)
					pdf.SetFont("Courier", "", 7)
					if sec.label == "EXPLOITATION PROOF" {
						setColor([3]int{255, 200, 100}) // Gold/amber for exploitation proof
					} else {
						setColor(cyan)
					}
					pdf.MultiCell(175, 4, content, "", "L", false)
				} else {
					reporting.LayoutProse(pdf, sec.content, 182, 9).Draw(pdf, 14, 5, white, cyan)
				}
				pdf.Ln(4)
			}

			// Separator between vulns
			pdf.Ln(4)
			if idx < len(scan.Vulns)-1 {
				drawRect(30, pdf.GetY(), 150, 0.3, sectionBg)
				pdf.Ln(6)
			}
		}
	}

	// ─── TESTED ENDPOINTS ─────────────────────────────────
	// Only add if there are endpoints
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
								u := reporting.ExtractURL(word)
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

	if len(endpoints) > 0 {
		pdf.AddPage()
		drawRect(0, 0, 210, 297, darkBg)
		drawRect(0, 0, 210, 1.5, coral)

		pdf.SetY(15)
		pdf.SetFont("Helvetica", "B", 22)
		setColor(coral)
		pdf.CellFormat(190, 12, tr("Tested Endpoints & URLs"), "", 1, "L", false, 0, "")
		drawRect(10, pdf.GetY()+2, 50, 0.8, coral)
		pdf.Ln(8)

		pdf.SetFont("Helvetica", "", 9)
		setColor(white)
		// Show first 30 endpoints
		displayEndpoints := endpoints
		if len(displayEndpoints) > 30 {
			displayEndpoints = displayEndpoints[:30]
		}
		for _, ep := range displayEndpoints {
			if pdf.GetY() > 265 {
				pdf.AddPage()
				drawRect(0, 0, 210, 297, darkBg)
				drawRect(0, 0, 210, 1.5, coral)
				pdf.SetY(15)
			}
			pdf.SetFont("Courier", "", 8)
			setColor(cyan)
			for _, line := range reporting.WrapText(pdf.GetStringWidth, "- "+ep, 190-2*pdf.GetCellMargin(), reporting.MaxItemLines) {
				pdf.CellFormat(190, 5, line, "", 1, "L", false, 0, "")
			}
		}
		if len(endpoints) > 30 {
			pdf.Ln(2)
			pdf.SetFont("Helvetica", "", 9)
			setColor(gray)
			pdf.CellFormat(190, 5, fmt.Sprintf("... and %d more endpoints", len(endpoints)-30), "", 1, "L", false, 0, "")
		}
	}

	// ─── DISCLAIMER ──────────────────────────────────────
	pdf.AddPage()
	drawRect(0, 0, 210, 297, darkBg)
	drawRect(0, 0, 210, 1.5, coral)

	pdf.SetY(15)
	pdf.SetFont("Helvetica", "B", 22)
	setColor(red)
	pdf.CellFormat(190, 12, tr("Disclaimer"), "", 1, "L", false, 0, "")
	drawRect(10, pdf.GetY()+2, 50, 0.8, teal)
	pdf.Ln(10)

	pdf.SetFont("Helvetica", "", 10)
	setColor(white)
	pdf.MultiCell(182, 5, tr(reportDisclaimerEN), "", "L", false)

	// ─── REFERENCE INDEX APPENDIX ──────────────────────────
	if len(scan.Vulns) > 0 {
		pdf.AddPage()
		drawRect(0, 0, 210, 297, darkBg)
		drawRect(0, 0, 210, 1.5, teal)

		pdf.SetY(15)
		pdf.SetFont("Helvetica", "B", 22)
		setColor(teal)
		pdf.CellFormat(190, 12, tr("Reference Index"), "", 1, "L", false, 0, "")
		drawRect(10, pdf.GetY()+2, 50, 0.8, teal)
		pdf.Ln(8)

		pdf.SetFont("Helvetica", "", 8)
		setColor(white)
		pdf.SetX(10)
		pdf.MultiCell(190, 4, tr("The mappings below are inferred from each finding's vulnerability class and are provided as a consolidated index for traceability and compliance reporting."), "", "L", false)
		pdf.Ln(5)

		// ── CWE Reference Table ──
		pdf.SetFont("Helvetica", "B", 13)
		setColor(teal)
		pdf.CellFormat(190, 8, tr("CWE Reference Table"), "", 1, "L", false, 0, "")
		pdf.Ln(2)

		// Table header
		cweThY := pdf.GetY()
		drawRect(10, cweThY, 190, 8, sectionBg)
		pdf.SetFont("Helvetica", "B", 7)
		setColor(teal)
		pdf.SetXY(12, cweThY+1)
		pdf.CellFormat(15, 6, tr("FINDING"), "", 0, "L", false, 0, "")
		pdf.CellFormat(22, 6, "CWE", "", 0, "L", false, 0, "")
		pdf.CellFormat(80, 6, tr("CWE NAME"), "", 0, "L", false, 0, "")
		pdf.CellFormat(63, 6, tr("FINDING TITLE"), "", 0, "L", false, 0, "")
		pdf.Ln(8)

		for i, v := range scan.Vulns {
			if pdf.GetY() > 268 {
				pdf.AddPage()
				drawRect(0, 0, 210, 297, darkBg)
				drawRect(0, 0, 210, 1.5, teal)
				pdf.SetY(15)
			}
			mappings := allMappings[i]
			rowY := pdf.GetY()
			rowBg := darkBg
			if i%2 == 0 {
				rowBg = sectionBg
			}
			drawRect(10, rowY, 190, 7, rowBg)

			pdf.SetXY(12, rowY)
			pdf.SetFont("Helvetica", "B", 7)
			setColor(gray)
			pdf.CellFormat(15, 7, fmt.Sprintf("F-%02d", i+1), "", 0, "L", false, 0, "")

			setColor(teal)
			cweStr := mappings.CWEID
			if cweStr == "" {
				cweStr = "—"
			}
			pdf.CellFormat(22, 7, fitCell(cweStr, 22), "", 0, "L", false, 0, "")

			setColor(white)
			pdf.SetFont("Helvetica", "", 7)
			cweName := mappings.CWEName
			if cweName == "" {
				cweName = "—"
			}
			if cweRunes := []rune(cweName); len(cweRunes) > 48 {
				cweName = string(cweRunes[:45]) + "..."
			}
			pdf.CellFormat(80, 7, fitCell(cweName, 80), "", 0, "L", false, 0, "")

			setColor(gray)
			titleStr := v.Title
			if titleRunes := []rune(titleStr); len(titleRunes) > 38 {
				titleStr = string(titleRunes[:35]) + "..."
			}
			pdf.CellFormat(63, 7, fitCell(titleStr, 63), "", 1, "L", false, 0, "")
		}

		pdf.Ln(8)

		// ── OWASP Top 10 Coverage Matrix ──
		if pdf.GetY() > 200 {
			pdf.AddPage()
			drawRect(0, 0, 210, 297, darkBg)
			drawRect(0, 0, 210, 1.5, teal)
			pdf.SetY(15)
		}

		pdf.SetFont("Helvetica", "B", 13)
		setColor(teal)
		pdf.CellFormat(190, 8, tr("OWASP Top 10 (2021) Coverage"), "", 1, "L", false, 0, "")
		pdf.Ln(2)

		// owaspCounts was pre-computed above

		// Table header
		owThY := pdf.GetY()
		drawRect(10, owThY, 190, 8, sectionBg)
		pdf.SetFont("Helvetica", "B", 7)
		setColor(teal)
		pdf.SetXY(12, owThY+1)
		pdf.CellFormat(16, 6, "ID", "", 0, "L", false, 0, "")
		pdf.CellFormat(120, 6, tr("OWASP CATEGORY"), "", 0, "L", false, 0, "")
		pdf.CellFormat(20, 6, tr("FINDINGS"), "", 0, "C", false, 0, "")
		pdf.CellFormat(24, 6, tr("STATUS"), "", 0, "C", false, 0, "")
		pdf.Ln(8)

		for i, cat := range reporting.OWASPCategories {
			rowY := pdf.GetY()
			rowBg := darkBg
			if i%2 == 0 {
				rowBg = sectionBg
			}
			drawRect(10, rowY, 190, 7, rowBg)

			count := owaspCounts[cat.ID]
			hasFindings := count > 0

			// Status accent
			if hasFindings {
				drawRect(10, rowY, 2, 7, red)
			} else {
				drawRect(10, rowY, 2, 7, teal)
			}

			pdf.SetXY(12, rowY)
			pdf.SetFont("Helvetica", "B", 7)
			if hasFindings {
				setColor(coral)
			} else {
				setColor(gray)
			}
			pdf.CellFormat(16, 7, cat.ID, "", 0, "L", false, 0, "")

			pdf.SetFont("Helvetica", "", 7)
			if hasFindings {
				setColor(white)
			} else {
				setColor(gray)
			}
			pdf.CellFormat(120, 7, cat.Name, "", 0, "L", false, 0, "")

			pdf.SetFont("Helvetica", "B", 7)
			if hasFindings {
				setColor(red)
				pdf.CellFormat(20, 7, fmt.Sprintf("%d", count), "", 0, "C", false, 0, "")
				pdf.SetFont("Helvetica", "B", 6)
				drawRect(166, rowY+1, 22, 5, red)
				pdf.SetTextColor(255, 255, 255)
				pdf.SetXY(166, rowY+1)
				pdf.CellFormat(22, 5, tr("FOUND"), "", 0, "C", false, 0, "")
			} else {
				setColor(gray)
				pdf.CellFormat(20, 7, "0", "", 0, "C", false, 0, "")
				pdf.SetFont("Helvetica", "", 6)
				setColor(teal)
				pdf.SetXY(166, rowY+1)
				pdf.CellFormat(22, 5, "CLEAR", "", 0, "C", false, 0, "")
			}
			pdf.Ln(7)
		}

		// ── PTES Phase Mapping ──
		if len(ptesCounts) > 0 {
			pdf.Ln(8)
			if pdf.GetY() > 230 {
				pdf.AddPage()
				drawRect(0, 0, 210, 297, darkBg)
				drawRect(0, 0, 210, 1.5, teal)
				pdf.SetY(15)
			}

			pdf.SetFont("Helvetica", "B", 13)
			setColor(teal)
			pdf.CellFormat(190, 8, tr("PTES Phase Mapping"), "", 1, "L", false, 0, "")
			pdf.Ln(2)

			ptesPhases := []string{
				"Intelligence Gathering",
				"Vulnerability Analysis",
				"Exploitation",
				"Post-Exploitation",
				"Reporting",
			}

			// Table header
			ptThY := pdf.GetY()
			drawRect(10, ptThY, 190, 8, sectionBg)
			pdf.SetFont("Helvetica", "B", 7)
			setColor(teal)
			pdf.SetXY(12, ptThY+1)
			pdf.CellFormat(100, 6, tr("PTES PHASE"), "", 0, "L", false, 0, "")
			pdf.CellFormat(30, 6, tr("FINDINGS"), "", 0, "C", false, 0, "")
			pdf.CellFormat(50, 6, tr("STATUS"), "", 0, "C", false, 0, "")
			pdf.Ln(8)

			for j, phase := range ptesPhases {
				rowY := pdf.GetY()
				rowBg := darkBg
				if j%2 == 0 {
					rowBg = sectionBg
				}
				drawRect(10, rowY, 190, 7, rowBg)

				count := ptesCounts[phase]
				hasFindings := count > 0

				if hasFindings {
					drawRect(10, rowY, 2, 7, coral)
				} else {
					drawRect(10, rowY, 2, 7, gray)
				}

				pdf.SetXY(12, rowY)
				pdf.SetFont("Helvetica", "", 7)
				if hasFindings {
					setColor(white)
				} else {
					setColor(gray)
				}
				pdf.CellFormat(100, 7, tr(phase), "", 0, "L", false, 0, "")

				pdf.SetFont("Helvetica", "B", 7)
				if hasFindings {
					setColor(coral)
					pdf.CellFormat(30, 7, fmt.Sprintf("%d", count), "", 0, "C", false, 0, "")
					pdf.SetFont("Helvetica", "B", 6)
					setColor(white)
					pdf.CellFormat(50, 7, tr("TESTED"), "", 0, "C", false, 0, "")
				} else {
					setColor(gray)
					pdf.CellFormat(30, 7, "0", "", 0, "C", false, 0, "")
					pdf.SetFont("Helvetica", "", 6)
					pdf.CellFormat(50, 7, "—", "", 0, "C", false, 0, "")
				}
				pdf.Ln(7)
			}
		}
	}

	// Save PDF — use currentScanDir which is the actual scan directory
	reportID := scan.ID
	if strings.TrimSpace(reportID) == "" && s.currentScanDir != "" {
		reportID = filepath.Base(s.currentScanDir)
	}
	if strings.TrimSpace(reportID) == "" {
		reportID = "scan"
	}
	filename := fmt.Sprintf("xalgorix_report_%s.pdf", reportID)
	// Try saving to the scan directory first, fall back to dataDir
	outPath := filepath.Join(s.currentScanDir, filename)
	if s.currentScanDir == "" {
		outPath = filepath.Join(s.dataDir, filename)
	}
	err := pdf.OutputFileAndClose(outPath)
	if err != nil {
		return "", fmt.Errorf("failed to generate PDF: %w", err)
	}

	return outPath, nil
}
