package reporting

import (
	"fmt"
	"strings"

	"github.com/go-pdf/fpdf"
)

// Page geometry in millimeters.
const (
	pageW   = 210.0
	marginX = 10.0
	cardW   = 190.0 // marginX .. 200
	textX   = 16.0  // inside-card text inset
	textW   = 178.0
	footY   = 273.0 // last usable Y before the footer band
)

// Colors of the report, by the role they play in it.
var (
	theme     = ThemePalette()
	darkBg    = theme.BG
	accent    = theme.Accent
	white     = theme.FG
	gray      = theme.Subtle
	softWhite = [3]int{214, 214, 214} // list items and code inside prose
	red       = theme.Critical
	orange    = theme.High
	amber     = theme.Medium
	greenLow  = theme.Low
	sectionBg = theme.Card
	mutedBg   = theme.Muted
	codeBg    = theme.Code
	border    = theme.Border
)

// canvas is an A4 document with the report's own drawing primitives.
type canvas struct {
	*fpdf.Fpdf
	labels map[string]string // translations of the labels; nil in English
}

// newCanvas starts a document whose every page gets the report's background
// and, from page 2 on, its footer.
func newCanvas() *canvas {
	pdf := &canvas{Fpdf: fpdf.New("P", "mm", "A4", "")}
	pdf.SetAutoPageBreak(true, 22)
	// fpdf can create pages implicitly when MultiCell content crosses a page
	// boundary. Paint every implicit page before content lands on it.
	pdf.SetHeaderFunc(pdf.paintPage)
	pdf.SetFooterFunc(pdf.footer)
	return pdf
}

func (pdf *canvas) setColor(c [3]int) {
	pdf.SetTextColor(c[0], c[1], c[2])
}

func (pdf *canvas) drawRect(x, y, w, h float64, c [3]int) {
	pdf.SetFillColor(c[0], c[1], c[2])
	pdf.Rect(x, y, w, h, "F")
}

func (pdf *canvas) hairline(x1, y, x2 float64, c [3]int) {
	pdf.SetDrawColor(c[0], c[1], c[2])
	pdf.SetLineWidth(0.15)
	pdf.Line(x1, y, x2, y)
}

func (pdf *canvas) vline(x, y1, y2 float64, c [3]int) {
	pdf.SetDrawColor(c[0], c[1], c[2])
	pdf.SetLineWidth(0.15)
	pdf.Line(x, y1, x, y2)
}

// card draws a filled, hairline-bordered, rounded-corner container —
// the single recurring container shape the whole report is built
// from (stat tiles, tables, per-finding panels, recon groups).
func (pdf *canvas) card(x, y, w, h float64, strokeColor [3]int) {
	pdf.SetFillColor(sectionBg[0], sectionBg[1], sectionBg[2])
	pdf.SetDrawColor(strokeColor[0], strokeColor[1], strokeColor[2])
	pdf.SetLineWidth(0.25)
	pdf.RoundedRect(x, y, w, h, 2.6, "1234", "FD")
}

// icon draws a single glyph, stroke-only, inside a size x size box
// anchored at (x, y). It intentionally covers a small fixed set of
// shapes (line-icon style) rather than embedding an icon font —
// fpdf's core fonts can't do that, and simple vector glyphs read
// fine at report scale.
func (pdf *canvas) icon(kind string, x, y, size float64, color [3]int) {
	cx, cy, r := x+size/2, y+size/2, size/2
	pdf.SetDrawColor(color[0], color[1], color[2])
	pdf.SetFillColor(color[0], color[1], color[2])
	pdf.SetLineWidth(size * 0.09)
	pdf.SetLineCapStyle("round")
	switch kind {
	case "check":
		pdf.Line(cx-r*0.5, cy, cx-r*0.1, cy+r*0.4)
		pdf.Line(cx-r*0.1, cy+r*0.4, cx+r*0.5, cy-r*0.4)
	case "shield":
		pdf.Polygon([]fpdf.PointType{
			{X: cx, Y: cy - r}, {X: cx + r*0.8, Y: cy - r*0.55}, {X: cx + r*0.8, Y: cy + r*0.1},
			{X: cx, Y: cy + r}, {X: cx - r*0.8, Y: cy + r*0.1}, {X: cx - r*0.8, Y: cy - r*0.55},
		}, "D")
	case "exclaim":
		pdf.Line(cx, cy-r*0.6, cx, cy+r*0.1)
		pdf.Circle(cx, cy+r*0.55, size*0.045, "F")
	case "chevronUp":
		pdf.Line(cx-r*0.5, cy+r*0.25, cx, cy-r*0.35)
		pdf.Line(cx, cy-r*0.35, cx+r*0.5, cy+r*0.25)
	case "chevronDown":
		pdf.Line(cx-r*0.5, cy-r*0.25, cx, cy+r*0.35)
		pdf.Line(cx, cy+r*0.35, cx+r*0.5, cy-r*0.25)
	case "dots3":
		for _, p := range [][2]float64{{0, -0.55}, {-0.5, 0.35}, {0.5, 0.35}} {
			pdf.Circle(cx+p[0]*r, cy+p[1]*r, size*0.07, "F")
		}
	case "info":
		pdf.Line(cx, cy-r*0.05, cx, cy+r*0.5)
		pdf.Circle(cx, cy-r*0.35, size*0.045, "F")
	case "target":
		pdf.SetLineWidth(size * 0.07)
		pdf.Circle(cx, cy, r*0.85, "D")
		pdf.Circle(cx, cy, r*0.45, "D")
		pdf.Circle(cx, cy, size*0.06, "F")
	case "calendar", "calendarCheck":
		pdf.SetLineWidth(size * 0.07)
		pdf.RoundedRect(x+size*0.08, y+size*0.2, size*0.84, size*0.72, size*0.1, "1234", "D")
		pdf.Line(x+size*0.08, y+size*0.42, x+size*0.92, y+size*0.42)
		pdf.Line(x+size*0.3, y+size*0.06, x+size*0.3, y+size*0.28)
		pdf.Line(x+size*0.7, y+size*0.06, x+size*0.7, y+size*0.28)
		if kind == "calendarCheck" {
			pdf.Line(cx-r*0.28, cy+r*0.15, cx-r*0.05, cy+r*0.4)
			pdf.Line(cx-r*0.05, cy+r*0.4, cx+r*0.35, cy-r*0.15)
		}
	case "globe":
		pdf.SetLineWidth(size * 0.07)
		pdf.Circle(cx, cy, r*0.85, "D")
		pdf.Line(x+size*0.06, cy, x+size*0.94, cy)
		pdf.Ellipse(cx, cy, r*0.36, r*0.85, 0, "D")
	case "link":
		pdf.SetLineWidth(size * 0.08)
		pdf.Circle(cx-r*0.32, cy, r*0.5, "D")
		pdf.Circle(cx+r*0.32, cy, r*0.5, "D")
	case "clock":
		pdf.SetLineWidth(size * 0.07)
		pdf.Circle(cx, cy, r*0.85, "D")
		pdf.Line(cx, cy, cx, cy-r*0.5)
		pdf.Line(cx, cy, cx+r*0.35, cy+r*0.05)
	case "refresh":
		pdf.SetLineWidth(size * 0.08)
		pdf.Arc(cx, cy, r*0.75, r*0.75, 0, 40, 320, "D")
		pdf.Polygon([]fpdf.PointType{
			{X: cx + r*0.75*0.766, Y: cy - r*0.75*0.643},
			{X: cx + r*0.75*0.98, Y: cy - r*0.75*0.45},
			{X: cx + r*0.4, Y: cy - r*0.75*0.75},
		}, "F")
	case "terminal":
		pdf.SetLineWidth(size * 0.07)
		pdf.RoundedRect(x+size*0.05, y+size*0.12, size*0.9, size*0.76, size*0.1, "1234", "D")
		pdf.Line(x+size*0.22, y+size*0.34, x+size*0.4, y+size*0.5)
		pdf.Line(x+size*0.22, y+size*0.66, x+size*0.4, y+size*0.5)
		pdf.Line(x+size*0.48, y+size*0.66, x+size*0.68, y+size*0.66)
	case "database":
		pdf.SetLineWidth(size * 0.07)
		pdf.Ellipse(cx, cy-r*0.5, r*0.75, r*0.22, 0, "D")
		pdf.Line(cx-r*0.75, cy-r*0.5, cx-r*0.75, cy+r*0.5)
		pdf.Line(cx+r*0.75, cy-r*0.5, cx+r*0.75, cy+r*0.5)
		pdf.Ellipse(cx, cy+r*0.5, r*0.75, r*0.22, 0, "D")
	case "copy":
		pdf.SetLineWidth(size * 0.08)
		pdf.RoundedRect(x+size*0.08, y+size*0.28, size*0.58, size*0.58, size*0.08, "1234", "D")
		pdf.RoundedRect(x+size*0.34, y+size*0.08, size*0.58, size*0.58, size*0.08, "1234", "D")
	case "scanCorners":
		pdf.SetLineWidth(size * 0.09)
		l := size * 0.28
		for _, cnr := range [][4]float64{
			{x, y, l, 0}, {x, y, 0, l},
			{x + size, y, -l, 0}, {x + size, y, 0, l},
			{x, y + size, l, 0}, {x, y + size, 0, -l},
			{x + size, y + size, -l, 0}, {x + size, y + size, 0, -l},
		} {
			pdf.Line(cnr[0], cnr[1], cnr[0]+cnr[2], cnr[1]+cnr[3])
		}
	case "doc":
		pdf.SetLineWidth(size * 0.07)
		pdf.RoundedRect(x+size*0.18, y+size*0.06, size*0.64, size*0.88, size*0.08, "1234", "D")
		for _, off := range []float64{0.34, 0.52, 0.7} {
			pdf.Line(x+size*0.3, y+size*off, x+size*0.7, y+size*off)
		}
	case "chip":
		pdf.SetLineWidth(size * 0.07)
		pdf.RoundedRect(x+size*0.24, y+size*0.24, size*0.52, size*0.52, size*0.06, "1234", "D")
		for _, off := range []float64{0.36, 0.64} {
			pdf.Line(x+size*off, y+size*0.24, x+size*off, y+size*0.1)
			pdf.Line(x+size*off, y+size*0.76, x+size*off, y+size*0.9)
			pdf.Line(x+size*0.24, y+size*off, x+size*0.1, y+size*off)
			pdf.Line(x+size*0.76, y+size*off, x+size*0.9, y+size*off)
		}
	case "search":
		pdf.SetLineWidth(size * 0.08)
		pdf.Circle(cx-r*0.15, cy-r*0.15, r*0.5, "D")
		pdf.Line(cx+r*0.22, cy+r*0.22, cx+r*0.62, cy+r*0.62)
	}
	pdf.SetLineCapStyle("butt")
	pdf.SetLineWidth(0.2)
}

// iconCircled draws a thin outline circle of radius r centered at
// (cx, cy) with the glyph kind inset inside it — the "badge" icon
// treatment used for stat tiles and card headers.
func (pdf *canvas) iconCircled(kind string, cx, cy, r float64, ringColor, glyphColor [3]int) {
	pdf.SetDrawColor(ringColor[0], ringColor[1], ringColor[2])
	pdf.SetLineWidth(0.28)
	pdf.Circle(cx, cy, r, "D")
	inset := r * 1.05
	pdf.icon(kind, cx-inset/2, cy-inset/2, inset, glyphColor)
}

// texture paints a faint, fixed (non-random, so the render stays
// deterministic across runs) decoration on top of the flat canvas: a
// radar-like ring cluster anchored in the top-right corner and a
// sparse scatter of dots, both at very low alpha in the accent
// color. It is intentionally subtle — the brief was to declutter the
// report, not to reintroduce visual noise — but a perfectly flat
// black page reads as unfinished next to the product's own
// marketing surfaces, which all carry this texture.
func (pdf *canvas) texture() {
	pdf.SetAlpha(0.05, "Normal")
	pdf.SetDrawColor(accent[0], accent[1], accent[2])
	pdf.SetLineWidth(0.3)
	for _, rr := range []float64{16, 28, 40, 52, 64} {
		pdf.Circle(pageW-4, 36, rr, "D")
	}
	pdf.SetAlpha(0.16, "Normal")
	pdf.SetFillColor(accent[0], accent[1], accent[2])
	for _, d := range [][2]float64{
		{182, 10}, {194, 48}, {160, 86}, {203, 110}, {172, 140},
		{14, 268}, {40, 288}, {6, 230}, {198, 250}, {150, 20},
		{60, 12}, {120, 8}, {8, 150}, {204, 180},
	} {
		pdf.Circle(d[0], d[1], 0.45, "F")
	}
	pdf.SetAlpha(1, "Normal")
}

// fpdf can create pages implicitly when MultiCell content crosses a page
// boundary. Paint every implicit page before content lands on it.
func (pdf *canvas) paintPage() {
	pdf.drawRect(0, 0, pageW, 297, darkBg)
	pdf.texture()
	pdf.drawRect(0, 0, pageW, 1.4, accent)
}

// footer stamps every page except the cover with a thin rule, brand + tagline
// on the left and the page number on the right. fpdf calls it on every page
// (including ones created by an implicit page break mid-table), so continuation
// pages never go bare.
func (pdf *canvas) footer() {
	if pdf.PageNo() <= 1 {
		return
	}
	pdf.SetY(-16)
	pdf.hairline(marginX, pdf.GetY(), marginX+cardW, border)
	pdf.SetY(-12)
	pdf.SetX(marginX)
	pdf.SetFont("Helvetica", "B", 7.5)
	pdf.setColor(accent)
	pdf.CellFormat(20, 5, "XALGORIX", "", 0, "L", false, 0, "")
	pdf.SetFont("Helvetica", "", 7)
	pdf.setColor(gray)
	pdf.CellFormat(140, 5, pdf.tagline(), "", 0, "L", false, 0, "")
	pdf.SetFont("Helvetica", "B", 8)
	pdf.setColor(accent)
	pdf.CellFormat(cardW-160, 5, fmt.Sprintf("%02d", pdf.PageNo()), "", 0, "R", false, 0, "")
}

// tagline is the text after the brand name at the bottom of a page.
func (pdf *canvas) tagline() string {
	return "  |  " + strings.ToUpper(pdf.tr("Autonomous AI-powered security assessment"))
}

// roomLeft returns the height still free above the footer band.
func (pdf *canvas) roomLeft() float64 {
	return footY - pdf.GetY()
}

func (pdf *canvas) newPage() {
	pdf.AddPage()
	pdf.SetY(15)
}

// breakIfNeeded starts a fresh page when the cursor has crossed
// threshold, so callers don't repeat "AddPage + reset Y" everywhere.
func (pdf *canvas) breakIfNeeded(threshold float64) {
	if pdf.GetY() > threshold {
		pdf.newPage()
	}
}

// pageHeader renders the breadcrumb (page index + section label),
// the big page title with its accent underline, and returns the Y
// the caller's content should start at.
func (pdf *canvas) pageHeader(title, sectionLabel string, accentColor [3]int) {
	pdf.SetXY(marginX, 14)
	pdf.SetFont("Helvetica", "B", 10)
	pdf.setColor(accentColor)
	pdf.CellFormat(90, 5, fmt.Sprintf("%02d", pdf.PageNo()), "", 0, "L", false, 0, "")
	pdf.SetFont("Helvetica", "", 8)
	pdf.setColor(gray)
	pdf.CellFormat(cardW-90, 5, strings.ToUpper(pdf.tr(sectionLabel)), "", 1, "R", false, 0, "")
	pdf.hairline(marginX, pdf.GetY()+1, marginX+cardW, border)
	pdf.SetXY(marginX, 24)
	pdf.SetFont("Helvetica", "B", 20)
	pdf.setColor(white)
	pdf.CellFormat(cardW, 10, pdf.tr(title), "", 1, "L", false, 0, "")
	pdf.drawRect(marginX, pdf.GetY()+1, 26, 0.8, accentColor)
	pdf.Ln(9)
}

// headingWithIcon renders a mid-page heading (e.g. "Risk Assessment")
// with a small circled icon to its left, used to introduce a prose
// block or a card without wrapping the heading itself in a card.
func (pdf *canvas) headingWithIcon(kind, title string, accentColor [3]int, size float64) {
	y := pdf.GetY()
	pdf.iconCircled(kind, marginX+3.2, y+3.6, 3.2, accentColor, accentColor)
	pdf.SetXY(marginX+9, y+0.5)
	pdf.SetFont("Helvetica", "B", size)
	pdf.setColor(white)
	pdf.CellFormat(cardW-9, 7, pdf.tr(title), "", 1, "L", false, 0, "")
	pdf.drawRect(marginX+9, pdf.GetY()+0.5, 18, 0.7, accentColor)
	pdf.Ln(6)
}

// sevColor returns the color of a severity.
func sevColor(sev string) [3]int {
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
		return gray
	}
}

// sevIcon returns the icon of a severity.
func sevIcon(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "exclaim"
	case "high":
		return "chevronUp"
	case "medium":
		return "dots3"
	case "low":
		return "chevronDown"
	default:
		return "info"
	}
}

// tableCol describes one column of a paginatedTable.
type tableCol struct {
	header string
	w      float64
	align  string
}

// paginatedRows draws n fixed-height rows wrapped in one or more
// rounded cards, breaking cleanly across pages when the row count
// would overflow. renderRow draws row idx's content at the given Y —
// callers are responsible only for text/icon placement, not the
// card chrome or the inter-row hairline.
func (pdf *canvas) paginatedRows(rowH float64, n int, strokeColor [3]int, renderRow func(y float64, idx int)) {
	if n == 0 {
		return
	}
	y := pdf.GetY()
	idx := 0
	for idx < n {
		if footY-y < rowH {
			pdf.newPage()
			y = pdf.GetY()
		}
		rows := min(max(int((footY-y)/rowH), 1), n-idx)
		chunkH := float64(rows) * rowH
		pdf.card(marginX, y, cardW, chunkH, strokeColor)
		for r := 0; r < rows; r++ {
			rowY := y + float64(r)*rowH
			if r > 0 {
				pdf.hairline(textX-2, rowY, marginX+cardW-4, border)
			}
			renderRow(rowY, idx)
			idx++
		}
		y += chunkH
		if idx < n {
			pdf.newPage()
			y = pdf.GetY()
		}
	}
	pdf.SetY(y + 8)
}

// paginatedTable is paginatedRows plus a repeating column header bar,
// used for the data tables (Findings Summary, CWE/OWASP/PTES
// reference index) that previously rendered as bare striped tables.
func (pdf *canvas) paginatedTable(accentColor [3]int, cols []tableCol, n int, cellFn func(row, col int) (string, [3]int)) {
	if n == 0 {
		return
	}
	rowH := 8.0
	headerH := 9.0
	drawHeader := func(y float64) {
		pdf.card(marginX, y, cardW, headerH, border)
		cx := textX
		pdf.SetFont("Helvetica", "B", 7.3)
		pdf.setColor(accentColor)
		for _, c := range cols {
			pdf.SetXY(cx, y+2.6)
			pdf.CellFormat(c.w-2, 4, strings.ToUpper(pdf.tr(c.header)), "", 0, c.align, false, 0, "")
			cx += c.w
		}
	}
	y := pdf.GetY()
	drawHeader(y)
	y += headerH + 3
	idx := 0
	for idx < n {
		if footY-y < rowH {
			pdf.newPage()
			y = pdf.GetY()
			drawHeader(y)
			y += headerH + 3
		}
		rows := min(max(int((footY-y)/rowH), 1), n-idx)
		chunkH := float64(rows) * rowH
		pdf.card(marginX, y, cardW, chunkH, border)
		for r := 0; r < rows; r++ {
			rowY := y + float64(r)*rowH
			if r > 0 {
				pdf.hairline(textX-2, rowY, marginX+cardW-4, border)
			}
			cx := textX
			pdf.SetFont("Helvetica", "", 7.3)
			for ci, c := range cols {
				text, color := cellFn(idx, ci)
				if c.align == "L" { // free text; centered columns hold short fixed values
					text = FitText(pdf.GetStringWidth, text, c.w-2-2*pdf.GetCellMargin())
				}
				pdf.setColor(color)
				pdf.SetXY(cx, rowY+1.7)
				pdf.CellFormat(c.w-2, rowH-3, text, "", 0, c.align, false, 0, "")
				cx += c.w
			}
			idx++
		}
		y += chunkH
		if idx < n {
			pdf.newPage()
			y = pdf.GetY()
			drawHeader(y)
			y += headerH + 3
		}
	}
	pdf.SetY(y + 8)
}

// listCard renders one recon-style card: a circled icon + header on
// the left edge, a vertical divider, and a bulleted list on the
// right. cols > 1 lays the items out in a short-word grid (used for
// the technology list) instead of one item per line. Long lists
// split across multiple page-chunk cards (mirrors paginatedRows)
// instead of overflowing past a single card's bottom edge. Items too
// long for one line, such as URLs, wrap; only their first line gets a
// bullet.
func (pdf *canvas) listCard(kind, title string, items []string, cols int, accentColor [3]int) {
	if len(items) == 0 {
		return
	}
	if cols < 1 {
		cols = 1
	}
	lineH := 5.6
	headerH := 11.0
	colW := (cardW - 40) / float64(cols)

	type listLine struct {
		text   string
		bullet bool
	}
	var lines []listLine
	pdf.SetFont("Helvetica", "", 8)
	itemW := colW - 6 - 2*pdf.GetCellMargin()
	for _, item := range items {
		wrapped := []string{item}
		if cols == 1 { // the grid holds short names, one per cell
			wrapped = WrapText(pdf.GetStringWidth, item, itemW, MaxItemLines)
		}
		for i, text := range wrapped {
			lines = append(lines, listLine{text, i == 0})
		}
	}
	totalRows := (len(lines) + cols - 1) / cols

	row := 0
	first := true
	for row < totalRows {
		topPad := 6.0
		if first {
			topPad = headerH
		}
		if pdf.roomLeft() < topPad+lineH+6 {
			pdf.newPage()
		}
		y := pdf.GetY()
		avail := footY - y - topPad - 6
		rows := min(max(int(avail/lineH), 1), totalRows-row)
		// Do not split a wrapped item across two cards.
		for rows > 1 && row+rows < totalRows && !lines[(row+rows)*cols].bullet {
			rows--
		}
		bodyH := float64(rows)*lineH + 6
		total := topPad + bodyH
		pdf.card(marginX, y, cardW, total, border)
		pdf.vline(marginX+24, y+4, y+total-4, border)
		if first {
			pdf.iconCircled(kind, marginX+13, y+total/2, 7, accentColor, accentColor)
			pdf.SetXY(marginX+30, y+7)
			pdf.SetFont("Helvetica", "B", 9)
			pdf.setColor(white)
			pdf.CellFormat(cardW-40, 5, strings.ToUpper(pdf.tr(title)), "", 1, "L", false, 0, "")
		}
		pdf.SetFont("Helvetica", "", 8)
		for r := 0; r < rows; r++ {
			for c := 0; c < cols; c++ {
				i := (row+r)*cols + c
				if i >= len(lines) {
					break
				}
				ix := marginX + 30 + float64(c)*colW
				iy := y + topPad + float64(r)*lineH
				if lines[i].bullet {
					pdf.drawRect(ix, iy+1.8, 1.3, 1.3, accentColor)
				}
				pdf.setColor(softWhite)
				pdf.SetXY(ix+4, iy)
				pdf.CellFormat(colW-6, lineH, lines[i].text, "", 0, "L", false, 0, "")
			}
		}
		row += rows
		pdf.SetY(y + total)
		first = false
		if row < totalRows {
			pdf.newPage()
		}
	}
	pdf.SetY(pdf.GetY() + 6)
}
