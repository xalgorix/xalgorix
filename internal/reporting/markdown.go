package reporting

import (
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Finding prose is written in Markdown. The PDF renderers draw the parts that
// carry meaning: **bold**, `code`, fenced code blocks and headings. Everything
// else stays exactly as written, because these fields also hold payloads and
// code: __import__('os'), 1/**/UNION/**/SELECT, "# comment" and
// *.example.com must come out unchanged. That is why underscores, single
// asterisks and one-# headings are not treated as Markdown.

// TextPDF is the part of an fpdf document that Prose draws with.
type TextPDF interface {
	SetFont(family, style string, size float64)
	SetTextColor(r, g, b int)
	GetStringWidth(s string) float64
	GetCellMargin() float64
	SetX(x float64)
	CellFormat(w, h float64, txtStr, borderStr string, ln int, alignStr string, fill bool, link int, linkStr string)
	Ln(h float64)
}

type proseStyle uint8

const (
	proseBold proseStyle = 1 << iota
	proseCode
)

type styledRune struct {
	r     rune
	style proseStyle
}

type proseRun struct {
	text  string
	style proseStyle
	width float64
}

type proseLine struct {
	indent float64
	runs   []proseRun
}

// Prose is finding text laid out for one column width.
type Prose struct {
	size  float64
	lines []proseLine
}

// LayoutProse parses Markdown text and wraps it to a column of the given
// width. Like MultiCell, it keeps the line breaks of the text and leaves the
// document's cell margin free on both sides.
func LayoutProse(pdf TextPDF, text string, width, size float64) Prose {
	p := Prose{size: size}
	widths := map[styledRune]float64{}
	measure := func(c styledRune) float64 {
		w, ok := widths[c]
		if !ok {
			p.setFont(pdf, c.style)
			w = pdf.GetStringWidth(string(c.r))
			widths[c] = w
		}
		return w
	}
	avail := width - 2*pdf.GetCellMargin()
	for _, line := range parseProse(text) {
		p.lines = append(p.lines, wrapProse(line, avail, measure)...)
	}
	return p
}

// Height returns the height Draw takes with the given line height.
func (p Prose) Height(lineH float64) float64 {
	return float64(max(len(p.lines), 1)) * lineH
}

// Draw writes the text from the current Y position with its left edge at x.
func (p Prose) Draw(pdf TextPDF, x, lineH float64, textColor, codeColor [3]int) {
	for _, line := range p.lines {
		pdf.SetX(x + line.indent)
		for _, run := range line.runs {
			color := textColor
			if run.style&proseCode != 0 {
				color = codeColor
			}
			p.setFont(pdf, run.style)
			pdf.SetTextColor(color[0], color[1], color[2])
			pdf.CellFormat(run.width, lineH, run.text, "", 0, "L", false, 0, "")
		}
		pdf.Ln(lineH)
	}
}

func (p Prose) setFont(pdf TextPDF, style proseStyle) {
	weight := ""
	if style&proseBold != 0 {
		weight = "B"
	}
	if style&proseCode != 0 {
		// Courier looks larger than Helvetica at the same size.
		pdf.SetFont("Courier", weight, p.size-0.5)
		return
	}
	pdf.SetFont("Helvetica", weight, p.size)
}

// sourceLine is one line of the text after its Markdown is parsed.
type sourceLine struct {
	text     []styledRune
	verbatim bool // from a fenced block: keep every space
}

var (
	proseFenceRe   = regexp.MustCompile("^[ ]*(`{3,})([^`]*)$")
	proseLangRe    = regexp.MustCompile(`^[A-Za-z][\w+#-]*$`)
	proseHeadingRe = regexp.MustCompile(`^ {0,3}#{2,6} +(.*?)(?: +#+)? *$`)
	proseMarkerRe  = regexp.MustCompile(`^ *(?:(?:[-*+]|\d{1,3}[.)]) +)?`)
)

func parseProse(text string) []sourceLine {
	text = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\t", "    ").Replace(text)
	text = PDFText(strings.Trim(text, "\n"))

	var out []sourceLine
	var paragraph []string
	add := func(text string, style proseStyle) {
		var line []styledRune
		for _, c := range parseInline([]rune(text), style) {
			if c.r == '\n' {
				out = append(out, sourceLine{text: line})
				line = nil
				continue
			}
			line = append(line, c)
		}
		out = append(out, sourceLine{text: line})
	}
	addCode := func(text string) {
		line := make([]styledRune, 0, len(text))
		for _, r := range text {
			line = append(line, styledRune{r, proseCode})
		}
		out = append(out, sourceLine{text: line, verbatim: true})
	}
	// A bold or code span may continue on the next line of its paragraph, so
	// inline Markdown is parsed one paragraph at a time.
	endParagraph := func() {
		if len(paragraph) > 0 {
			add(strings.Join(paragraph, "\n"), 0)
			paragraph = nil
		}
	}

	fence := ""
	for _, line := range strings.Split(text, "\n") {
		if fence != "" {
			if closesFence(line, fence) {
				fence = ""
				continue
			}
			addCode(line)
			continue
		}
		if m := proseFenceRe.FindStringSubmatch(line); m != nil {
			endParagraph()
			fence = m[1]
			// The opening line may name the language. Anything else on it, such
			// as the first line of a request, belongs to the code.
			if info := strings.TrimSpace(m[2]); info != "" && !proseLangRe.MatchString(info) {
				addCode(info)
			}
			continue
		}
		if strings.TrimSpace(line) == "" {
			endParagraph()
			out = append(out, sourceLine{})
			continue
		}
		if m := proseHeadingRe.FindStringSubmatch(line); m != nil {
			endParagraph()
			add(m[1], proseBold)
			continue
		}
		if strings.TrimSpace(proseMarkerRe.FindString(line)) != "" {
			endParagraph() // a list item starts its own paragraph
		}
		paragraph = append(paragraph, line)
	}
	endParagraph()
	return out
}

// evidenceLangs are the languages named on the opening line of a fenced block.
// Any other word there may be part of the evidence.
var evidenceLangs = func() map[string]bool {
	langs := map[string]bool{"": true}
	for _, lang := range strings.Fields(`bash c c++ cmd console cpp cs csharp css csv diff go golang
		graphql html http https ini java javascript js json jsx log markdown md perl php plain plaintext
		powershell ps1 py python python3 rb ruby rust sh shell sql text toml ts tsx txt typescript xml
		yaml yml zsh`) {
		langs[lang] = true
	}
	return langs
}()

// evidenceLabelRe matches a line that starts with bold text.
var evidenceLabelRe = regexp.MustCompile(`^( *(?:(?:[-*+]|\d{1,3}[.)]) +)?)\*\*([^\s*](?:[^*]*[^\s*])?)\*\*(.*)$`)

// EvidenceText removes the Markdown that agents put around verbatim evidence:
// the lines that open and close a fenced block, and the asterisks of a label
// such as **Response:**. Evidence must stay exactly as it was recorded, so
// nothing inside a fenced block changes, and neither do other asterisks and
// backticks, which may belong to a payload or a response.
func EvidenceText(text string) string {
	var out []string
	fence := ""
	for _, line := range strings.Split(text, "\n") {
		if fence != "" {
			if closesFence(line, fence) {
				fence = ""
			} else {
				out = append(out, line)
			}
			continue
		}
		if m := proseFenceRe.FindStringSubmatch(line); m != nil {
			fence = m[1]
			if !evidenceLangs[strings.ToLower(strings.TrimSpace(m[2]))] {
				out = append(out, m[2])
			}
			continue
		}
		if m := evidenceLabelRe.FindStringSubmatch(line); m != nil {
			label, rest := m[2], strings.TrimSpace(m[3])
			heading := rest == "" && strings.Contains(label, " ")
			colon := strings.HasSuffix(label, ":") || strings.HasPrefix(rest, ":") ||
				strings.HasSuffix(label, "：") || strings.HasPrefix(rest, "：") // the Chinese colon
			if heading || colon {
				line = m[1] + label + m[3]
			}
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// closesFence reports whether line ends the block that fence opened.
func closesFence(line, fence string) bool {
	line = strings.TrimSpace(line)
	return len(line) >= len(fence) && strings.Trim(line, "`") == ""
}

// parseInline removes the markers of bold and code spans and styles the text
// between them. Markers without a partner stay in the text.
func parseInline(text []rune, base proseStyle) []styledRune {
	out := make([]styledRune, 0, len(text))
	style := base
	boldEnd := -1
	spans := inlineSpans{text: text}
	for i := 0; i < len(text); {
		n := markerRun(text, i)
		switch {
		case text[i] == '`':
			if end := spans.codeSpanEnd(i); end >= 0 {
				for _, r := range codeSpanBody(text[i+n : end-n]) {
					out = append(out, styledRune{r, style | proseCode})
				}
				i = end
				continue
			}
		case i == boldEnd:
			style, boldEnd = base, -1
			i += n
			continue
		case text[i] == '*' && boldEnd < 0:
			if end := spans.boldSpanEnd(i); end >= 0 {
				style, boldEnd = base|proseBold, end
				i += n
				continue
			}
		}
		for ; n > 0; n-- {
			out = append(out, styledRune{text[i], style})
			i++
		}
	}
	return out
}

// markerRun returns how many times the backtick or asterisk at i repeats, and
// 1 for any other character.
func markerRun(text []rune, i int) int {
	n := 1
	if text[i] == '`' || text[i] == '*' {
		for i+n < len(text) && text[i+n] == text[i] {
			n++
		}
	}
	return n
}

// inlineSpans finds where the code and bold spans of one text end, without
// reading the text again for every marker. Searching from every marker to the
// end of the text took seconds on a field a few hundred kilobytes long full of
// markers that never close, such as Python's **kwargs.
type inlineSpans struct {
	text []rune
	// codeRuns maps a backtick count to where the runs of exactly that many
	// backticks start, in order. It is built on the first code span search.
	codeRuns map[int][]int
	// boldDead[n] marks the positions that a search for a closer of n
	// asterisks walked through without finding one. Where such a search goes
	// next depends only on where it is, so a later one that reaches a marked
	// position finds no closer either.
	boldDead [4][]bool
}

// codeSpanEnd returns the index after the code span that opens at i, or -1.
// The span ends at the next run of exactly as many backticks as opened it.
func (s *inlineSpans) codeSpanEnd(i int) int {
	text := s.text
	if i > 0 && text[i-1] == '\\' {
		return -1
	}
	if s.codeRuns == nil {
		s.codeRuns = map[int][]int{}
		for j := 0; j < len(text); {
			run := markerRun(text, j)
			if text[j] == '`' {
				s.codeRuns[run] = append(s.codeRuns[run], j)
			}
			j += run
		}
	}
	n := markerRun(text, i)
	runs := s.codeRuns[n]
	if k := sort.SearchInts(runs, i+n); k < len(runs) {
		return runs[k] + n
	}
	return -1
}

// codeSpanBody drops the padding of a span such as “ `id` “, whose text
// itself starts or ends with a backtick.
func codeSpanBody(body []rune) []rune {
	if n := len(body); n > 2 && body[0] == ' ' && body[n-1] == ' ' {
		return body[1 : n-1]
	}
	return body
}

// boldSpanEnd returns the index of the marker that closes the bold span
// opening at i, or -1 if the asterisks at i do not open one. A marker next to
// a letter, a digit or a slash is not Markdown but part of the text, such as
// 2**8 or an SQL /**/ comment.
func (s *inlineSpans) boldSpanEnd(i int) int {
	text := s.text
	inText := func(j int) bool {
		if j < 0 || j >= len(text) {
			return false
		}
		r := text[j]
		return r == '/' || r == '\\' || r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r))
	}
	isSpace := func(j int) bool { return j < 0 || j >= len(text) || unicode.IsSpace(text[j]) }

	n := markerRun(text, i)
	if n != 2 && n != 3 || inText(i-1) || isSpace(i+n) {
		return -1
	}
	dead := s.boldDead[n]
	var walked []int
	for j := i + n; j < len(text) && (dead == nil || !dead[j]); {
		walked = append(walked, j)
		if text[j] == '`' {
			if end := s.codeSpanEnd(j); end >= 0 {
				j = end
				continue
			}
		}
		run := markerRun(text, j)
		if text[j] == '*' && run == n && !isSpace(j-1) && !inText(j+n) {
			return j
		}
		j += run
	}
	if dead == nil {
		dead = make([]bool, len(text))
		s.boldDead[n] = dead
	}
	for _, j := range walked {
		dead[j] = true
	}
	return -1
}

// wrapProse breaks one source line into lines no wider than avail. Wrapped
// text lines up with the text after a list marker.
func wrapProse(line sourceLine, avail float64, measure func(styledRune) float64) []proseLine {
	prefix, hang := 0, 0.0
	if !line.verbatim {
		prefix = len(proseMarkerRe.FindString(runeText(line.text)))
		for _, c := range line.text[:prefix] {
			hang += measure(c)
		}
		hang = min(hang, avail/3)
	}
	return breakLine(line, prefix, hang, avail, measure)
}

// WrapText breaks plain text into lines no wider than width. It keeps the line
// breaks of the text. If one line of the text takes more than maxLines, the
// rest of it is left out and an ellipsis marks the place; 0 means no limit.
func WrapText(measure func(string) float64, text string, width float64, maxLines int) []string {
	var out []string
	for _, source := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		line := sourceLine{}
		for _, r := range source {
			line.text = append(line.text, styledRune{r: r})
		}
		prefix := len(proseMarkerRe.FindString(source))
		wrapped := breakLine(line, prefix, 0, width, func(c styledRune) float64 { return measure(string(c.r)) })
		cut := maxLines > 0 && len(wrapped) > maxLines
		if cut {
			wrapped = wrapped[:maxLines]
		}
		for i, l := range wrapped {
			part := ""
			if len(l.runs) > 0 {
				part = l.runs[0].text // plain text has one style
			}
			if cut && i == maxLines-1 {
				part = FitText(measure, part+"...", width)
			}
			out = append(out, part)
		}
	}
	return out
}

// breakLine breaks one source line into lines no wider than avail, but not
// inside its first prefix characters. Every line after the first is indented
// by hang.
func breakLine(line sourceLine, prefix int, hang, avail float64, measure func(styledRune) float64) []proseLine {
	text := line.text
	var out []proseLine
	emit := func(part []styledRune) {
		l := proseLine{}
		if len(out) > 0 {
			l.indent = hang
		}
		for len(part) > 0 && !line.verbatim && part[len(part)-1].r == ' ' {
			part = part[:len(part)-1]
		}
		for start := 0; start < len(part); {
			end, width := start, 0.0
			for end < len(part) && part[end].style == part[start].style {
				width += measure(part[end])
				end++
			}
			l.runs = append(l.runs, proseRun{runeText(part[start:end]), part[start].style, width})
			start = end
		}
		out = append(out, l)
	}

	start, breakAt, used := 0, 0, 0.0
	for i := 0; i < len(text); i++ {
		c := text[i]
		breaks := !line.verbatim && i >= prefix
		if breaks && isCJK(c.r) {
			breakAt = i
		}
		w := measure(c)
		if used+w > avail && i > start && (c.r != ' ' || line.verbatim) {
			cut := i
			if breakAt > start {
				cut = breakAt
			}
			emit(text[start:cut])
			start, breakAt, used = cut, cut, hang
			i = cut - 1
			continue
		}
		used += w
		if breaks && (c.r == ' ' || isCJK(c.r)) {
			breakAt = i + 1
		}
	}
	emit(text[start:])
	return out
}

func runeText(text []styledRune) string {
	var b strings.Builder
	for _, c := range text {
		b.WriteRune(c.r)
	}
	return b.String()
}

// isCJK reports whether a line may break on either side of r, as in scripts
// written without spaces.
func isCJK(r rune) bool {
	return unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul) ||
		r >= 0x3000 && r <= 0x303F || r >= 0xFF00 && r <= 0xFFEF
}
