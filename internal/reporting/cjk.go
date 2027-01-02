package reporting

import (
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
)

// The core PDF fonts (Helvetica, Courier) have no Chinese characters. A report
// in Chinese therefore draws all of its text in one embedded TrueType font.

// cjkFontFamily is the name of the embedded font in the document.
const cjkFontFamily = "XalgorixCJK"

// localize switches the document to a language other than English. It reports
// false, and leaves the report in English, when that language is unknown or no
// font on this machine has its characters.
func (pdf *canvas) localize(language string) bool {
	labels := translations[language]
	if labels == nil {
		return false
	}
	font := loadEmbeddedCJKFont()
	if len(font) == 0 {
		log.Printf("[report] output language %q needs a font with its characters, but none was found; "+
			"set XALGORIX_PDF_CJK_FONT to a .ttf file. The PDF is written in English.", language)
		return false
	}
	if err := pdf.embedFont(font); err != nil {
		log.Printf("[report] the font for output language %q cannot be used (%v). The PDF is written in English.", language, err)
		pdf.ClearError()
		return false
	}
	pdf.labels = labels
	return true
}

// embedFont adds the CJK font to the document. fpdf panics on some malformed
// fonts.
func (pdf *canvas) embedFont(font []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	pdf.AddUTF8FontFromBytes(cjkFontFamily, "", font)
	// A font that fpdf cannot read is only reported when it is used.
	pdf.Fpdf.SetFont(cjkFontFamily, "", 10)
	return pdf.Error()
}

// tr returns an English label in the language of the report.
func (pdf *canvas) tr(english string) string {
	if label := pdf.labels[english]; label != "" {
		return label
	}
	return english
}

// SetFont shadows (*fpdf.Fpdf).SetFont. The embedded font replaces every other
// one. It comes in one weight, so bold and italic text looks like the rest.
func (pdf *canvas) SetFont(family, style string, size float64) {
	if pdf.labels != nil {
		family, style = cjkFontFamily, ""
	}
	pdf.Fpdf.SetFont(family, style, size)
}

// MultiCell shadows (*fpdf.Fpdf).MultiCell, which breaks lines at Chinese
// characters as if they were spaces and so drops one at every break. Text in
// the embedded font is broken into lines before fpdf sees it.
func (pdf *canvas) MultiCell(w, h float64, txtStr, borderStr, alignStr string, fill bool) {
	if pdf.labels != nil {
		txtStr = strings.Join(pdf.wrap(txtStr, w), "\n")
	}
	pdf.Fpdf.MultiCell(w, h, txtStr, borderStr, alignStr, fill)
}

// wrap breaks text into the lines of a cell of width w, in the current font.
func (pdf *canvas) wrap(text string, w float64) []string {
	return WrapText(pdf.GetStringWidth, text, w-2*pdf.GetCellMargin(), 0)
}

// candidateCJKFontPaths lists common filesystem locations for a CJK-capable
// TrueType font. fpdf can only parse standalone .ttf (glyf-outline) files — it
// does NOT support TrueType Collections (.ttc) or CFF/OpenType (.otf) — so only
// .ttf candidates are listed here. Operators whose distro only ships .ttc/.otf
// CJK fonts can point XALGORIX_PDF_CJK_FONT at any .ttf they extract/install.
var candidateCJKFontPaths = []string{
	"/usr/share/fonts/truetype/noto/NotoSansCJKsc-Regular.ttf",
	"/usr/share/fonts/truetype/noto/NotoSansSC-Regular.ttf",
	"/usr/share/fonts/opentype/noto/NotoSansCJKsc-Regular.ttf",
	"/usr/share/fonts/truetype/arphic/uming.ttf",
	"/usr/local/share/fonts/NotoSansSC-Regular.ttf",
}

var (
	cjkFontOnce  sync.Once
	cjkFontBytes []byte
)

// loadEmbeddedCJKFont resolves and caches the CJK TrueType font bytes. It is
// consulted only for languages that need it. Resolution order:
//  1. XALGORIX_PDF_CJK_FONT — explicit operator-supplied .ttf path.
//  2. A short list of common system .ttf locations.
//
// Returns nil when no usable .ttf is found; the report is then written in
// English, so a missing font never stops it.
func loadEmbeddedCJKFont() []byte {
	cjkFontOnce.Do(func() {
		cjkFontBytes = resolveCJKFontBytes()
	})
	return cjkFontBytes
}

// resolveCJKFontBytes performs the (uncached) font lookup. Split out from the
// sync.Once wrapper so it can be unit-tested directly. Returns nil when no
// usable .ttf is found.
func resolveCJKFontBytes() []byte {
	var paths []string
	if custom := strings.TrimSpace(os.Getenv("XALGORIX_PDF_CJK_FONT")); custom != "" {
		paths = append(paths, custom)
	}
	paths = append(paths, candidateCJKFontPaths...)

	for _, path := range paths {
		if !strings.EqualFold(fileExt(path), ".ttf") {
			if strings.TrimSpace(path) != "" {
				log.Printf("[report] skipping CJK font %q: only .ttf is supported (not .ttc/.otf)", path)
			}
			continue
		}
		data, err := os.ReadFile(path) //nolint:gosec // operator-configured font path
		if err != nil {
			continue
		}
		if len(data) == 0 {
			continue
		}
		log.Printf("[report] loaded CJK PDF font from %s (%d bytes)", path, len(data))
		return data
	}
	return nil
}

func fileExt(path string) string {
	if i := strings.LastIndexByte(path, '.'); i >= 0 {
		return path[i:]
	}
	return ""
}
