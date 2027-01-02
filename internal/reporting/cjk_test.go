package reporting

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The font that a Chinese report needs is not part of the scanner. Without a
// usable one the report is written in English, not in unreadable characters.
func TestReportWithoutCJKFontIsInEnglish(t *testing.T) {
	scan := layoutScan(Vuln{Title: "Order lookup", Severity: "high", CVSS: 8.1})
	want := englishReport(t, scan)
	for name, content := range map[string]string{"missing.ttf": "", "broken.ttf": "not really a font", "collection.ttc": "ttcf"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name)
			if content != "" {
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("XALGORIX_PDF_CJK_FONT", path)
			onlyConfiguredCJKFont(t)
			if got := reportText(t, scan, "zh-CN"); !reflect.DeepEqual(got, want) {
				t.Errorf("the report differs from the English one:\n%v", got)
			}
		})
	}
}

// onlyConfiguredCJKFont hides the fonts of the machine the test runs on.
func onlyConfiguredCJKFont(t *testing.T) {
	t.Helper()
	paths := candidateCJKFontPaths
	candidateCJKFontPaths = nil
	resetCJKFont()
	t.Cleanup(func() {
		candidateCJKFontPaths = paths
		resetCJKFont()
	})
}

func TestUnknownReportLanguageIsEnglish(t *testing.T) {
	useTestCJKFont(t)
	for _, language := range []string{"", "en", "fr"} {
		if newCanvas().localize(language) {
			t.Errorf("localize(%q) left English", language)
		}
	}
	if !newCanvas().localize("zh-CN") {
		t.Error("a font is available, but the report is not in Chinese")
	}
}

// The embedded font replaces every font a caller asks for.
func TestChineseReportUsesOneFont(t *testing.T) {
	for _, p := range chineseReport(t, layoutScan(Vuln{Title: "**越权访问** `id`", Severity: "high", Description: "**重要** `id=1`"})) {
		if p.font != "" {
			t.Errorf("%q is drawn in %s", strings.TrimSpace(p.text), p.font)
		}
	}
}
