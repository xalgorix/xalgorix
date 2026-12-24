package reporting

import (
	"math/rand"
	"strings"
	"testing"
	"time"
	"unicode"
)

// Report fields come from scan output and have no length limit. These tests
// pin that fitting and Markdown parsing stay fast on long values and give the
// same results as the plain one-step-at-a-time searches they replace.

func runeWidth(r rune) float64 {
	switch r {
	case 'W', '中':
		return 2
	case 'i', ' ':
		return 0.5
	case '.':
		return 0.3
	}
	return 1
}

func measureWidths(s string) float64 {
	w := 0.0
	for _, r := range s {
		w += runeWidth(r)
	}
	return w
}

// fitTextOneAtATime is the search FitText used to do.
func fitTextOneAtATime(measure func(string) float64, s string, width float64) string {
	if measure(s) <= width {
		return s
	}
	runes := []rune(strings.TrimSuffix(s, "..."))
	for len(runes) > 0 {
		runes = runes[:len(runes)-1]
		if short := strings.TrimRight(string(runes), " ") + "..."; measure(short) <= width {
			return short
		}
	}
	return ""
}

func TestFitTextMatchesOneAtATimeSearch(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	alphabet := []rune("aWi .é中")
	for range 3000 {
		runes := make([]rune, rng.Intn(40))
		for i := range runes {
			runes[i] = alphabet[rng.Intn(len(alphabet))]
		}
		s := string(runes)
		if rng.Intn(4) == 0 {
			s += "..."
		}
		width := float64(rng.Intn(70)) / 2
		if got, want := FitText(measureWidths, s, width), fitTextOneAtATime(measureWidths, s, width); got != want {
			t.Fatalf("FitText(%q, %v) = %q, want %q", s, width, got, want)
		}
	}
}

func TestFitTextMeasuresLongValuesFewTimes(t *testing.T) {
	calls := 0
	measure := func(s string) float64 {
		calls++
		return measureWidths(s)
	}
	long := strings.Repeat("CVE-2024-12345 ", 20000) // 300 KB, as the reporting tool stores it
	got := FitText(measure, long, 60)
	if want := fitTextOneAtATime(measureWidths, long[:200], 60); got != want {
		t.Fatalf("FitText = %q, want %q", got, want)
	}
	if calls > 40 {
		t.Fatalf("FitText measured the text %d times, want at most 40", calls)
	}
}

// codeSpanEndFullSearch and boldSpanEndFullSearch are the searches
// parseInline used to do from every marker.
func codeSpanEndFullSearch(text []rune, i int) int {
	if i > 0 && text[i-1] == '\\' {
		return -1
	}
	n := markerRun(text, i)
	for j := i + n; j < len(text); {
		run := markerRun(text, j)
		if text[j] == '`' && run == n {
			return j + n
		}
		j += run
	}
	return -1
}

func boldSpanEndFullSearch(text []rune, i int) int {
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
	for j := i + n; j < len(text); {
		if text[j] == '`' {
			if end := codeSpanEndFullSearch(text, j); end >= 0 {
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
	return -1
}

func TestInlineSpansMatchFullSearch(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	alphabet := []rune("***```a /\\2")
	for range 10000 {
		text := make([]rune, rng.Intn(60))
		for i := range text {
			text[i] = alphabet[rng.Intn(len(alphabet))]
		}
		// parseInline searches from the first marker of a run. Ask from
		// every marker, in a random order, so what one search remembers is
		// checked against searches before and after it.
		var markers []int
		for i, r := range text {
			if r == '*' || r == '`' {
				markers = append(markers, i)
			}
		}
		rng.Shuffle(len(markers), func(a, b int) { markers[a], markers[b] = markers[b], markers[a] })
		spans := inlineSpans{text: text}
		for _, i := range markers {
			if text[i] == '`' {
				if got, want := spans.codeSpanEnd(i), codeSpanEndFullSearch(text, i); got != want {
					t.Fatalf("codeSpanEnd(%q, %d) = %d, want %d", string(text), i, got, want)
				}
			} else if got, want := spans.boldSpanEnd(i), boldSpanEndFullSearch(text, i); got != want {
				t.Fatalf("boldSpanEnd(%q, %d) = %d, want %d", string(text), i, got, want)
			}
		}
	}
}

func TestParseInlineIsFastOnMarkersThatNeverClose(t *testing.T) {
	// Runs of 1, 2, 3, ... backticks: none of them closes.
	var ticks strings.Builder
	for n := 1; ticks.Len() < 300_000; n++ {
		ticks.WriteString(strings.Repeat("`", n) + "a")
	}
	for name, text := range map[string]string{
		"bold":      strings.Repeat("**a ", 80_000),
		"kwargs":    strings.Repeat("x **kwargs ", 30_000),
		"backticks": ticks.String(),
		"mixed":     "**x ***y " + ticks.String(),
	} {
		start := time.Now()
		out := parseInline([]rune(text), 0)
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Errorf("%s: parseInline took %v on %d characters", name, elapsed, len(text))
		}
		if got := len(out); got != len([]rune(text)) {
			t.Errorf("%s: parseInline kept %d of %d characters", name, got, len([]rune(text)))
		}
	}
}
