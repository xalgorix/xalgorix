package reporting

import (
	"strings"
	"testing"

	"github.com/go-pdf/fpdf"
)

// markProse shows how text is styled: bold as <b>, code as <c>, bold code as
// <bc>, one string per line.
func markProse(text string) []string {
	tags := map[proseStyle]string{proseBold: "b", proseCode: "c", proseBold | proseCode: "bc"}
	var out []string
	for _, line := range parseProse(text) {
		var b strings.Builder
		style := proseStyle(0)
		closeTag := func() {
			if style != 0 {
				b.WriteString("</" + tags[style] + ">")
			}
		}
		for _, c := range line.text {
			if c.style != style {
				closeTag()
				if style = c.style; style != 0 {
					b.WriteString("<" + tags[style] + ">")
				}
			}
			b.WriteRune(c.r)
		}
		closeTag()
		out = append(out, b.String())
	}
	return out
}

func TestParseProse(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"plain", "one\ntwo", "one|two"},
		{"bold", "**a b** c", "<b>a b</b> c"},
		{"bold next to punctuation", "(**a**), **b**: c", "(<b>a</b>), <b>b</b>: c"},
		{"bold in text without spaces", "使用**参数**查询", "使用<b>参数</b>查询"},
		{"bold and italic", "***a***", "<b>a</b>"},
		{"bold across a line break", "**a\nb** c", "<b>a</b>|<b>b</b> c"},
		{"code", "run `id` now", "run <c>id</c> now"},
		{"code keeps asterisks", "`**kwargs**`", "<c>**kwargs**</c>"},
		{"code with a backtick", "`` `id` ``", "<c>`id`</c>"},
		{"code in bold", "**use `id` now**", "<b>use </b><bc>id</bc><b> now</b>"},
		{"heading", "## Root cause ##\ntext", "<b>Root cause</b>|text"},
		{"fence", "a\n```python\n# x **y**\n\n  z\n```\nb", "a|<c># x **y**</c>||<c>  z</c>|b"},
		{"open fence", "```\na", "<c>a</c>"},
		{"fence with code on its first line", "```GET /admin HTTP/1.1\nHost: a\n```", "<c>GET /admin HTTP/1.1</c>|<c>Host: a</c>"},
		{"open fence with code on its only line", "Run:\n```curl -s a/?b=1", "Run:|<c>curl -s a/?b=1</c>"},
		{"fence language with symbols", "```c++\na\n```", "<c>a</c>"},
		{"list", "- **a**\n* b\n1. `c`", "- <b>a</b>|* b|1. <c>c</c>"},
		{"characters PDF fonts cannot hold", "a 🔥 **漏洞**", "a ? <b>漏洞</b>"},
		{"line endings", "a\r\n\r\nb\n", "a||b"},

		// Payloads and code in prose are not Markdown.
		{"dunder", "__import__('os')", "__import__('os')"},
		{"SQL comments", "1/**/UNION/**/SELECT", "1/**/UNION/**/SELECT"},
		{"power", "2**8 and 2**16", "2**8 and 2**16"},
		{"keyword arguments", "f(**a) and g(**b)", "f(**a) and g(**b)"},
		{"single asterisks", "*.example.com and SELECT * FROM t", "*.example.com and SELECT * FROM t"},
		{"masked secret", "password=**** token=****", "password=**** token=****"},
		{"code comment", "# pip install x", "# pip install x"},
		{"lone markers", "; | & $ ` and **", "; | & $ ` and **"},
		{"markers in different paragraphs", "a ` b **c\n\nd ` e f**", "a ` b **c||d ` e f**"},
		{"markers in different list items", "- a ` b\n- c ` d", "- a ` b|- c ` d"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := strings.Join(markProse(tt.in), "|"); got != tt.want {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestLayoutProseWrapsWithoutLosingText(t *testing.T) {
	const width, size = 60.0, 9.0
	pdf := fpdf.New("P", "mm", "A4", "")
	avail := width - 2*pdf.GetCellMargin()
	word := strings.Repeat("x", 200)
	for name, text := range map[string]string{
		"words":          "The **search parameter** of `GET /products` is not escaped before it reaches the database query.",
		"long word":      "See https://example.test/" + word + " for details",
		"list item":      "- the **search parameter** of the products page is not escaped before it reaches the query",
		"no spaces":      strings.Repeat("攻击者可以读取数据库", 12),
		"fence":          "```\n    " + word + "\n```",
		"only a marker":  "- " + word,
		"narrow leading": strings.Repeat(" ", 150) + "x",
	} {
		t.Run(name, func(t *testing.T) {
			prose := LayoutProse(pdf, text, width, size)
			var got strings.Builder
			for i, line := range prose.lines {
				w := line.indent
				for _, run := range line.runs {
					w += run.width
					got.WriteString(run.text)
				}
				if w > avail+0.001 {
					t.Errorf("line %d is %.2f mm wide, more than %.2f", i+1, w, avail)
				}
			}
			if len(prose.lines) < 2 {
				t.Error("the text was not wrapped")
			}
			squash := strings.NewReplacer(" ", "", "\n", "", "*", "", "`", "")
			if g, w := squash.Replace(got.String()), squash.Replace(text); g != w {
				t.Errorf("text changed when wrapped:\ngot  %q\nwant %q", g, w)
			}
			if want := 5 * float64(len(prose.lines)); prose.Height(5) != want {
				t.Errorf("Height = %v, want %v", prose.Height(5), want)
			}
		})
	}
	if err := pdf.Error(); err != nil {
		t.Fatal(err)
	}
}

func TestLayoutProseIndentsWrappedListItems(t *testing.T) {
	pdf := fpdf.New("P", "mm", "A4", "")
	lines := LayoutProse(pdf, "- "+strings.Repeat("word ", 40), 60, 9).lines
	if len(lines) < 2 || lines[0].indent != 0 {
		t.Fatalf("unexpected layout: %+v", lines)
	}
	pdf.SetFont("Helvetica", "", 9)
	want := pdf.GetStringWidth("- ")
	for _, line := range lines[1:] {
		if diff := line.indent - want; diff > 0.001 || diff < -0.001 {
			t.Errorf("wrapped line is indented %.3f mm, want %.3f", line.indent, want)
		}
	}
}

func TestEvidenceText(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"fence", "```\nuid=0(root)\n```", "uid=0(root)"},
		{"fence with a language", "Run:\n```HTTP\nGET / HTTP/1.1\n\n```\nDone", "Run:\nGET / HTTP/1.1\n\nDone"},
		{"indented fence", "1. Run\n   ```bash\n   id\n   ```", "1. Run\n   id"},
		{"line endings", "```\r\na\r\n```\r\nb", "a\r\nb"},
		{"open fence", "```json\n{}", "{}"},
		{"label", "**Response:**\n**Status**: 200\n- **Body:** x", "Response:\nStatus: 200\n- Body: x"},
		{"heading", "**Step 1 - log in**", "Step 1 - log in"},
		{"Chinese label", "**响应：**\n**状态**：200", "响应：\n状态：200"},

		// Everything else may be evidence and stays.
		{"code on the opening line", "```GET /admin HTTP/1.1\nHost: a\n```", "GET /admin HTTP/1.1\nHost: a"},
		{"unknown word on the opening line", "```whoami\nroot\n```", "whoami\nroot"},
		{"labels inside a fence", "```\n**a:** b\n**c d**\n```", "**a:** b\n**c d**"},
		{"fence inside a longer fence", "````\n```\na\n```\n````", "```\na\n```"},
		{"code span", "`id` returned ```x```", "`id` returned ```x```"},
		{"bold word on its own", "**admin**", "**admin**"},
		{"bold inside a line", "role=**admin user** ok", "role=**admin user** ok"},
		{"bold at the start of a sentence", "**admin user** logged in", "**admin user** logged in"},
		{"payloads", "1/**/OR/**/1\nf(**a: **b)\n**/x: **/y\npassword=****", "1/**/OR/**/1\nf(**a: **b)\n**/x: **/y\npassword=****"},
		{"banner", "** WARNING: **\n*****\n***a:***", "** WARNING: **\n*****\n***a:***"},
		{"headings and comments", "# id\n## b", "# id\n## b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := EvidenceText(tt.in); got != tt.want {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestWrapText(t *testing.T) {
	// Every character is 1 wide, and a Chinese one 2.
	measure := func(s string) float64 {
		w := 0.0
		for _, r := range s {
			if w++; isCJK(r) {
				w++
			}
		}
		return w
	}
	tests := []struct {
		name, in string
		width    float64
		maxLines int
		want     string
	}{
		{"words", "one two three", 8, 0, "one two|three"},
		{"line breaks", "a\r\n\nb", 8, 0, "a||b"},
		{"long word", "abcdefghij", 4, 0, "abcd|efgh|ij"},
		{"Chinese", "全面的安全覆盖", 6, 0, "全面的|安全覆|盖"},
		{"Chinese and Latin", "使用 Burp 测试", 9, 0, "使用 Burp|测试"},
		{"list marker stays with its item", "- abcdefgh", 6, 0, "- abcd|efgh"},
		{"indent stays with its line", "  abcdefgh", 6, 0, "  abcd|efgh"},
		{"line limit", "abcdefghijklm", 5, 2, "abcde|fg..."},
		{"line limit reached exactly", "abcdefghij", 5, 2, "abcde|fghij"},
		{"asterisks are not Markdown", "**a** `b`", 20, 0, "**a** `b`"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := strings.Join(WrapText(measure, tt.in, tt.width, tt.maxLines), "|"); got != tt.want {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}
