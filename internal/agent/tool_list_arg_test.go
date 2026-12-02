package agent

import (
	"strings"
	"testing"
)

// TestDecodeToolListArgItemWrappedCommands covers the dominant native-tool-call
// failure for batch_exec: the model serializes the "commands" list as the XML
// dialect's <item>…</item> tags instead of a JSON array. Each form must recover
// to the right command strings/objects rather than being rejected.
func TestDecodeToolListArgItemWrappedCommands(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want []batchExecItem
	}{
		{
			name: "plain strings",
			raw:  `<item>echo a</item><item>echo b</item>`,
			want: []batchExecItem{{Command: "echo a"}, {Command: "echo b"}},
		},
		{
			name: "escaped shell metacharacters",
			raw:  `<item>curl 'http://h/?a=1&amp;b=2' &gt; /dev/null</item>`,
			want: []batchExecItem{{Command: "curl 'http://h/?a=1&b=2' > /dev/null"}},
		},
		{
			name: "object items keep their label",
			raw:  `<item>{"label":"L1","command":"echo x"}</item><item>echo y</item>`,
			want: []batchExecItem{{Label: "L1", Command: "echo x"}, {Command: "echo y"}},
		},
		{
			name: "case-insensitive tags with attributes and newlines",
			raw:  "<ITEM index=\"0\">\n  echo z\n</ITEM>",
			want: []batchExecItem{{Command: "echo z"}},
		},
		{
			name: "empty item is skipped",
			raw:  `<item></item><item>echo real</item>`,
			want: []batchExecItem{{Command: "echo real"}},
		},
		{
			name: "wrapper element around items is ignored",
			raw:  `<commands><item>echo a</item><item>echo b</item></commands>`,
			want: []batchExecItem{{Command: "echo a"}, {Command: "echo b"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []batchExecItem
			if err := decodeToolListArg(tc.raw, &got); err != nil {
				t.Fatalf("decodeToolListArg(%q) returned error: %v", tc.raw, err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("len = %d, want %d (got %+v)", len(got), len(tc.want), got)
			}
			for i := range tc.want {
				if got[i].Command != tc.want[i].Command || got[i].Label != tc.want[i].Label {
					t.Errorf("item %d = %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

// TestDecodeToolListArgItemWrappedTargets covers the same failure for
// batch_probe, whose items are objects: <item>{…}</item> must recover to targets.
func TestDecodeToolListArgItemWrappedTargets(t *testing.T) {
	raw := `<item>{"url":"http://h/a","parameter":"id"}</item><item>{"url":"http://h/b","parameter":"q","inject_in":"query"}</item>`
	var got []batchProbeTarget
	if err := decodeToolListArg(raw, &got); err != nil {
		t.Fatalf("decodeToolListArg returned error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2 (got %+v)", len(got), got)
	}
	if got[0].URL != "http://h/a" || got[0].Parameter != "id" {
		t.Errorf("target 0 = %+v, want url=http://h/a parameter=id", got[0])
	}
	if got[1].URL != "http://h/b" || got[1].Parameter != "q" || got[1].InjectIn != "query" {
		t.Errorf("target 1 = %+v, want url=http://h/b parameter=q inject_in=query", got[1])
	}
}

// TestDecodeToolListArgSingleElement covers a model passing one element without
// the enclosing array — a lone command string, or a lone target object.
func TestDecodeToolListArgSingleElement(t *testing.T) {
	t.Run("single command string", func(t *testing.T) {
		var got []batchExecItem
		if err := decodeToolListArg(`"echo solo"`, &got); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 1 || got[0].Command != "echo solo" {
			t.Fatalf("got %+v, want one item command=echo solo", got)
		}
	})
	t.Run("single target object", func(t *testing.T) {
		var got []batchProbeTarget
		if err := decodeToolListArg(`{"url":"http://h/x","parameter":"id"}`, &got); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 1 || got[0].URL != "http://h/x" || got[0].Parameter != "id" {
			t.Fatalf("got %+v, want one target url=http://h/x parameter=id", got)
		}
	})
}

// TestDecodeToolListArgFastPathAndErrors proves a well-formed array is untouched
// and that genuinely malformed input still returns an error (the strict-parse
// error the callers wrap into their own message — preserving the error contract).
func TestDecodeToolListArgFastPathAndErrors(t *testing.T) {
	t.Run("well-formed array unchanged", func(t *testing.T) {
		var got []batchExecItem
		if err := decodeToolListArg(`["echo a", {"label":"m","command":"echo b"}]`, &got); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 2 || got[0].Command != "echo a" || got[1].Label != "m" || got[1].Command != "echo b" {
			t.Fatalf("got %+v, want two items", got)
		}
	})
	t.Run("malformed non-JSON still errors", func(t *testing.T) {
		var got []batchExecItem
		if err := decodeToolListArg("not json", &got); err == nil {
			t.Fatalf("expected error for %q, got items %+v", "not json", got)
		}
	})
	t.Run("item tags with no usable payload still errors", func(t *testing.T) {
		var got []batchExecItem
		if err := decodeToolListArg("<item>   </item>", &got); err == nil {
			t.Fatalf("expected error for empty item payload, got %+v", got)
		}
	})
}

// TestBatchExecAcceptsItemWrappedCommands is the end-to-end proof: an
// <item>-wrapped "commands" argument that the strict parser used to reject now
// reaches execution and every command runs.
func TestBatchExecAcceptsItemWrappedCommands(t *testing.T) {
	ag := newBatchExecAgent(t, true)
	res, err := ag.batchExecTool(map[string]string{
		"commands": `<item>echo item-a</item><item>echo item-b</item>`,
	})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if res.Error != "" {
		t.Fatalf("unexpected tool error: %s", res.Error)
	}
	if n, _ := res.Metadata["ran"].(int); n != 2 {
		t.Errorf("ran=%v want 2 (output:\n%s)", res.Metadata["ran"], res.Output)
	}
	for _, want := range []string{"item-a", "item-b"} {
		if !strings.Contains(res.Output, want) {
			t.Errorf("output missing %q:\n%s", want, res.Output)
		}
	}
}

// TestDecodeToolListArgItemWrappedTasks covers build_plan: its "tasks" list is
// objects, and the <item>-wrapped form must recover to planTaskInput values.
func TestDecodeToolListArgItemWrappedTasks(t *testing.T) {
	raw := `<item>{"id":"test-sqli","title":"SQLi on id","phase":6,"vuln_class":"sqli","depends_on":["recon"]}</item><item>{"id":"test-xss","title":"XSS on q","phase":7,"vuln_class":"xss"}</item>`
	var got []planTaskInput
	if err := decodeToolListArg(raw, &got); err != nil {
		t.Fatalf("decodeToolListArg returned error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2 (got %+v)", len(got), got)
	}
	if got[0].ID != "test-sqli" || got[0].Phase != 6 || got[0].VulnClass != "sqli" || len(got[0].DependsOn) != 1 || got[0].DependsOn[0] != "recon" {
		t.Errorf("task 0 = %+v, want id=test-sqli phase=6 vuln_class=sqli depends_on=[recon]", got[0])
	}
	if got[1].ID != "test-xss" || got[1].Phase != 7 {
		t.Errorf("task 1 = %+v, want id=test-xss phase=7", got[1])
	}
	t.Run("single task object without array", func(t *testing.T) {
		var one []planTaskInput
		if err := decodeToolListArg(`{"id":"test-lfi","title":"LFI","phase":6,"vuln_class":"lfi"}`, &one); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(one) != 1 || one[0].ID != "test-lfi" {
			t.Fatalf("got %+v, want one task id=test-lfi", one)
		}
	})
}

// TestParsePreconditionsItemWrapped proves parsePreconditions recovers the
// <item>-wrapped form while the JSON-array and comma-separated forms still work.
func TestParsePreconditionsItemWrapped(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want []string
	}{
		{"item-wrapped", `<item>valid session</item><item>CSRF token known</item>`, []string{"valid session", "CSRF token known"}},
		{"json array", `["a","b"]`, []string{"a", "b"}},
		{"json array wins over item text", `["<item>x</item>"]`, []string{"<item>x</item>"}},
		{"comma separated", "a, b , c", []string{"a", "b", "c"}},
		{"empty", "   ", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parsePreconditions(tc.raw)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Errorf("got[%d]=%q want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

// TestDecodeToolListArgRepairsInvalidEscapes covers the second observed
// native-tool-call failure: a valid JSON array/object whose command string
// over-escapes a regex/XML metacharacter (\[ \]), which strict JSON rejects.
func TestDecodeToolListArgRepairsInvalidEscapes(t *testing.T) {
	t.Run("regex brackets in a command", func(t *testing.T) {
		raw := `[{"label":"grep","command":"grep '\[abc\]' file"}]`
		var got []batchExecItem
		if err := decodeToolListArg(raw, &got); err != nil {
			t.Fatalf("decodeToolListArg returned error: %v", err)
		}
		if len(got) != 1 || got[0].Command != `grep '\[abc\]' file` {
			t.Fatalf("got %+v, want command %q", got, `grep '\[abc\]' file`)
		}
	})
	t.Run("XXE DOCTYPE with escaped quotes and brackets", func(t *testing.T) {
		raw := `[{"command":"curl -d '<!DOCTYPE r \[ <!ENTITY x SYSTEM \"file:///etc/passwd\"> \]>' t"}]`
		var got []batchExecItem
		if err := decodeToolListArg(raw, &got); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 1 {
			t.Fatalf("want 1 item, got %+v", got)
		}
		for _, sub := range []string{`<!DOCTYPE r \[`, `"file:///etc/passwd"`, `\]>`} {
			if !strings.Contains(got[0].Command, sub) {
				t.Errorf("command missing %q: %q", sub, got[0].Command)
			}
		}
	})
	t.Run("single target object with an invalid escape", func(t *testing.T) {
		raw := `{"url":"http://h/x","parameter":"q\[1\]"}`
		var got []batchProbeTarget
		if err := decodeToolListArg(raw, &got); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 1 || got[0].Parameter != `q\[1\]` {
			t.Fatalf("got %+v, want parameter %q", got, `q\[1\]`)
		}
	})
}

// TestRepairJSONStringEscapes checks the repair touches only invalid escapes and
// leaves well-formed JSON (valid escapes, \uXXXX, structure) byte-identical.
func TestRepairJSONStringEscapes(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    string
		changed bool
	}{
		{"valid escapes untouched", `"a\nb\t\"c\\d\/e"`, `"a\nb\t\"c\\d\/e"`, false},
		{"valid unicode untouched", `"é"`, `"é"`, false},
		{"invalid brackets repaired", `"x\[y\]"`, `"x\\[y\\]"`, true},
		{"invalid unicode repaired", `"\uZZZZ"`, `"\\uZZZZ"`, true},
		{"trailing backslash repaired", `"ab\`, `"ab\\`, true},
		{"backslash-free structure untouched", `[1,2]`, `[1,2]`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, changed := repairJSONStringEscapes(tc.in)
			if got != tc.want || changed != tc.changed {
				t.Fatalf("repair(%q) = (%q,%v), want (%q,%v)", tc.in, got, changed, tc.want, tc.changed)
			}
		})
	}
}
