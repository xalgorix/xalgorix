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
			if err := decodeToolListArg(tc.raw, &got, ""); err != nil {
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
	if err := decodeToolListArg(raw, &got, ""); err != nil {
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
		if err := decodeToolListArg(`"echo solo"`, &got, ""); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 1 || got[0].Command != "echo solo" {
			t.Fatalf("got %+v, want one item command=echo solo", got)
		}
	})
	t.Run("single target object", func(t *testing.T) {
		var got []batchProbeTarget
		if err := decodeToolListArg(`{"url":"http://h/x","parameter":"id"}`, &got, ""); err != nil {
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
		if err := decodeToolListArg(`["echo a", {"label":"m","command":"echo b"}]`, &got, ""); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 2 || got[0].Command != "echo a" || got[1].Label != "m" || got[1].Command != "echo b" {
			t.Fatalf("got %+v, want two items", got)
		}
	})
	t.Run("malformed non-JSON still errors", func(t *testing.T) {
		var got []batchExecItem
		if err := decodeToolListArg("not json", &got, ""); err == nil {
			t.Fatalf("expected error for %q, got items %+v", "not json", got)
		}
	})
	t.Run("item tags with no usable payload still errors", func(t *testing.T) {
		var got []batchExecItem
		if err := decodeToolListArg("<item>   </item>", &got, ""); err == nil {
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
	if err := decodeToolListArg(raw, &got, ""); err != nil {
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
		if err := decodeToolListArg(`{"id":"test-lfi","title":"LFI","phase":6,"vuln_class":"lfi"}`, &one, "tasks"); err != nil {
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
		{"item text inside free text stays comma separated", "XML body with <item>id</item> reflected, admin session", []string{"XML body with <item>id</item> reflected", "admin session"}},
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
		if err := decodeToolListArg(raw, &got, ""); err != nil {
			t.Fatalf("decodeToolListArg returned error: %v", err)
		}
		if len(got) != 1 || got[0].Command != `grep '\[abc\]' file` {
			t.Fatalf("got %+v, want command %q", got, `grep '\[abc\]' file`)
		}
	})
	t.Run("XXE DOCTYPE with escaped quotes and brackets", func(t *testing.T) {
		raw := `[{"command":"curl -d '<!DOCTYPE r \[ <!ENTITY x SYSTEM \"file:///etc/passwd\"> \]>' t"}]`
		var got []batchExecItem
		if err := decodeToolListArg(raw, &got, ""); err != nil {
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
		if err := decodeToolListArg(raw, &got, ""); err != nil {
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
		// Built with rune(92) so no editor or tool can turn the escape into the
		// character it encodes; these are real backslash-u escapes.
		{"valid \\uXXXX escapes untouched", `"caf` + string(rune(92)) + `u00e9 ` + string(rune(92)) + `u00E9"`, `"caf` + string(rune(92)) + `u00e9 ` + string(rune(92)) + `u00E9"`, false},
		{"valid \\uXXXX kept beside a repaired escape", `"` + string(rune(92)) + `u00e9\["`, `"` + string(rune(92)) + `u00e9\\["`, true},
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

// TestDecodeToolListArgIgnoresItemTextInsideValues pins that the <item>
// recovery applies only to an argument that is nothing but <item> elements. An
// XML body inside a JSON command (an XXE or SOAP probe) that happens to contain
// <item> elements must never be replaced by that element's text, which would run
// a different command than the one the model wrote.
func TestDecodeToolListArgIgnoresItemTextInsideValues(t *testing.T) {
	const curl = `curl -s -d '<cart><item>whoami</item></cart>' http://t/api`
	t.Run("single object whose command holds an XML body", func(t *testing.T) {
		var got []batchExecItem
		if err := decodeToolListArg(`{"label":"xml","command":"`+curl+`"}`, &got, ""); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 1 || got[0].Label != "xml" || got[0].Command != curl {
			t.Fatalf("got %+v, want one item label=xml command=%q", got, curl)
		}
	})
	t.Run("single command string holding an XML body", func(t *testing.T) {
		var got []batchExecItem
		if err := decodeToolListArg(`"`+curl+`"`, &got, ""); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 1 || got[0].Command != curl {
			t.Fatalf("got %+v, want one item command=%q", got, curl)
		}
	})
	t.Run("invalid escape plus item elements in an XXE body", func(t *testing.T) {
		raw := `[{"command":"curl -d '<!DOCTYPE r \[ <!ENTITY x SYSTEM \"file:///etc/passwd\"> \]><items><item>&x;</item></items>' t"}]`
		var got []batchExecItem
		if err := decodeToolListArg(raw, &got, ""); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 1 || !strings.HasPrefix(got[0].Command, "curl -d ") || !strings.Contains(got[0].Command, "<item>&x;</item>") {
			t.Fatalf("got %+v, want the whole curl command", got)
		}
	})
	for _, tc := range []struct{ name, raw string }{
		{"truncated array with an item in a body", `["curl -s -d '<order><item>id</item></order>' http://t/api", "echo b"`},
		{"text before the items", `run these: <item>echo a</item><item>echo b</item>`},
		{"text after the items", `<item>echo a</item> and then more`},
		{"item nested in an item's XML body", `<item>curl -d '<cart><item>x</item></cart>' u</item>`},
		{"stray closing item tag", `<item>echo a</item></item>`},
		{"unclosed item opened inside another", `<item>echo a <item>echo b</item>`},
		{"item open tag at the end of a payload", `<item>echo a <item</item>`},
		{"quoted nested item list", `"<item>curl -d '<item>x</item>' u</item>"`},
		{"doctype outside the items", `<!DOCTYPE x><item>echo a</item>`},
	} {
		t.Run(tc.name+" is refused", func(t *testing.T) {
			var got []batchExecItem
			if err := decodeToolListArg(tc.raw, &got, ""); err == nil {
				t.Fatalf("decodeToolListArg(%q) = %+v, want the strict-parse error", tc.raw, got)
			}
		})
	}
	for _, tc := range []struct{ name, raw string }{
		{"wrapper tags with attributes and whitespace", "<commands type=\"array\">\n  <item>echo a</item>\n  <item>echo b</item>\n</commands>"},
		{"XML declaration and comment around the items", "<?xml version=\"1.0\"?><!-- two commands --><commands><item>echo a</item><item>echo b</item></commands>"},
		{"closing item tag with a space", "<item>echo a</item ><item>echo b</item>"},
		{"self-closing wrapper before the items", "<commands/><item>echo a</item><item>echo b</item>"},
	} {
		t.Run(tc.name+" still recovers", func(t *testing.T) {
			var got []batchExecItem
			if err := decodeToolListArg(tc.raw, &got, "commands"); err != nil {
				t.Fatalf("error: %v", err)
			}
			if len(got) != 2 || got[0].Command != "echo a" || got[1].Command != "echo b" {
				t.Fatalf("got %+v, want echo a, echo b", got)
			}
		})
	}
	t.Run("tags whose name only starts with item are body text, not items", func(t *testing.T) {
		const cmd = `curl -s -d '<order><item-id>5</item-id><items/></order>' http://t/api`
		var got []batchExecItem
		if err := decodeToolListArg("<item>"+cmd+"</item>", &got, "commands"); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 1 || got[0].Command != cmd {
			t.Fatalf("got %+v, want one command %q", got, cmd)
		}
	})
}

// TestDecodeToolListArgUnwrapsArgumentObject covers a model that names the
// argument inside its own value ({"commands":[...]}). The value is decoded as
// the argument, for each tool's element type; before, the object was taken as
// one element with no known fields, which surfaced as an empty command or a
// misleading task error. Only the argument's own name is unwrapped: any other
// one-key object is a single malformed element, and an argv-style
// {"command":[...]} must never become one command per token.
func TestDecodeToolListArgUnwrapsArgumentObject(t *testing.T) {
	t.Run("commands", func(t *testing.T) {
		var got []batchExecItem
		if err := decodeToolListArg(`{"commands":["echo a",{"label":"b","command":"echo b"}]}`, &got, "commands"); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 2 || got[0].Command != "echo a" || got[1].Label != "b" || got[1].Command != "echo b" {
			t.Fatalf("got %+v, want echo a, b:echo b", got)
		}
	})
	t.Run("targets", func(t *testing.T) {
		var got []batchProbeTarget
		if err := decodeToolListArg(`{"targets":[{"url":"http://h/a","parameter":"id"}]}`, &got, "targets"); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 1 || got[0].URL != "http://h/a" || got[0].Parameter != "id" {
			t.Fatalf("got %+v, want one target url=http://h/a parameter=id", got)
		}
	})
	t.Run("tasks", func(t *testing.T) {
		var got []planTaskInput
		if err := decodeToolListArg(`{"Tasks":[{"id":"t1","title":"T1","phase":6,"vuln_class":"sqli"},{"id":"t2","title":"T2","phase":7,"vuln_class":"xss"}]}`, &got, "tasks"); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 2 || got[0].ID != "t1" || got[1].ID != "t2" {
			t.Fatalf("got %+v, want tasks t1, t2", got)
		}
	})
	t.Run("a single command under the argument name", func(t *testing.T) {
		var got []batchExecItem
		if err := decodeToolListArg(`{"commands":"echo solo"}`, &got, "commands"); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 1 || got[0].Command != "echo solo" {
			t.Fatalf("got %+v, want one command echo solo", got)
		}
	})
	t.Run("with an invalid escape inside", func(t *testing.T) {
		var got []batchExecItem
		if err := decodeToolListArg(`{"commands":["grep '\[a\]' f"]}`, &got, "commands"); err != nil {
			t.Fatalf("error: %v", err)
		}
		if len(got) != 1 || got[0].Command != `grep '\[a\]' f` {
			t.Fatalf("got %+v, want one command %q", got, `grep '\[a\]' f`)
		}
	})
	t.Run("a value that does not decode reports its own error", func(t *testing.T) {
		var got []planTaskInput
		err := decodeToolListArg(`{"tasks":[{"id":"t1","title":"T1","phase":"six"}]}`, &got, "tasks")
		if err == nil || !strings.Contains(err.Error(), "phase") {
			t.Fatalf("err = %v, want the phase decode error", err)
		}
	})
	for _, tc := range []struct{ name, raw, argName string }{
		{"argv-style command array", `{"command":["bash","-lc","curl -s http://t/a"]}`, "commands"},
		{"another one-key array", `{"label":["echo a"]}`, "commands"},
		{"the wrong tool's argument name", `{"targets":["echo a"]}`, "commands"},
		{"no argument name given", `{"commands":["echo a"]}`, ""},
	} {
		t.Run(tc.name+" is not unwrapped", func(t *testing.T) {
			var got []batchExecItem
			if err := decodeToolListArg(tc.raw, &got, tc.argName); err != nil {
				return // refused outright: nothing runs
			}
			for _, it := range got {
				if it.Command != "" {
					t.Fatalf("decodeToolListArg(%q) = %+v, want no command taken from the array", tc.raw, got)
				}
			}
		})
	}
}

// TestDecodeToolListArgQuotedItemList covers an <item> list the model sent as a
// single JSON string. The string is the whole argument, so its items are
// recovered instead of the XML text running as one command.
func TestDecodeToolListArgQuotedItemList(t *testing.T) {
	var got []batchExecItem
	if err := decodeToolListArg(`"<item>echo a</item><item>echo b</item>"`, &got, "commands"); err != nil {
		t.Fatalf("error: %v", err)
	}
	if len(got) != 2 || got[0].Command != "echo a" || got[1].Command != "echo b" {
		t.Fatalf("got %+v, want echo a, echo b", got)
	}
}

// TestBatchExecRunsTheCommandNotItsXMLBody is the end-to-end form of the
// <item> anchoring: a single command object whose body holds an <item> element
// must run that command, not the element's text.
func TestBatchExecRunsTheCommandNotItsXMLBody(t *testing.T) {
	ag := newBatchExecAgent(t, true)
	res, err := ag.batchExecTool(map[string]string{
		"commands": `{"label":"xml","command":"echo '<cart><item>echo hijacked</item></cart>'"}`,
	})
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if res.Error != "" {
		t.Fatalf("unexpected tool error: %s", res.Error)
	}
	if n, _ := res.Metadata["ran"].(int); n != 1 {
		t.Errorf("ran=%v want 1 (output:\n%s)", res.Metadata["ran"], res.Output)
	}
	if !strings.Contains(res.Output, "<cart><item>echo hijacked</item></cart>") {
		t.Errorf("output does not show the echoed XML body, so a different command ran:\n%s", res.Output)
	}
}

// TestListToolsUnwrapTheirOwnArgumentObject proves each tool passes its own
// argument name, so {"<name>":[...]} reaches the tool as the list.
func TestListToolsUnwrapTheirOwnArgumentObject(t *testing.T) {
	t.Run("batch_exec commands", func(t *testing.T) {
		ag := newBatchExecAgent(t, true)
		res, err := ag.batchExecTool(map[string]string{"commands": `{"commands":["echo wrap-a","echo wrap-b"]}`})
		if err != nil || res.Error != "" {
			t.Fatalf("batch_exec: err=%v tool error=%q", err, res.Error)
		}
		if n, _ := res.Metadata["ran"].(int); n != 2 {
			t.Fatalf("ran=%v want 2 (output:\n%s)", res.Metadata["ran"], res.Output)
		}
	})
	t.Run("batch_probe targets", func(t *testing.T) {
		ag := newBatchAgent(t, "http://example.test")
		var b strings.Builder
		b.WriteString(`{"targets":[`)
		for i := 0; i < batchProbeMaxTargets+1; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(`{"url":"http://example.test/x","parameter":"id"}`)
		}
		b.WriteString("]}")
		res, err := ag.batchProbeTool(map[string]string{"class": "sqli", "targets": b.String()})
		if err != nil {
			t.Fatalf("unexpected go error: %v", err)
		}
		// Reaching the target-count check proves the whole list was decoded.
		if !strings.Contains(res.Error, "too many targets") {
			t.Fatalf("error = %q, want 'too many targets'", res.Error)
		}
	})
	t.Run("build_plan tasks", func(t *testing.T) {
		a, _ := newCarryOverAgent(t, "/search")
		mustBuildPlan(t, a, `{"tasks":[{"id":"wrapped-sqli","title":"SQLi","phase":6,"vuln_class":"sqli","endpoint":"/search?q=a"}]}`)
		if a.state.Plan.Get("wrapped-sqli") == nil {
			t.Fatalf("task wrapped-sqli missing from plan %s", planIDList(a.state.Plan))
		}
	})
}
