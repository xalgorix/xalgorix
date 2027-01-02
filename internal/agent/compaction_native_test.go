package agent

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/xalgord/xalgorix/v4/internal/llm"
)

// Under XALGORIX_NATIVE_TOOL_CALLS the assistant's invocation lives in
// msg.ToolCalls (not Content) and tool results come back as role:"tool", so the
// compaction digest must read both — otherwise "Tools Executed" and
// "Key Findings"/"Errors" are silently empty on exactly the mode prod runs.
func TestCompactMessagesNativeToolCalls(t *testing.T) {
	msgs := []llm.Message{
		{Role: "assistant", Content: "", ToolCalls: []llm.MessageToolCall{
			{ID: "c1", Type: "function", Function: llm.MessageToolFunction{Name: "http_request", Arguments: `{"url":"x"}`}},
		}},
		{Role: "tool", ToolCallID: "c1", Content: "SQL injection confirmed on the id parameter via a UNION payload"},
		{Role: "assistant", Content: "", ToolCalls: []llm.MessageToolCall{
			{ID: "c2", Type: "function", Function: llm.MessageToolFunction{Name: "terminal_execute"}},
		}},
		{Role: "tool", ToolCallID: "c2", Content: "error: connection reset by peer while probing /admin"},
	}

	digest := compactMessages(msgs, nil)

	if !strings.Contains(digest, "http_request") || !strings.Contains(digest, "terminal_execute") {
		t.Errorf("native tool tally missing from digest:\n%s", digest)
	}
	if !strings.Contains(digest, "### Key Findings") || !strings.Contains(strings.ToLower(digest), "sql injection confirmed") {
		t.Errorf("finding from role:tool result missing from digest:\n%s", digest)
	}
	if !strings.Contains(digest, "### Errors Encountered") || !strings.Contains(digest, "connection reset by peer") {
		t.Errorf("error from role:tool result missing from digest:\n%s", digest)
	}
}

// Regression: the XML dialect (assistant <function=…> text + role:"user" tool
// results) must keep working after the native-mode fix.
func TestCompactMessagesXMLDialectStillWorks(t *testing.T) {
	msgs := []llm.Message{
		{Role: "assistant", Content: "<function=sqlmap>\n{\"target\":\"x\"}\n</function>"},
		{Role: "user", Content: "Reflected XSS found in the search parameter q on /results"},
	}

	digest := compactMessages(msgs, nil)

	if !strings.Contains(digest, "sqlmap") {
		t.Errorf("XML-dialect tool tally missing:\n%s", digest)
	}
	if !strings.Contains(strings.ToLower(digest), "reflected xss found") {
		t.Errorf("finding from role:user result missing:\n%s", digest)
	}
}

// messageBytes must count the native tool-call payload (name + JSON arguments),
// which lives in structured fields rather than Content, so the compaction byte
// budget is not under-measured under native tool calls.
func TestMessageBytesCountsToolCalls(t *testing.T) {
	m := llm.Message{
		Role:    "assistant",
		Content: "ab",
		ToolCalls: []llm.MessageToolCall{
			{Function: llm.MessageToolFunction{Name: "x", Arguments: `{"a":1}`}},
		},
	}
	want := len("ab") + len("x") + len(`{"a":1}`) // 2 + 1 + 7 = 10
	if got := messageBytes(m); got != want {
		t.Fatalf("messageBytes = %d, want %d", got, want)
	}

	plain := llm.Message{Role: "user", Content: "hello"}
	if got := messageBytes(plain); got != len("hello") {
		t.Fatalf("messageBytes(plain) = %d, want %d", got, len("hello"))
	}
}

// trimToValidUTF8 (used by the prune/force-prune truncation sites) must never
// leave a split multibyte rune — important once non-Latin output
// (XALGORIX_LANGUAGE=zh-CN) can reach the truncation boundary.
func TestTrimToValidUTF8RuneSafe(t *testing.T) {
	s := strings.Repeat("é", 10) // 'é' is 2 bytes → 20 bytes total

	// A byte cap that lands mid-rune must back off to a full-rune boundary.
	got := trimToValidUTF8(s, 5)
	if !utf8.ValidString(got) {
		t.Fatalf("trimToValidUTF8 produced invalid UTF-8: %q", got)
	}
	if len(got) > 5 {
		t.Fatalf("trimToValidUTF8 returned %d bytes, must be <= 5", len(got))
	}
	if got != "éé" { // 4 bytes — the last whole rune that fits under 5
		t.Fatalf("trimToValidUTF8 = %q, want %q", got, "éé")
	}

	// A cap at or above the length returns the string unchanged.
	if got := trimToValidUTF8(s, len(s)); got != s {
		t.Fatalf("trimToValidUTF8 at full length altered the string")
	}
}
