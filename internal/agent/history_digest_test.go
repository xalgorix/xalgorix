package agent

import (
	"fmt"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/llm"
)

func toolTurn(id, name, arguments, result string) []llm.Message {
	return []llm.Message{
		{Role: "assistant", ToolCalls: []llm.MessageToolCall{{ID: id, Function: llm.MessageToolFunction{Name: name, Arguments: arguments}}}},
		{Role: "tool", ToolCallID: id, Content: fmt.Sprintf("Tool '%s' result:\n%s", name, result)},
	}
}

// summarizeAgain does what pruning does to an earlier summary.
func summarizeAgain(digest string, later ...llm.Message) string {
	message := llm.Message{Role: "user", Content: prunedPrefix + " 60 older messages were compacted to save context space.]\n\n## Compacted History\n" +
		digest + "\n\n## Your Saved Notes\n- not a finding: vulnerable\n\nYou are still in the MIDDLE of your scan."}
	return compactMessages(append([]llm.Message{message}, later...), nil)
}

func TestSummaryKeepsWhatWasFound(t *testing.T) {
	msgs := []llm.Message{{Role: "user", Content: operatorMessagePrefix + "Also test the partner login,\nbut leave /billing alone."}}
	msgs = append(msgs, toolTurn("c1", "terminal_execute", `{"command":"sqlmap -u 'https://app.test/item?id=1' --batch"}`,
		"HTTP/1.1 200 OK\nParameter: id (GET) is vulnerable. Type: UNION query")...)
	msgs = append(msgs, toolTurn("c2", "read_skill", `{"name":"xss"}`, "Reflected XSS is a vulnerability where input is exposed")...)
	msgs = append(msgs, toolTurn("c3", "terminal_execute", `{"command":"curl -s https://app.test/about"}`,
		"The parameter does not appear to be injectable")...)
	msgs = append(msgs, llm.Message{Role: "user", Content: "⚠️ Test for SQL injection and XSS before you finish."})

	digest := compactMessages(msgs, nil)
	for round := 0; round < 4; round++ {
		for _, want := range []string{
			"Parameter: id (GET) is vulnerable. Type: UNION query [terminal_execute sqlmap -u 'https://app.test/item?id=1' --batch]",
			"- Also test the partner login, but leave /billing alone.",
			"- terminal_execute (×2)", "- https://app.test/about",
		} {
			if strings.Count(digest, want) != 1 {
				t.Fatalf("round %d: %q is in the summary %d times:\n%s", round, want, strings.Count(digest, want), digest)
			}
		}
		for _, noise := range []string{"Tool 'terminal_execute' result", "Reflected XSS", "before you finish", "not a finding", "injectable"} {
			if strings.Contains(digest, noise) {
				t.Fatalf("round %d: %q is not a finding:\n%s", round, noise, digest)
			}
		}
		digest = summarizeAgain(digest)
	}
}

// A result that was already shortened is read from the archive.
func TestSummaryReadsArchivedResults(t *testing.T) {
	stub := llm.Message{Role: "tool", ToolCallID: "c1",
		Content: "Tool 'terminal_execute' result: " + archiveStubPrefix + "to_000007 — full original retrievable]\nHead: Tool 'terminal_execute' result:\n<html>"}
	call := toolTurn("c1", "terminal_execute", `{"command":"curl https://app.test/x"}`, "")[0]
	archived := func(id string) (string, bool) {
		return "<html>\n" + strings.Repeat("filler\n", 200) + "uid=33(www-data) gid=33(www-data)", id == "to_000007"
	}
	digest := compactMessages([]llm.Message{call, stub}, archived)
	if want := "- uid=33(www-data) gid=33(www-data) [terminal_execute curl https://app.test/x → to_000007]"; !strings.Contains(digest, want) {
		t.Fatalf("want %q in:\n%s", want, digest)
	}
}

// The summary stays small, and noise cannot push a proven bug out.
func TestSummaryIsBounded(t *testing.T) {
	msgs := toolTurn("p", "terminal_execute", `{"command":"curl https://app.test/p"}`, "SQL injection confirmed on id")
	for i := 0; i < 200; i++ {
		msgs = append(msgs, toolTurn(fmt.Sprint("c", i), "terminal_execute", fmt.Sprintf(`{"command":"curl https://app.test/%d"}`, i),
			fmt.Sprintf("possible injection number %d %s", i, strings.Repeat("x", 500)))...)
	}
	digest := compactMessages(msgs, nil)
	if !strings.Contains(digest, "SQL injection confirmed on id") || !strings.Contains(digest, "number 199 ") {
		t.Errorf("the proven bug and the newest line must stay:\n%.600s", digest)
	}
	if n := strings.Count(digest, "injection"); n > digestMaxFindings {
		t.Errorf("%d findings, want at most %d", n, digestMaxFindings)
	}
	if len(digest) > 16000 {
		t.Errorf("summary is %d bytes", len(digest))
	}
}

func TestShortenedMessageKeepsItsArchiveID(t *testing.T) {
	content := "Tool 'terminal_execute' result:\n" + strings.Repeat("a", maxRecentMsgBytes) + "\n" + archiveToolResultMarker("to_000042")
	if got := trimRecentMessage(content); !strings.Contains(got, `read_tool_output(id="to_000042")`) || len(got) > maxRecentMsgBytes+300 {
		t.Errorf("shortened to %d bytes: %.200q", len(got), got[max(0, len(got)-200):])
	}
	if got := trimRecentMessage("short"); got != "short" {
		t.Errorf("a short message changed: %q", got)
	}
}
