package llm

import "testing"

// Some deepseek-chat builds emit the DSML namespace marker with DOUBLE bars
// (<｜｜DSML｜｜invoke ...>) rather than the single-bar form dsmlTagRe was
// written for. With single-bar-only matching, the double-bar wrapper survives
// normalizeFormat, ParseToolCalls returns nothing, and every turn is counted as
// "no tool call" until the scan is force-stopped. The marker count must not
// matter: one or more bars on each side should normalize identically.
func TestParseToolCalls_DSMLDoubleBar(t *testing.T) {
	content := "<｜｜DSML｜｜function_calls>\n" +
		"<｜｜DSML｜｜invoke name=\"terminal_execute\">\n" +
		"<｜｜DSML｜｜parameter name=\"command\" string=\"true\">id</｜｜DSML｜｜parameter>\n" +
		"</｜｜DSML｜｜invoke>\n" +
		"</｜｜DSML｜｜function_calls>"

	calls := ParseToolCalls(content)
	if len(calls) != 1 {
		t.Fatalf("expected 1 tool call from double-bar DSML, got %d: %+v", len(calls), calls)
	}
	if calls[0].Name != "terminal_execute" {
		t.Errorf("name = %q, want terminal_execute", calls[0].Name)
	}
	if got := calls[0].Args["command"]; got != "id" {
		t.Errorf("command = %q, want %q", got, "id")
	}
}

// Single-bar form must keep working (regression guard for the existing case).
func TestParseToolCalls_DSMLSingleBarStillWorks(t *testing.T) {
	content := "<｜DSML｜function_calls>\n" +
		"<｜DSML｜invoke name=\"terminal_execute\">\n" +
		"<｜DSML｜parameter name=\"command\" string=\"true\">id</｜DSML｜parameter>\n" +
		"</｜DSML｜invoke>\n" +
		"</｜DSML｜function_calls>"

	calls := ParseToolCalls(content)
	if len(calls) != 1 || calls[0].Name != "terminal_execute" || calls[0].Args["command"] != "id" {
		t.Fatalf("single-bar DSML parse regressed: %+v", calls)
	}
}
