package reporting

import (
	"fmt"
	"maps"
	"reflect"
	"strings"
	"testing"
)

// Map order is random, so one call proves nothing. The arguments are copied
// for every call because the order also depends on the map itself.
func TestCollectReconSummaryIsStable(t *testing.T) {
	args := map[string]string{}
	for i := range 12 {
		base := fmt.Sprintf("https://shop.acme.example/%02d", i)
		args[fmt.Sprintf("arg%02d", i)] = strings.Join([]string{base, base + "/b", base + "/c", base + "/d", base + "/e"}, " ")
	}
	collect := func() ReconSummary {
		return CollectReconSummary([]Event{{Type: "tool_call", ToolArgs: maps.Clone(args)}})
	}
	first := collect()
	if len(first.URLs) != 50 {
		t.Fatalf("got %d URLs, want the limit of 50 so that the order matters", len(first.URLs))
	}
	for range 100 {
		if next := collect(); !reflect.DeepEqual(next, first) {
			t.Fatalf("the same events gave two summaries:\n%v\n%v", first, next)
		}
	}
}

func TestCollectReconSummaryKeepsTextsApart(t *testing.T) {
	for name, evt := range map[string]Event{
		"arguments":        {ToolArgs: map[string]string{"cvss": "8.2", "description": "A valid token is exposed"}},
		"output and error": {Output: "resolved shop.acme.example", Error: "A timeout occurred"},
		"content":          {ToolArgs: map[string]string{"host": "shop.acme.example"}, Content: "NS lookup finished"},
	} {
		t.Run(name, func(t *testing.T) {
			evt.Type = "tool_result"
			for range 50 {
				evt.ToolArgs = maps.Clone(evt.ToolArgs)
				if got := CollectReconSummary([]Event{evt}).DNSRecords; len(got) != 0 {
					t.Fatalf("DNS records = %q, want none: no text holds a record", got)
				}
			}
		})
	}

	got := CollectReconSummary([]Event{{
		Type:     "tool_call",
		ToolArgs: map[string]string{"command": "echo 'shop.acme.example. 300 IN A 192.0.2.7'"},
		Output:   "mail.acme.example. 300 IN MX 10 mx.acme.example.",
	}}).DNSRecords
	want := []string{"mail.acme.example. MX 10 mx.acme.example.", "shop.acme.example. A 192.0.2.7'"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DNS records = %q, want %q", got, want)
	}
}
