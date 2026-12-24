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
	want := []string{"mail.acme.example. MX 10 mx.acme.example.", "shop.acme.example. A 192.0.2.7"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DNS records = %q, want %q", got, want)
	}
}

func TestDNSRecords(t *testing.T) {
	longText := `"v=DKIM1; k=rsa; p=` + strings.Repeat("A", 200) + `"`
	for _, tt := range []struct{ name, in, want string }{
		{"dig", "example.com.\t\t64\tIN\tA\t192.0.2.7\nexample.com.\t\t64\tIN\tA\t192.0.2.8\n",
			"example.com. A 192.0.2.7|example.com. A 192.0.2.8"},
		{"IPv6", "example.com. 300 IN AAAA 2001:db8::1", "example.com. AAAA 2001:db8::1"},
		{"names", "www.example.com. 300 IN CNAME example.com.\nexample.com. 300 IN NS ns1.example.com.",
			"www.example.com. CNAME example.com.|example.com. NS ns1.example.com."},
		{"mail", "example.com. 300 IN MX 10 mail.example.com.\nexample.org. 300 IN MX 0 .",
			"example.com. MX 10 mail.example.com.|example.org. MX 0 ."},
		{"start of authority", "example.com. 300 IN SOA ns1.example.com. admin.example.com. 2024010101 3600 900 604800 86400",
			"example.com. SOA ns1.example.com. admin.example.com. 2024010101 3600 900 604800 86400"},
		{"start of authority on several lines", "example.com. 300 IN SOA ns1.example.com. admin.example.com. (\n\t2024010101 ; serial",
			"example.com. SOA ns1.example.com. admin.example.com."},
		{"text", `example.com. 300 IN TXT "v=spf1 -all" "say \"hi\""`, `example.com. TXT "v=spf1 -all" "say \"hi\""`},
		{"long text", "example.com. 300 IN TXT " + longText, "example.com. TXT " + longText[:157] + "..."},
		{"names with an underscore or a star", "_dmarc.example.com. 300 IN TXT \"v=DMARC1\"\n*.example.com. 300 IN A 192.0.2.7",
			`_dmarc.example.com. TXT "v=DMARC1"|*.example.com. A 192.0.2.7`},
		{"short form", "shop.example.com a 192.0.2.7", "shop.example.com A 192.0.2.7"},
		{"printed by a script", "shop.example.com A ['192.0.2.7', '192.0.2.8']", "shop.example.com A 192.0.2.7"},
		{"record after a sentence on the same line", "shop.example.com a record: shop.example.com. 300 IN A 192.0.2.7", "shop.example.com. A 192.0.2.7"},
		{"text after the value", "example.com. A 192.0.2.7 token=SECRET\nexample.com. NS ns1.example.com. SECRET\nexample.com. TXT \"a\" SECRET",
			`example.com. A 192.0.2.7|example.com. NS ns1.example.com.|example.com. TXT "a"`},

		{"sentence", "Logged in at shop.example.com a session token was returned: SECRET", ""},
		{"sentence for every type", "shop.example.com ns lookup SECRET\nshop.example.com mx 10 SECRET\nshop.example.com cname SECRET\n" +
			"shop.example.com txt SECRET\nshop.example.com soa SECRET SECRET\nshop.example.com aaaa SECRET", ""},
		{"signed token", "shop.example.com ns eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.dBjftJeZ4CVP", ""},
		{"value on the next line", "CVSS 8.2\nA valid token is exposed", ""},
		{"question section", ";example.com.\t\tIN\tA\n\n;; ANSWER SECTION:\n;; SERVER: 192.0.2.53", ""},
		{"address on the next line", ";example.com.\t\tIN\tA\n192.0.2.7 replied", ""},
		{"number as the name", "8.2 A 192.0.2.7\n1.18.0 A 192.0.2.7", ""},
		{"address of the wrong type", "example.com. A 2001:db8::1\nexample.com. AAAA 192.0.2.7\nexample.com. A 999.1.1.1", ""},
		{"address with a zone", "example.com. AAAA fe80::1%SECRET", ""},
		{"no value", "example.com. 300 IN A ", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := strings.Join(DNSRecords(tt.in), "|"); got != tt.want {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}
