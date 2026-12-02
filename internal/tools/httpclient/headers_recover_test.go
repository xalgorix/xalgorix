package httpclient

import (
	"net/http"
	"reflect"
	"testing"
)

func TestRecoverXMLHeaders(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want map[string]string
		ok   bool
	}{
		{
			name: "single header element",
			in:   "<Cookie>session=abc123</Cookie>",
			want: map[string]string{"Cookie": "session=abc123"},
			ok:   true,
		},
		{
			name: "multiple elements concatenated",
			in:   "<Content-Type>application/json</Content-Type><X-Forwarded-For>127.0.0.1</X-Forwarded-For>",
			want: map[string]string{"Content-Type": "application/json", "X-Forwarded-For": "127.0.0.1"},
			ok:   true,
		},
		{
			name: "whitespace and newlines between elements",
			in:   "<Accept>*/*</Accept>\n  <Authorization>Bearer t0ken</Authorization>",
			want: map[string]string{"Accept": "*/*", "Authorization": "Bearer t0ken"},
			ok:   true,
		},
		{
			name: "underscore and digits in name, leading space",
			in:   "  <X_Trace_7>on</X_Trace_7>",
			want: map[string]string{"X_Trace_7": "on"},
			ok:   true,
		},
		{
			name: "entity-escaped value is unescaped",
			in:   "<X-Expr>a &lt; b &amp;&amp; c &gt; d</X-Expr>",
			want: map[string]string{"X-Expr": "a < b && c > d"},
			ok:   true,
		},
		{
			name: "empty value preserved (deliberate blank override)",
			in:   "<Authorization></Authorization>",
			want: map[string]string{"Authorization": ""},
			ok:   true,
		},
		// Rejections — the caller keeps its original strict-JSON error.
		{name: "valid JSON object", in: `{"Content-Type":"application/json"}`, ok: false},
		{name: "plain string, no tags", in: "not-json", ok: false},
		{name: "opening/closing name mismatch", in: "<Cookie>x</Session>", ok: false},
		{name: "junk between elements", in: "<A>1</A> garbage <B>2</B>", ok: false},
		{name: "trailing junk after element", in: "<A>1</A> trailing", ok: false},
		{name: "unterminated element", in: "<Cookie>x", ok: false},
		{name: "empty string", in: "", ok: false},
		{name: "starts with angle but not an element", in: "<<<", ok: false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := RecoverXMLHeaders(c.in)
			if ok != c.ok {
				t.Fatalf("ok = %v, want %v (got map %v)", ok, c.ok, got)
			}
			if ok && !reflect.DeepEqual(got, c.want) {
				t.Fatalf("map = %#v, want %#v", got, c.want)
			}
			if !ok && got != nil {
				t.Fatalf("expected nil map on failure, got %#v", got)
			}
		})
	}
}

// applyHeaders must accept the XML-element dialect and apply it like JSON.
func TestApplyHeadersRecoversXMLDialect(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.test/", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	in := "<Cookie>session=abc123</Cookie><X-Forwarded-For>127.0.0.1</X-Forwarded-For>"
	if err := applyHeaders(req, in); err != nil {
		t.Fatalf("applyHeaders on XML dialect: %v", err)
	}
	if got := req.Header.Get("Cookie"); got != "session=abc123" {
		t.Errorf("Cookie = %q, want %q", got, "session=abc123")
	}
	if got := req.Header.Get("X-Forwarded-For"); got != "127.0.0.1" {
		t.Errorf("X-Forwarded-For = %q, want %q", got, "127.0.0.1")
	}
}

// Genuinely malformed input (not the XML dialect) still returns the strict error.
func TestApplyHeadersStillRejectsMalformed(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://example.test/", nil)
	if err := applyHeaders(req, "not-json"); err == nil {
		t.Fatal("expected error for non-JSON, non-XML headers input")
	}
}
