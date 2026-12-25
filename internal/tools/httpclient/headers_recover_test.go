package httpclient

import (
	"context"
	"net/http"
	"net/http/httptest"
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
		{
			name: "value on its own line is trimmed",
			in:   "<Cookie>\n  session=abc\n</Cookie>",
			want: map[string]string{"Cookie": "session=abc"},
			ok:   true,
		},
		{
			name: "non-ASCII space in a value is kept",
			in:   "<X-Forwarded-For>" + string(rune(0xA0)) + "127.0.0.1</X-Forwarded-For>",
			want: map[string]string{"X-Forwarded-For": string(rune(0xA0)) + "127.0.0.1"},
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

// TestExecuteXMLHeadersOverrideSessionAuth covers http_request's explicit-override
// tracking for headers sent in the XML-element dialect. An empty element is the
// deliberate "send this request without that credential" override (used to
// prove broken access control) and must strip the session credential; a value
// must win over it; an unrelated header must leave session auth in place.
func TestExecuteXMLHeadersOverrideSessionAuth(t *testing.T) {
	const ctxID = "xml-override-session-auth"
	SetSessionAuth(ctxID, map[string]string{"Authorization": "Bearer session", "Cookie": "sid=1"})
	defer SetSessionAuth(ctxID, nil)

	type seen struct {
		auth    []string
		cookies []string
	}
	got := make(chan seen, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- seen{auth: r.Header.Values("Authorization"), cookies: r.Header.Values("Cookie")}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cases := []struct {
		name       string
		headers    string
		wantAuth   []string
		wantCookie []string
	}{
		{"empty element strips the session credential", "<Authorization></Authorization>", nil, []string{"sid=1"}},
		{"explicit value wins over the session credential", "<Authorization>Bearer mine</Authorization>", []string{"Bearer mine"}, []string{"sid=1"}},
		{"unrelated header keeps session auth", "<X-Test>1</X-Test>", []string{"Bearer session"}, []string{"sid=1"}},
		{"value on its own line is sent trimmed", "<Cookie>\n  sid=2\n</Cookie>", []string{"Bearer session"}, []string{"sid=2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := executeWithContext(context.Background(), ctxID, nil, nil, map[string]string{"url": srv.URL, "headers": tc.headers})
			if err != nil {
				t.Fatalf("executeWithContext: %v", err)
			}
			if res.Error != "" {
				t.Fatalf("tool error: %s", res.Error)
			}
			s := <-got
			if !reflect.DeepEqual(s.auth, tc.wantAuth) {
				t.Errorf("Authorization = %q, want %q", s.auth, tc.wantAuth)
			}
			if !reflect.DeepEqual(s.cookies, tc.wantCookie) {
				t.Errorf("Cookie = %q, want %q", s.cookies, tc.wantCookie)
			}
		})
	}
}
