package httpclient

import (
	"regexp"
	"strings"
)

// Some models, when invoked through native (structured) tool calling, fall back
// to the XML tool dialect they were trained on and serialize the "headers"
// argument as one XML element per header —
//
//	<Content-Type>application/json</Content-Type><X-Forwarded-For>127.0.0.1</X-Forwarded-For>
//
// instead of the documented JSON object. Strict json.Unmarshal rejects that with
// "invalid character '<'", wasting a tool round-trip on the retry. RecoverXMLHeaders
// reconstructs the intended map from that dialect so callers can accept it after
// their strict JSON parse fails. It is the headers-map sibling of the list-argument
// recovery added in #957/#958 (see internal/agent/tool_list_arg.go).
//
// xmlHeaderTagRe matches one <Name>value</Name> element. The name must start with
// a letter and then allows the RFC 7230 token characters a header field-name uses
// in practice (letters, digits, '-', '_'). The value is captured non-greedily and
// may span newlines. The closing name is captured separately and checked for
// equality by the caller, since RE2 has no backreferences.
var xmlHeaderTagRe = regexp.MustCompile(`(?s)<\s*([A-Za-z][A-Za-z0-9_-]*)\s*>(.*?)<\s*/\s*([A-Za-z][A-Za-z0-9_-]*)\s*>`)

// RecoverXMLHeaders parses the XML-element header dialect described above into a
// string-valued map. It returns ok=false (and a nil map) for anything that is not
// unambiguously that dialect, so a caller whose strict JSON parse already failed
// keeps its original, more precise error rather than acting on a guess:
//
//   - input that does not begin with '<' (so valid or merely-malformed JSON is
//     never misread as headers),
//   - no complete <Name>…</Name> element,
//   - an opening/closing tag-name mismatch, or
//   - any non-whitespace text outside the elements (a sign the input is something
//     other than a plain run of header elements).
//
// Valid JSON always begins with '{' (or whitespace then '{'), so this never runs
// on well-formed input and never changes behavior for it.
func RecoverXMLHeaders(raw string) (map[string]string, bool) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "<") {
		return nil, false
	}
	matches := xmlHeaderTagRe.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return nil, false
	}
	out := make(map[string]string, len(matches))
	pos := 0
	for _, m := range matches {
		// Reject anything other than whitespace between the previous element
		// and this one (and before the first element).
		if strings.TrimSpace(s[pos:m[0]]) != "" {
			return nil, false
		}
		openName := s[m[2]:m[3]]
		closeName := s[m[6]:m[7]]
		if !strings.EqualFold(openName, closeName) {
			return nil, false
		}
		// Trim the surrounding ASCII whitespace: a model that puts the value on
		// its own line means the value, and net/http refuses a header value
		// that still carries the newline. Only ASCII is trimmed, as net/http
		// does, so a deliberate non-ASCII space in a probe value is kept.
		out[openName] = strings.Trim(xmlEntityUnescaper.Replace(s[m[4]:m[5]]), " \t\r\n")
		pos = m[1]
	}
	// Reject trailing non-whitespace after the last element.
	if strings.TrimSpace(s[pos:]) != "" {
		return nil, false
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// xmlEntityUnescaper reverses the five standard XML entities a model emits when it
// escapes a header value. Kept in sync with the list-argument recovery's unescaper
// (internal/agent/tool_list_arg.go); strings.NewReplacer makes a single
// non-overlapping pass, so "&amp;lt;" decodes to "&lt;", not "<".
var xmlEntityUnescaper = strings.NewReplacer(
	"&lt;", "<",
	"&gt;", ">",
	"&quot;", `"`,
	"&apos;", "'",
	"&#39;", "'",
	"&amp;", "&",
)
