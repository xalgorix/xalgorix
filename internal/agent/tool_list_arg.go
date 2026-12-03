// Package agent — tool_list_arg.go makes the JSON-array arguments of the agent's
// list-valued tools (batch_exec "commands", batch_probe "targets", build_plan
// "tasks") tolerant of the one malformed shape the model reliably produces under
// native tool calls: the list elements wrapped in the XML dialect's
// <item>...</item> tags.
//
// With native tool calls each argument arrives as a JSON string the model writes
// freehand. A model drilled on the XML tool dialect often fills a list-valued
// argument with that dialect's list serialization — <item>cmd a</item><item>cmd
// b</item> — instead of a JSON array. The strict json.Unmarshal then rejects it
// ("invalid character '<'") and the whole call is wasted: a round trip spent,
// nothing run. These tools exist to save round trips (batch_exec/batch_probe) or
// to let the scan progress at all (build_plan), so the failure defeats their
// purpose; it was a large share of batch_exec calls in practice.
//
// decodeToolListArg keeps the strict parse as the fast path (a well-formed array
// is untouched and pays nothing) and only on failure attempts recovery: rebuild a
// JSON array from the <item> payloads, unwrap a one-key object around the array,
// or wrap a lone element the model passed without its enclosing array. The
// destination's element type governs how each
// payload is decoded, so one helper serves string items, string-or-object items
// and object items alike. On total failure it returns the original strict-parse
// error, so each caller's own message and the existing error contract are
// unchanged.
package agent

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// itemTagRe matches one <item>...</item> element: case-insensitive, any
// attributes, payload may span newlines. It captures the inner payload.
var itemTagRe = regexp.MustCompile(`(?is)<item\b[^>]*>(.*?)</item>`)

// itemOpenOrCloseTagRe finds any <item ...> or </item> tag. One inside a payload
// or between elements means the items are nested or unbalanced, so the payload
// boundaries are a guess and the recovery is refused.
var itemOpenOrCloseTagRe = regexp.MustCompile(`(?i)</?item\b`)

// listWrapperTagRe matches one bare open or close tag of a wrapper element the
// model may put around its items, such as <commands> or </tasks>.
var listWrapperTagRe = regexp.MustCompile(`</?[A-Za-z][\w:.-]*(?:\s[^<>]*)?>`)

// xmlEntityUnescaper reverses the five standard XML entities a model uses when it
// escapes shell metacharacters inside an <item> payload. It is deliberately
// narrower than the html.UnescapeString the XML tool parser applies to whole
// parameter values: a shell command can contain a bare "&..." run that the HTML
// unescaper would mangle (e.g. "?a=1&amp=2"), so only the five fixed "&...;"
// forms are reversed. A single-pass replacer never re-scans its own output, so
// there is no double-unescaping.
var xmlEntityUnescaper = strings.NewReplacer(
	"&lt;", "<",
	"&gt;", ">",
	"&quot;", `"`,
	"&apos;", "'",
	"&#39;", "'",
	"&amp;", "&",
)

// decodeToolListArg unmarshals a JSON-array argument into dst, a pointer to a
// slice. It tries the raw value as-is first; only if that fails does it attempt
// to recover the <item>-wrapped form, a single element passed without its
// enclosing array, then an invalid-escape repair. On success dst holds the
// decoded slice and the return is nil;
// otherwise the original strict-parse error is returned and dst must not be used.
func decodeToolListArg(raw string, dst any) error {
	raw = strings.TrimSpace(raw)
	strictErr := json.Unmarshal([]byte(raw), dst)
	if strictErr == nil {
		return nil
	}
	// Recovery 1: the model wrapped each element in <item>...</item> tags. Only
	// an argument that is nothing but those elements qualifies (see
	// itemTagStrings), so an XML body inside a JSON command is never mined for
	// <item> text.
	if arr, ok := itemTagsToJSONArray(raw); ok {
		if json.Unmarshal(arr, dst) == nil {
			return nil
		}
	}
	// Recovery 2: the model wrapped the array in a one-key object, or passed a
	// single element (one command string, or one target object) without the
	// enclosing array.
	if decodeJSONListShapes(raw, dst) {
		return nil
	}
	// Recovery 3: the model wrote a valid array/object but over-escaped a shell,
	// regex or XML metacharacter inside a string (e.g. \[ in an XXE DOCTYPE),
	// which JSON rejects as an invalid escape. Rewrite each invalid \X to a
	// literal backslash and retry the array parse and the recovery-2 shapes.
	if repaired, changed := repairJSONStringEscapes(raw); changed {
		if json.Unmarshal([]byte(repaired), dst) == nil {
			return nil
		}
		if decodeJSONListShapes(repaired, dst) {
			return nil
		}
	}
	return strictErr
}

// decodeJSONListShapes decodes the two JSON-shaped near-misses of a list
// argument into dst: a one-key object around the array ({"commands":[...]}),
// whose array is decoded, and a lone element without its array, which is
// wrapped. A one-key object around an array is never also tried as a single
// element: no element type of these tools is such an object, and decoding it
// as one would yield an empty element instead of an error.
func decodeJSONListShapes(s string, dst any) bool {
	if arr, ok := singleKeyArrayValue(s); ok {
		return json.Unmarshal(arr, dst) == nil
	}
	if isLikelySingleJSONElement(s) {
		return json.Unmarshal([]byte("["+s+"]"), dst) == nil
	}
	return false
}

// singleKeyArrayValue returns the array value of a JSON object with exactly one
// key whose value is an array, e.g. the array in {"commands":["id"]}.
func singleKeyArrayValue(s string) ([]byte, bool) {
	if s == "" || s[0] != '{' {
		return nil, false
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(s), &obj) != nil || len(obj) != 1 {
		return nil, false
	}
	for _, v := range obj {
		if v = bytes.TrimSpace(v); len(v) > 0 && v[0] == '[' {
			return v, true
		}
	}
	return nil, false
}

// itemTagStrings returns the XML-unescaped, trimmed payload of each non-empty
// <item> element in raw, or ok=false when raw is not the XML dialect's list
// form. It is the raw list a model produced with that element form; callers
// shape it as they need (a JSON array for a typed slice, or a plain string
// list).
//
// Like httpclient.RecoverXMLHeaders, it accepts only input that is
// unambiguously that form: it must begin with '<', and outside the <item>
// elements there may be only whitespace and bare wrapper tags (<commands>,
// </tasks>). Anything else, such as a JSON value or a shell command that merely
// contains an XML body with <item> elements in it, is refused, because taking
// the item text out of it would run or record something the model never wrote
// as an element. Nested or unbalanced <item> tags are refused for the same
// reason.
func itemTagStrings(raw string) ([]string, bool) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "<") {
		// Cheap early exit for JSON and plain text; the leading-gap check
		// below refuses such input too.
		return nil, false
	}
	matches := itemTagRe.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(matches))
	pos := 0
	for _, m := range matches {
		payload := s[m[2]:m[3]]
		if !onlyListWrapperTags(s[pos:m[0]]) || itemOpenOrCloseTagRe.MatchString(payload) {
			return nil, false
		}
		if p := strings.TrimSpace(xmlEntityUnescaper.Replace(payload)); p != "" {
			out = append(out, p)
		}
		pos = m[1]
	}
	if !onlyListWrapperTags(s[pos:]) || len(out) == 0 {
		return nil, false
	}
	return out, true
}

// onlyListWrapperTags reports whether gap, the text between (or around) <item>
// elements, holds nothing but whitespace and wrapper tags other than <item>.
func onlyListWrapperTags(gap string) bool {
	if itemOpenOrCloseTagRe.MatchString(gap) {
		return false
	}
	return strings.TrimSpace(listWrapperTagRe.ReplaceAllString(gap, "")) == ""
}

// itemTagsToJSONArray rebuilds a JSON array from the <item> payloads in raw, or
// ok=false when there is none. Each payload is kept verbatim when it already
// reads as a JSON object, array or string and is otherwise JSON-encoded as a
// plain string, so an <item>{"url":...}</item> object and an <item>curl
// ...</item> command each land as the element type the destination slice expects.
func itemTagsToJSONArray(raw string) ([]byte, bool) {
	payloads, ok := itemTagStrings(raw)
	if !ok {
		return nil, false
	}
	elems := make([]string, 0, len(payloads))
	for _, payload := range payloads {
		if isStructuralJSON(payload) {
			elems = append(elems, payload)
			continue
		}
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, false
		}
		elems = append(elems, string(encoded))
	}
	return []byte("[" + strings.Join(elems, ",") + "]"), true
}

// isStructuralJSON reports whether s begins like a JSON object, array or string
// AND parses as valid JSON — the forms an <item> payload is kept verbatim as,
// rather than re-quoted into a plain string element.
func isStructuralJSON(s string) bool {
	if s == "" {
		return false
	}
	switch s[0] {
	case '{', '[', '"':
		return json.Valid([]byte(s))
	}
	return false
}

// isLikelySingleJSONElement reports whether raw is a single JSON object or string
// (not an array) — a lone element the model passed without the enclosing array.
func isLikelySingleJSONElement(raw string) bool {
	if raw == "" {
		return false
	}
	switch raw[0] {
	case '{', '"':
		return json.Valid([]byte(raw))
	}
	return false
}

// repairJSONStringEscapes rewrites invalid JSON string escapes into a literal
// backslash. Writing a shell command freehand, the model often leaves a
// backslash before a regex/glob/XML metacharacter (\[ \] \. \( ...) or an XML
// DOCTYPE's internal subset; JSON allows a backslash only before " \ / b f n r t
// or u+4hex and refuses the rest, so the whole list argument is rejected. Each
// invalid \X (plus a trailing backslash, and \u not followed by four hex digits)
// becomes \\X, which parses back to the literal backslash the model meant. Only
// backslashes inside strings are touched, and changed is false when the input
// holds no invalid escape, so a well-formed value is never altered.
func repairJSONStringEscapes(s string) (string, bool) {
	var b strings.Builder
	b.Grow(len(s) + 16)
	bs := []byte(s)
	inString, changed := false, false
	for i := 0; i < len(bs); i++ {
		c := bs[i]
		if !inString {
			b.WriteByte(c)
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			b.WriteByte(c)
			inString = false
			continue
		}
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		// c is a backslash inside a string: inspect the escaped byte.
		if i+1 >= len(bs) {
			b.WriteByte('\\')
			b.WriteByte('\\')
			changed = true
			continue
		}
		switch n := bs[i+1]; n {
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			b.WriteByte('\\')
			b.WriteByte(n)
			i++
		case 'u':
			if i+6 <= len(bs) && isHexByte(bs[i+2]) && isHexByte(bs[i+3]) && isHexByte(bs[i+4]) && isHexByte(bs[i+5]) {
				b.WriteByte('\\')
				b.Write(bs[i+1 : i+6])
				i += 5
			} else {
				b.WriteByte('\\')
				b.WriteByte('\\')
				b.WriteByte(n)
				i++
				changed = true
			}
		default:
			b.WriteByte('\\')
			b.WriteByte('\\')
			b.WriteByte(n)
			i++
			changed = true
		}
	}
	return b.String(), changed
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}
