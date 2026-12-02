// Package agent — plan_flex_types.go makes build_plan's per-task scalar fields
// tolerant of the shapes a model emits when it serializes tool arguments freehand
// under native tool calling. The structured decode (decodeToolListArg) already
// recovers the array envelope (the <item> dialect, a single un-arrayed element,
// over-escaped strings); these field types recover the two inner-value leaks that
// survive that and still rejected the whole plan with a type error:
//
//   - phase emitted as a quoted integer ("phase":"6") instead of a number, and
//   - depends_on emitted as a single id, null, or an empty object (the last from
//     an empty <depends_on></depends_on> element) instead of a string array.
//
// Each type's UnmarshalJSON keeps the well-formed shape as its fast path, so a
// correct plan decodes exactly as before; only an off-shape value is coerced,
// never fabricated. An unrecoverable value (e.g. a non-numeric phase) still
// returns an error, so a genuinely broken plan is reported back to the model to
// self-correct rather than silently distorted — matching build_plan's existing
// "report, don't crash the loop" contract.
package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// flexInt is an int that also accepts a JSON string wrapping an integer ("6") or
// a whole-valued float (6.0). An empty string or null decodes to 0, which
// clampPhase lifts into the valid 1-22 methodology range.
type flexInt int

func (f *flexInt) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		*f = 0
		return nil
	}
	if b[0] != '"' {
		// A JSON number — the well-formed shape.
		var n int
		if err := json.Unmarshal(b, &n); err == nil {
			*f = flexInt(n)
			return nil
		}
		// A whole-valued float like 6.0.
		var fl float64
		if err := json.Unmarshal(b, &fl); err != nil {
			return err
		}
		*f = flexInt(int(fl))
		return nil
	}
	// A string-wrapped integer like "6".
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	s = strings.TrimSpace(s)
	if s == "" {
		*f = 0
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return fmt.Errorf("phase %q is not an integer", s)
	}
	*f = flexInt(n)
	return nil
}

// flexStringList is a []string that also accepts a single id ("recon"), null, or
// an object (an empty <depends_on></depends_on> element decodes to {}) — each
// coerced to a string slice. A bracketed array whose elements are not plain
// strings is coerced element-by-element so one stray non-string id doesn't drop
// the plan.
type flexStringList []string

func (l *flexStringList) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		*l = nil
		return nil
	}
	switch b[0] {
	case '[':
		// The well-formed shape: a JSON array of strings.
		var arr []string
		if err := json.Unmarshal(b, &arr); err == nil {
			*l = flexStringList(arr)
			return nil
		}
		// An array with non-string elements — coerce each to its id text.
		var raw []json.RawMessage
		if err := json.Unmarshal(b, &raw); err != nil {
			return err
		}
		out := make([]string, 0, len(raw))
		for _, e := range raw {
			if s, ok := rawMessageToID(e); ok {
				out = append(out, s)
			}
		}
		*l = flexStringList(out)
		return nil
	case '"':
		// A single id passed without its enclosing array.
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		if strings.TrimSpace(s) == "" {
			*l = nil
			return nil
		}
		*l = flexStringList{s}
		return nil
	case '{':
		// An empty or placeholder object (from <depends_on></depends_on>): no
		// dependencies. depends_on is advisory task ordering, so dropping an
		// unparseable object is safe and keeps the rest of the plan intact.
		*l = nil
		return nil
	default:
		return fmt.Errorf("depends_on must be an array of ids, a single id, or empty")
	}
}

// rawMessageToID renders one array element as a dependency id: a JSON string
// yields its (trimmed, non-empty) value, a JSON number its literal; an object,
// array, null or empty string is skipped.
func rawMessageToID(e json.RawMessage) (string, bool) {
	t := bytes.TrimSpace(e)
	if len(t) == 0 || string(t) == "null" {
		return "", false
	}
	if t[0] == '"' {
		var s string
		if err := json.Unmarshal(t, &s); err != nil {
			return "", false
		}
		s = strings.TrimSpace(s)
		return s, s != ""
	}
	if t[0] == '{' || t[0] == '[' {
		return "", false
	}
	return string(t), true
}
