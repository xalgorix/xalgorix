package web

import (
	"fmt"
	"strings"
	"unicode"
)

const maxScanTargetLen = 2048

// validateScanInput rejects structurally invalid scan input before an
// engagement is created or persisted: targets that cannot be a
// host, URL, address or identifier a tool could act on.
func validateScanInput(targets []string) error {
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" {
			return fmt.Errorf("target must not be empty")
		}
		if len(t) > maxScanTargetLen {
			return fmt.Errorf("target exceeds %d characters", maxScanTargetLen)
		}
		for _, r := range t {
			if unicode.IsControl(r) {
				return fmt.Errorf("target %q contains a control character", truncateForError(t))
			}
		}
		if strings.ContainsAny(t, " \t<>\"'`\\{}|^") {
			return fmt.Errorf("target %q is not a valid host, URL or address (whitespace or markup characters)", truncateForError(t))
		}
		if i := strings.Index(t, "://"); i >= 0 {
			if !validScheme(t[:i]) {
				return fmt.Errorf("target %q has an invalid URL scheme", truncateForError(t))
			}
			if strings.TrimRight(t[i+3:], "/") == "" {
				return fmt.Errorf("target %q has no host", truncateForError(t))
			}
		}
	}
	return nil
}

func truncateForError(s string) string {
	if len(s) > 60 {
		return s[:60] + "…"
	}
	return s
}

// validScheme reports whether s is an RFC 3986 URL scheme (ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )).
func validScheme(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		alpha := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		if i == 0 && !alpha {
			return false
		}
		if !alpha && !(r >= '0' && r <= '9') && r != '+' && r != '-' && r != '.' {
			return false
		}
	}
	return true
}
