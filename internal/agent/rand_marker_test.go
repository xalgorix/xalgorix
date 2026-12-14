package agent

import (
	"regexp"
	"strings"
	"testing"
)

func TestRandMarkerIsBrandFreeAndVaries(t *testing.T) {
	ok := regexp.MustCompile(`^[a-z0-9]{10}$`)
	seen := make(map[string]bool)
	for i := 0; i < 200; i++ {
		m := randMarker()
		if !ok.MatchString(m) {
			t.Fatalf("marker %q is not 10 lowercase alphanumerics", m)
		}
		if strings.Contains(m, "xalg") {
			t.Fatalf("marker %q contains a scanner brand token", m)
		}
		seen[m] = true
	}
	if len(seen) < 150 {
		t.Fatalf("markers barely vary: %d distinct of 200", len(seen))
	}
}
