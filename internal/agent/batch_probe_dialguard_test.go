package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

// TestBatchProbeDialGuardEveryClass checks that every batch_probe class sends
// its requests through the agent's dial guard, as the single-target verify_*
// tools do. The URL-level check (scopeguard.IsLocalOrListener) deliberately
// lets link-local and cloud metadata addresses through; only the dial guard
// (checkDialAddr) refuses them, so a class that skipped it would connect to the
// scanning machine's own link. The address below is link-local and is not a
// scan target, so the guard must refuse it before any connection is made.
func TestBatchProbeDialGuardEveryClass(t *testing.T) {
	const linkLocal = "http://169.254.77.77:9/"
	cases := []struct{ class, targets string }{
		{"sqli", `[{"url":"` + linkLocal + `search","parameter":"q"}]`},
		{"ssti", `[{"url":"` + linkLocal + `render","parameter":"name"}]`},
		{"xss", `[{"url":"` + linkLocal + `echo","parameter":"q"}]`},
		{"lfi", `[{"url":"` + linkLocal + `assets/"}]`},
	}
	for _, tc := range cases {
		t.Run(tc.class, func(t *testing.T) {
			ag := &Agent{
				localGuard: scopeguard.Config{},
				scanCtx:    scanctx.New("batch-dialguard-"+tc.class, ""),
				ctx:        context.Background(),
				targets:    []string{"https://example.com"},
			}
			res, err := ag.batchProbeTool(map[string]string{"class": tc.class, "targets": tc.targets})
			if err != nil {
				t.Fatalf("unexpected go error: %v", err)
			}
			if got, _ := res.Metadata["errors"].(int); got != 1 {
				t.Fatalf("errors=%v want 1 (output: %s)", res.Metadata["errors"], res.Output)
			}
			if !strings.Contains(res.Output, "not allowed") || !strings.Contains(res.Output, "link-local") {
				t.Fatalf("%s request was not refused by the dial guard: %s", tc.class, res.Output)
			}
		})
	}
}
