package agent

import (
	"fmt"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

func planWithReachability(unreachable, ran int) *Plan {
	p := &Plan{Tasks: []*Task{
		{ID: "recon", Status: TaskCompleted},
		{ID: "crawl", Status: TaskCompleted},
		{ID: "test-na", VulnClass: "graphql", Status: TaskSkipped, Disposition: DispositionNotApplicable},
	}}
	for i := range unreachable {
		p.Tasks = append(p.Tasks, &Task{ID: fmt.Sprintf("down-%d", i), VulnClass: "sqli", Phase: 6, Status: TaskSkipped, Disposition: DispositionBlockedUnreachable})
	}
	for i := range ran {
		p.Tasks = append(p.Tasks, &Task{ID: fmt.Sprintf("ran-%d", i), VulnClass: "xss", Phase: 7, Status: TaskCompleted})
	}
	return p
}

// A scan whose checks mostly could not reach the target was recorded as full
// coverage, so a report without findings read as a clean result.
func TestMostlyUnreachableScanIsNotFullCoverage(t *testing.T) {
	cases := []struct {
		name             string
		unreachable, ran int
		want             string
		stop             string
	}{
		{"nothing ran", 5, 0, CompletionStatusIncomplete, StopReasonTargetUnreachable},
		{"most checks blocked", 6, 5, CompletionStatusIncomplete, StopReasonTargetUnreachable},
		{"as many ran", 5, 5, CompletionStatusCompletedWithBlocked, ""},
		{"one blocked route", 1, 9, CompletionStatusCompletedWithBlocked, ""},
		{"all ran", 0, 9, CompletionStatusCompleted, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, st := newTestCtxState(t)
			st.Plan = planWithReachability(c.unreachable, c.ran)
			status, reasons := settleCompletion(st)
			if status != c.want || st.CompletionStopReason != c.stop {
				t.Fatalf("completion = %s/%q (%v), want %s/%q", status, st.CompletionStopReason, reasons, c.want, c.stop)
			}
		})
	}
}

// Checks that ran and then closed as skipped (tested until nothing was left,
// abandoned after no progress) ran against the target. An engine coverage task
// cannot be marked completed while coverage is missing, so counting only
// completed tasks made a reachable target read as unreachable.
func TestTestedSkippedChecksCountAsRun(t *testing.T) {
	for _, disposition := range []string{DispositionExhausted, DispositionBlockedNoProgress} {
		t.Run(disposition, func(t *testing.T) {
			_, st := newTestCtxState(t)
			st.Plan = planWithReachability(3, 2)
			for i := range 10 {
				st.Plan.Tasks = append(st.Plan.Tasks, &Task{ID: fmt.Sprintf("tested-%d", i), VulnClass: "ssrf", Phase: 8, Status: TaskSkipped, Disposition: disposition})
			}
			status, reasons := settleCompletion(st)
			if status == CompletionStatusIncomplete || st.CompletionStopReason == StopReasonTargetUnreachable {
				t.Fatalf("completion = %s/%q (%v): 12 checks ran and 3 were blocked", status, st.CompletionStopReason, reasons)
			}
		})
	}

	// Skips that say nothing ran still do not count.
	for _, disposition := range []string{DispositionNotApplicable, DispositionSuperseded, DispositionUntestedAtFinish, DispositionCoverageSufficient, DispositionBlockedMissingAuth} {
		t.Run("not run: "+disposition, func(t *testing.T) {
			_, st := newTestCtxState(t)
			st.Plan = planWithReachability(3, 2)
			for i := range 10 {
				st.Plan.Tasks = append(st.Plan.Tasks, &Task{ID: fmt.Sprintf("skip-%d", i), VulnClass: "ssrf", Phase: 8, Status: TaskSkipped, Disposition: disposition})
			}
			if unreachable, ran := reachabilityCounts(st); unreachable != 3 || ran != 2 {
				t.Fatalf("reachabilityCounts = %d unreachable, %d ran; want 3, 2", unreachable, ran)
			}
		})
	}
}

// Findings made before the target went away do not make up for the checks that
// never reached it.
func TestUnreachableScanStaysPartialWithFindings(t *testing.T) {
	ctx, st := newTestCtxState(t)
	st.Plan = planWithReachability(6, 2)
	if err := reporting.RestoreContext(ctx.ID, t.TempDir(), []reporting.Vulnerability{
		{ID: "XALG-1", Title: "SQLi", Target: "https://t.invalid", Endpoint: "/q", Method: "GET"},
	}); err != nil {
		t.Fatal(err)
	}
	if status, _ := settleCompletion(st); status != CompletionStatusIncomplete {
		t.Fatalf("completion = %s, want incomplete", status)
	}
}

func TestCoverageNote_UnreachableTargetIsPlain(t *testing.T) {
	_, st := newTestCtxState(t)
	st.Plan = planWithReachability(6, 2)
	note := formatIncompleteSummary(scanCompletionAssessment(st))
	assertNoJargon(t, note)
	if strings.Contains(note, StopReasonTargetUnreachable) {
		t.Errorf("note shows the typed reason:\n%s", note)
	}
	if !strings.Contains(note, "6 planned checks were blocked because the target could not be reached") {
		t.Errorf("note does not say what was blocked:\n%s", note)
	}
}

// Engine-queued test ideas are left over in nearly every scan. They must not
// keep the verification phase of a finished scan open; a real lead must.
func TestVerificationPhaseSettlesAtTheFinish(t *testing.T) {
	seed := scanctx.Hypothesis{VulnClass: "xss", Endpoint: "/seed", Origin: "surface", Status: scanctx.HypothesisQueued, Confidence: 0.9}
	done := scanctx.Hypothesis{VulnClass: "sqli", Endpoint: "/done", Origin: "coordinator", Status: scanctx.HypothesisRejected, Confidence: 0.9}
	lead := scanctx.Hypothesis{VulnClass: "idor", Endpoint: "/lead", Origin: "coordinator", Status: scanctx.HypothesisQueued, Confidence: 0.9}
	cases := []struct {
		name       string
		completion string
		ledger     []scanctx.Hypothesis
		want       PhaseStatus
	}{
		{"running", "", []scanctx.Hypothesis{seed, done}, PhasePending},
		{"stopped early", CompletionStatusIncomplete, []scanctx.Hypothesis{seed, done}, PhasePending},
		{"finished with ideas left", CompletionStatusCompleted, []scanctx.Hypothesis{seed, done}, PhaseCompleted},
		{"finished with blocked work", CompletionStatusCompletedWithBlocked, []scanctx.Hypothesis{seed, done}, PhaseCompleted},
		{"finished with only ideas", CompletionStatusCompleted, []scanctx.Hypothesis{seed}, PhaseNotApplicable},
		{"finished with an open lead", CompletionStatusCompleted, []scanctx.Hypothesis{seed, done, lead}, PhasePending},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx, st := newTestCtxState(t)
			st.CompletionStatus = c.completion
			for _, h := range c.ledger {
				added := ctx.Ledger.Upsert(h)
				if added.Status != h.Status {
					t.Fatalf("fixture %s is %s, want %s", h.Endpoint, added.Status, h.Status)
				}
			}
			if d := verificationDisposition(st); d.Status != c.want {
				t.Fatalf("phase 20 = %s (%s), want %s", d.Status, d.Reason, c.want)
			}
		})
	}
}
