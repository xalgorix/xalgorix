package agent

import "testing"

// The dashboard reads the assessment from its own goroutine on every event,
// also on those sent while a run still sets up its state. From the start of
// the run it must get a snapshot, for a new scan and for a resumed one.
func TestRunStartPublishesAnAssessmentBeforeTheStateChanges(t *testing.T) {
	for name, state := range map[string]*ScanState{"new": nil, "resumed": NewScanState()} {
		t.Run(name, func(t *testing.T) {
			a := &Agent{state: state}
			a.publishStartingAssessment()
			before := len(a.PhaseDispositions())
			if (before > 0) != (state != nil) {
				t.Fatalf("phases at the start = %d, want some only for a resumed scan", before)
			}

			a.state = NewScanState()
			a.state.Plan = &Plan{Tasks: []*Task{{ID: "t1", Phase: 5, Status: TaskCompleted}}}
			a.state.CompletionStatus = "incomplete"
			total, _, _, _ := a.PlanDisposition()
			if a.HasPlan() || total != 0 || len(a.PlanWorkedPhases()) != 0 || a.CompletionOutcome() != "" || len(a.PhaseDispositions()) != before {
				t.Fatal("the dashboard read the state of a running scan instead of its snapshot")
			}

			a.publishAssessmentSnapshot()
			if !a.HasPlan() || a.CompletionOutcome() != "incomplete" {
				t.Fatal("the next snapshot was not used")
			}
		})
	}
}
