package config

import "testing"

// Converge-reconcile is on unless explicitly disabled.
func TestConvergeReconcileDefaultsOn(t *testing.T) {
	isolateEnvFiles(t)
	t.Setenv("XALGORIX_CONVERGE_RECONCILE", "")
	if !load().ConvergeReconcile {
		t.Fatal("ConvergeReconcile default = false, want true")
	}
	t.Setenv("XALGORIX_CONVERGE_RECONCILE", "false")
	if load().ConvergeReconcile {
		t.Fatal("XALGORIX_CONVERGE_RECONCILE=false did not disable converge-reconcile")
	}
}

func TestAdvancePastStuckDefaultsOn(t *testing.T) {
	isolateEnvFiles(t)
	t.Setenv("XALGORIX_ADVANCE_PAST_STUCK", "")
	if !load().AdvancePastStuckTasks {
		t.Fatal("a scan must move on from a stalled task by default")
	}
	t.Setenv("XALGORIX_ADVANCE_PAST_STUCK", "false")
	if load().AdvancePastStuckTasks {
		t.Fatal("XALGORIX_ADVANCE_PAST_STUCK=false did not switch it off")
	}
}
