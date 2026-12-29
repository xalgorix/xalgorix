package web

import (
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

// TestMissingFeatureFlagsExposed guards that the engine feature flags added to
// config but previously absent from the dashboard Environment tab are now in
// the settings catalog. A flag missing from envDefinitionByKey makes the WebUI
// 400 on save, so the setting is effectively invisible — the same regression
// class as TestTokenSaverEnvSettingsExposed.
func TestMissingFeatureFlagsExposed(t *testing.T) {
	defs := envDefinitionByKey()
	wantCategory := map[string]string{
		"XALGORIX_BATCH_PROBE":         "LLM",
		"XALGORIX_BATCH_EXEC":          "LLM",
		"XALGORIX_LEAN_TOOL_SCHEMA":    "LLM",
		"XALGORIX_CONVERGE_FINISH":     "Runtime",
		"XALGORIX_CONVERGE_RECONCILE":  "Runtime",
		"XALGORIX_ENDPOINT_HYGIENE":    "Runtime",
		"XALGORIX_ADVANCE_PAST_STUCK":  "Runtime",
		"XALGORIX_MAX_STUCK_ADVANCES":  "Runtime",
		"XALGORIX_MAX_NON_PROGRESS":    "Runtime",
		"XALGORIX_PLAN_COMPLETE_IDLE":  "Runtime",
		"XALGORIX_OOB_DISABLE":         "OOB",
		"XALGORIX_SCAN_RETENTION_DAYS": "Resources",
	}
	for key, cat := range wantCategory {
		def, ok := defs[key]
		if !ok {
			t.Fatalf("%s missing from env setting definitions; the WebUI would 400 when saving it", key)
		}
		if def.Category != cat {
			t.Errorf("%s category = %q, want %q", key, def.Category, cat)
		}
		if def.Sensitive {
			t.Errorf("%s should not be Sensitive", key)
		}
		// These apply to new scans via the shared runtime config; none needs a
		// full process restart, so none must advertise RequiresRestart.
		if def.RequiresRestart {
			t.Errorf("%s should not require a restart (applies to new scans live)", key)
		}
	}
}

// TestMissingFeatureFlagsHotApply verifies saving the newly exposed flags
// through the environment endpoint applies them to the live runtime config so
// NEW scans pick them up without a server restart — including toggling a
// default-on convergence flag off, and the integer tunables.
func TestMissingFeatureFlagsHotApply(t *testing.T) {
	// Start from the shipped defaults of the default-on convergence flags so
	// saving "false" has to switch them off. With a zero Config they already
	// read false and the assertion below would pass without the hot-apply.
	s := newTestServer(t, &config.Config{ConvergeFinish: true, ConvergeReconcile: true, AdvancePastStuckTasks: true})

	updates := map[string]string{
		"XALGORIX_BATCH_PROBE":         "true",
		"XALGORIX_BATCH_EXEC":          "true",
		"XALGORIX_LEAN_TOOL_SCHEMA":    "true",
		"XALGORIX_CONVERGE_FINISH":     "false",
		"XALGORIX_CONVERGE_RECONCILE":  "false",
		"XALGORIX_ENDPOINT_HYGIENE":    "true",
		"XALGORIX_ADVANCE_PAST_STUCK":  "false",
		"XALGORIX_MAX_STUCK_ADVANCES":  "5",
		"XALGORIX_MAX_NON_PROGRESS":    "1200",
		"XALGORIX_PLAN_COMPLETE_IDLE":  "800",
		"XALGORIX_SCAN_RETENTION_DAYS": "30",
		"XALGORIX_OOB_DISABLE":         "true",
	}
	for key := range updates {
		t.Setenv(key, "") // restore the process env these saves set
	}
	restart, err := s.applyEnvironmentUpdates(updates)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if restart {
		t.Fatal("these flags hot-apply to new scans; they must not require a restart")
	}

	if !s.cfg.BatchProbe || !s.cfg.BatchExec || !s.cfg.LeanToolSchema {
		t.Fatalf("token/request savers not applied: probe=%v exec=%v lean=%v",
			s.cfg.BatchProbe, s.cfg.BatchExec, s.cfg.LeanToolSchema)
	}
	if s.cfg.ConvergeFinish || s.cfg.ConvergeReconcile || s.cfg.AdvancePastStuckTasks {
		t.Fatalf("default-on convergence flags not toggled off: finish=%v reconcile=%v advance=%v",
			s.cfg.ConvergeFinish, s.cfg.ConvergeReconcile, s.cfg.AdvancePastStuckTasks)
	}
	if !s.cfg.EndpointHygiene || !s.cfg.OOBDisable {
		t.Fatalf("bool flags not applied: hygiene=%v oobDisable=%v",
			s.cfg.EndpointHygiene, s.cfg.OOBDisable)
	}
	if s.cfg.MaxStuckAdvances != 5 || s.cfg.MaxNonProgressSec != 1200 ||
		s.cfg.PlanCompleteFindingIdle != 800 || s.cfg.ScanRetentionDays != 30 {
		t.Fatalf("int tunables not applied: stuck=%d nonprog=%d planidle=%d retention=%d",
			s.cfg.MaxStuckAdvances, s.cfg.MaxNonProgressSec,
			s.cfg.PlanCompleteFindingIdle, s.cfg.ScanRetentionDays)
	}

	// Live-value reads reflect the runtime config (drives the UI display).
	if got := s.envSettingValue("XALGORIX_BATCH_EXEC"); got != "true" {
		t.Fatalf("live value XALGORIX_BATCH_EXEC = %q, want true", got)
	}
	if got := s.envSettingValue("XALGORIX_CONVERGE_FINISH"); got != "false" {
		t.Fatalf("live value XALGORIX_CONVERGE_FINISH = %q, want false", got)
	}
}

// TestMissingFeatureFlagsClampIntegers verifies the integer tunables are
// clamped to a sane range on save, matching the house style for numeric
// settings (so a fat-fingered value cannot wedge a scan).
func TestMissingFeatureFlagsClampIntegers(t *testing.T) {
	t.Setenv("XALGORIX_MAX_STUCK_ADVANCES", "")
	t.Setenv("XALGORIX_SCAN_RETENTION_DAYS", "")
	s := newTestServer(t, nil)

	if _, err := s.applyEnvironmentUpdates(map[string]string{
		"XALGORIX_MAX_STUCK_ADVANCES":  "9999",
		"XALGORIX_SCAN_RETENTION_DAYS": "999999",
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if s.cfg.MaxStuckAdvances != 100 {
		t.Errorf("MaxStuckAdvances = %d, want clamped to 100", s.cfg.MaxStuckAdvances)
	}
	if s.cfg.ScanRetentionDays != 3650 {
		t.Errorf("ScanRetentionDays = %d, want clamped to 3650", s.cfg.ScanRetentionDays)
	}
}
