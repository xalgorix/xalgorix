package web

import (
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/agent"
)

// A scan that ends without an accepted finish left the report phase at
// "scan still running", on the record and in the dashboards, for good.
func TestReportPhaseIsSettledWhenTheScanEndsEarly(t *testing.T) {
	for _, tc := range []struct {
		status string // of the instance when the session ends
		abort  string
		saved  string // record status
		phase  agent.PhaseStatus
		reason string
	}{
		{"running", "stuck_loop_limit", "finished", agent.PhaseBlocked, "ended before every check was settled"},
		{"running", "target_unresponsive", "finished", agent.PhaseBlocked, "ended before every check was settled"},
		{"stopped", "", "stopped", agent.PhasePending, "the scan is stopped"},
	} {
		s := newTestServer(t, nil)
		inst := &ScanInstance{ID: "early-" + tc.status + tc.abort, Status: tc.status, ScanMode: "single"}
		s.instances[inst.ID] = inst
		shared := map[string]string{"6": "pending", "22": "pending"}
		sess := &scanSession{
			instanceID: inst.ID, scanDir: s.makeScanDir("example.invalid"), abortReason: tc.abort,
			record: &ScanRecord{ID: "r-" + tc.abort, InstanceID: inst.ID, ScanMode: "single", Status: "running",
				PhaseStatus: shared, PhaseReasons: map[string]string{"6": "plan tasks pending", "22": "scan still running"}},
		}
		s.finalizeScanSessionRecord(sess)
		saved, ok := loadScanRecordFromDir(sess.scanDir)
		if !ok || saved.Status != tc.saved {
			t.Fatalf("%s/%s: saved record %v, status %q", tc.status, tc.abort, ok, saved.Status)
		}
		if saved.PhaseStatus["22"] != string(tc.phase) || !strings.Contains(saved.PhaseReasons["22"], tc.reason) {
			t.Errorf("%s/%s: report phase = %s, %q", tc.status, tc.abort, saved.PhaseStatus["22"], saved.PhaseReasons["22"])
		}
		if saved.PhaseStatus["6"] != "pending" || saved.PhaseReasons["6"] != "plan tasks pending" {
			t.Errorf("%s/%s: another phase changed: %v %v", tc.status, tc.abort, saved.PhaseStatus, saved.PhaseReasons)
		}
		if shared["22"] != "pending" {
			t.Errorf("%s/%s: the map other readers may hold was changed in place", tc.status, tc.abort)
		}
	}
}

func TestReportPhaseOfAnAcceptedFinishStays(t *testing.T) {
	rec := &ScanRecord{Status: "finished", PhaseStatus: map[string]string{"22": "completed"}, PhaseReasons: map[string]string{"22": "finish accepted"}}
	settleReportPhase(rec)
	settleReportPhase(nil)
	settleReportPhase(&ScanRecord{Status: "finished"})
	if rec.PhaseStatus["22"] != "completed" || rec.PhaseReasons["22"] != "finish accepted" {
		t.Fatalf("a settled report phase changed: %v %v", rec.PhaseStatus, rec.PhaseReasons)
	}
}
