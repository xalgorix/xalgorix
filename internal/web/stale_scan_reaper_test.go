package web

import (
	"testing"
	"time"
)

func TestStaleScanTracker_ResetsOnChangeAccumulatesOnFreeze(t *testing.T) {
	tr := newStaleScanTracker()
	base := time.Now()
	sig := scanActivitySig{tokens: 10, iterations: 2}

	// First observation starts the clock at 0.
	if d := tr.observe("a", sig, base); d != 0 {
		t.Fatalf("first observation should be 0, got %s", d)
	}
	// Same signature later accumulates elapsed time.
	if d := tr.observe("a", sig, base.Add(30*time.Minute)); d != 30*time.Minute {
		t.Fatalf("frozen signature should accumulate 30m, got %s", d)
	}
	// A changed signature resets the clock.
	if d := tr.observe("a", scanActivitySig{tokens: 11, iterations: 2}, base.Add(31*time.Minute)); d != 0 {
		t.Fatalf("changed signature should reset to 0, got %s", d)
	}
	// It accumulates again from the reset point.
	if d := tr.observe("a", scanActivitySig{tokens: 11, iterations: 2}, base.Add(51*time.Minute)); d != 20*time.Minute {
		t.Fatalf("after reset should accumulate 20m, got %s", d)
	}
}

func TestStaleScanTracker_PruneAndForget(t *testing.T) {
	tr := newStaleScanTracker()
	now := time.Now()
	tr.observe("keep", scanActivitySig{tokens: 1}, now)
	tr.observe("drop", scanActivitySig{tokens: 1}, now)

	tr.prune(map[string]bool{"keep": true})
	if _, ok := tr.seen["drop"]; ok {
		t.Fatal("prune should drop an id not in the live set")
	}
	if _, ok := tr.seen["keep"]; !ok {
		t.Fatal("prune should retain a live id")
	}

	tr.forget("keep")
	if _, ok := tr.seen["keep"]; ok {
		t.Fatal("forget should delete the id")
	}
}

func TestReapEligibleLocked(t *testing.T) {
	cases := []struct {
		name string
		inst *ScanInstance
		want bool
	}{
		{"running single work-started", &ScanInstance{Status: "running", WorkStarted: true}, true},
		{"not work started", &ScanInstance{Status: "running"}, false},
		{"paused", &ScanInstance{Status: "paused", WorkStarted: true}, false},
		{"finished", &ScanInstance{Status: "finished", WorkStarted: true}, false},
		{"wildcard parent", &ScanInstance{Status: "running", WorkStarted: true, ScanMode: "wildcard"}, false},
		{"child record", &ScanInstance{Status: "running", WorkStarted: true, ParentTarget: "example.com"}, false},
		{"has running sub-scan", &ScanInstance{Status: "running", WorkStarted: true, SubScanRunning: 1}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := reapEligibleLocked(c.inst); got != c.want {
				t.Fatalf("reapEligibleLocked = %v, want %v", got, c.want)
			}
		})
	}
}

func TestReapStaleRunningScans_ReapsFrozenKeepsActiveSkipsPaused(t *testing.T) {
	s := newTestServer(t, nil)
	// Valid dot-free dispatch IDs so the durable snapshot persist path runs.
	const frozenID, activeID, pausedID = "frozen-instance-0001", "active-instance-0001", "paused-instance-0001"
	frozen := &ScanInstance{ID: frozenID, Status: "running", WorkStarted: true, TotalTokens: 1000, Iterations: 5, Targets: "https://frozen.invalid/", StartedAt: time.Now().Format(time.RFC3339Nano), ScanMode: "single"}
	active := &ScanInstance{ID: activeID, Status: "running", WorkStarted: true, TotalTokens: 2000, Iterations: 8, Targets: "https://active.invalid/", StartedAt: time.Now().Format(time.RFC3339Nano), ScanMode: "single"}
	paused := &ScanInstance{ID: pausedID, Status: "paused", WorkStarted: true, TotalTokens: 500, Targets: "https://paused.invalid/", StartedAt: time.Now().Format(time.RFC3339Nano), ScanMode: "single"}
	s.instancesMu.Lock()
	s.instances[frozenID] = frozen
	s.instances[activeID] = active
	s.instances[pausedID] = paused
	s.instancesMu.Unlock()

	tr := newStaleScanTracker()
	t0 := time.Now()
	// First sweep: records baselines, reaps nothing.
	if n := s.reapStaleRunningScans(tr, t0); n != 0 {
		t.Fatalf("first sweep should reap 0, got %d", n)
	}

	// The active scan does real work before the next sweep; the frozen one does not.
	active.mu.Lock()
	active.TotalTokens = 2500
	active.Iterations = 9
	active.mu.Unlock()

	t1 := t0.Add(staleScanReapAfter + time.Minute)
	if n := s.reapStaleRunningScans(tr, t1); n != 1 {
		t.Fatalf("second sweep should reap exactly 1 (the frozen scan), got %d", n)
	}

	frozen.mu.RLock()
	fs, fr := frozen.Status, frozen.StopReason
	frozen.mu.RUnlock()
	if fs != "stopped" || fr != staleScanReapReason {
		t.Fatalf("frozen scan = %q/%q, want stopped/%s", fs, fr, staleScanReapReason)
	}
	// The terminal status is durably persisted so a restart cannot revive it.
	if durable, err := s.loadExactDispatchSnapshot(frozenID); err != nil {
		t.Fatalf("reaped scan has no durable snapshot: %v", err)
	} else if durable.Status != "stopped" || durable.StopReason != staleScanReapReason {
		t.Fatalf("durable snapshot = %q/%q, want stopped/%s", durable.Status, durable.StopReason, staleScanReapReason)
	}

	active.mu.RLock()
	as := active.Status
	active.mu.RUnlock()
	if as != "running" {
		t.Fatalf("active scan was reaped: status=%q", as)
	}

	paused.mu.RLock()
	ps := paused.Status
	paused.mu.RUnlock()
	if ps != "paused" {
		t.Fatalf("paused scan was touched: status=%q", ps)
	}
}

func TestReapStaleRunningScans_SystemicStallSkips(t *testing.T) {
	s := newTestServer(t, nil)
	// Two eligible running scans, BOTH frozen — mimics a provider-wide stall.
	a := &ScanInstance{ID: "stall-instance-aaaa", Status: "running", WorkStarted: true, TotalTokens: 10, Iterations: 1, Targets: "https://a.invalid/", StartedAt: time.Now().Format(time.RFC3339Nano), ScanMode: "single"}
	b := &ScanInstance{ID: "stall-instance-bbbb", Status: "running", WorkStarted: true, TotalTokens: 20, Iterations: 2, Targets: "https://b.invalid/", StartedAt: time.Now().Format(time.RFC3339Nano), ScanMode: "single"}
	s.instancesMu.Lock()
	s.instances[a.ID] = a
	s.instances[b.ID] = b
	s.instancesMu.Unlock()

	tr := newStaleScanTracker()
	t0 := time.Now()
	s.reapStaleRunningScans(tr, t0)
	// No scan makes progress; the whole eligible set is frozen past the window.
	if n := s.reapStaleRunningScans(tr, t0.Add(staleScanReapAfter+time.Minute)); n != 0 {
		t.Fatalf("systemic stall should reap 0, got %d", n)
	}
	for _, inst := range []*ScanInstance{a, b} {
		inst.mu.RLock()
		st := inst.Status
		inst.mu.RUnlock()
		if st != "running" {
			t.Fatalf("scan %s was reaped during a systemic stall: status=%q", inst.ID, st)
		}
	}
}

func TestReapInstance_NoopWhenNotRunning(t *testing.T) {
	s := newTestServer(t, nil)
	inst := &ScanInstance{ID: "done", Status: "completed"}
	s.instancesMu.Lock()
	s.instances["done"] = inst
	s.instancesMu.Unlock()

	if s.reapInstance(inst, time.Now()) {
		t.Fatal("reapInstance should return false for a non-running instance")
	}
	inst.mu.RLock()
	defer inst.mu.RUnlock()
	if inst.Status != "completed" {
		t.Fatalf("non-running instance mutated: status=%q", inst.Status)
	}
}

// A scan the reaper force-finalized (stopped/stalled_no_progress) must not be
// resurrected to "running" by a stale in-memory instance. Every other "stopped"
// reason keeps the existing live-running-wins behavior so a resume still shows.
func TestApplyInstanceSnapshot_ReapedStopNotResurrected(t *testing.T) {
	cases := []struct {
		name       string
		diskReason string
		wantStatus string
	}{
		{"reaped stall stays terminal", staleScanReapReason, "stopped"},
		{"user stop lets live running win", "user_stopped", "running"},
		{"server shutdown is resumable", "server_shutdown", "running"},
		{"empty reason lets live running win", "", "running"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newTestServer(t, nil)
			s.instancesMu.Lock()
			s.instances["inst"] = &ScanInstance{ID: "inst", Status: "running", CurrentPhase: 12}
			s.instancesMu.Unlock()

			rec := &ScanRecord{ID: "scan", InstanceID: "inst", Status: "stopped", StopReason: c.diskReason, CurrentPhase: 20}
			s.applyInstanceSnapshot(rec, false)

			if rec.Status != c.wantStatus {
				t.Fatalf("disk stopped/%s with live running → got %q, want %q", c.diskReason, rec.Status, c.wantStatus)
			}
		})
	}
}
