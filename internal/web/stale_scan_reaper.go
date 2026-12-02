package web

import (
	"log"
	"time"
)

// stale_scan_reaper.go force-finalizes scans that are marked "running" in memory
// but have stopped doing any work — the "DB-running, engine-dead" zombie.
//
// How a scan zombies: a graceful shutdown interrupts a running scan and persists
// it "stopped"/server_shutdown with its queue_state preserved; on boot the
// queue-state resumer re-dispatches it as "running". If that resumed loop never
// makes progress (hangs, or the driver never advances), the instance sits in the
// map as "running" forever. GET /api/scans and any external poller then report the
// scan as running indefinitely, so it never ends and its completion webhook
// never fires. Nothing else reaps a live-but-idle "running" instance: the agent
// loop's own liveness only fires through context cancellation inside a running
// loop, which never happens once the loop has stopped advancing.
//
// The reaper watches each running instance's monotonic work counters. A healthy
// scan advances at least one of them within staleScanReapAfter (even a slow one
// keeps consuming tokens); a hung one freezes them all. When every counter has
// been frozen for the whole window, the instance is force-finalized as
// "stopped"/stalled_no_progress with its findings preserved, which lets the
// external reconciler reconcile it and fire the completion webhook.

const (
	// staleScanReapAfter is how long every work counter must stay frozen before
	// a running instance is treated as hung. It is deliberately generous: it
	// must exceed the longest a HEALTHY scan can go between any counter advance
	// — a slow model round-trip, a long-running tool, or a transient provider
	// back-off storm (which can stall the whole fleet). Observed zombies sat
	// frozen for hours, so this catches them with a wide safety margin and will
	// not reap a scan that is merely slow or briefly provider-throttled.
	staleScanReapAfter = 45 * time.Minute
	// staleScanReapInterval is how often the sweep runs. It bounds the counter
	// sampling granularity, so the effective reap age is [staleScanReapAfter,
	// staleScanReapAfter+staleScanReapInterval].
	staleScanReapInterval = 10 * time.Minute
	// staleScanReapReason is a NON-recoverable stop reason (absent from
	// isInterruptedRecoverableRecord), so a reaped scan is not auto-resumed into
	// another hang on the next boot. The operator can still restart it manually.
	staleScanReapReason = "stalled_no_progress"
)

// scanActivitySig is the set of monotonic work counters the reaper samples. Any
// real agent activity advances at least one of them; equality across a full
// window means the instance did no work at all.
type scanActivitySig struct {
	tokens     int
	iterations int
	toolCalls  int
	events     int
	progress   int
	vulns      int
}

// staleScanTracker remembers, per instance, the activity signature last seen and
// when it was first seen unchanged, so the sweep can measure how long an
// instance has been frozen across ticks. It is owned by the reaper goroutine and
// needs no lock of its own.
type staleScanTracker struct {
	seen map[string]staleScanObservation
}

type staleScanObservation struct {
	sig   scanActivitySig
	since time.Time
}

func newStaleScanTracker() *staleScanTracker {
	return &staleScanTracker{seen: make(map[string]staleScanObservation)}
}

// observe records the current signature for id and returns how long the
// signature has been unchanged. A new id, or any change, resets the clock to 0.
func (t *staleScanTracker) observe(id string, sig scanActivitySig, now time.Time) time.Duration {
	prev, ok := t.seen[id]
	if !ok || prev.sig != sig {
		t.seen[id] = staleScanObservation{sig: sig, since: now}
		return 0
	}
	return now.Sub(prev.since)
}

// prune drops tracking state for instances that are no longer reap candidates so
// the map cannot grow without bound.
func (t *staleScanTracker) prune(live map[string]bool) {
	for id := range t.seen {
		if !live[id] {
			delete(t.seen, id)
		}
	}
}

func (t *staleScanTracker) forget(id string) { delete(t.seen, id) }

// startStaleScanReaper runs the sweep forever on a fixed interval. It is started
// once from Server.Start, alongside the other background sweepers.
func (s *Server) startStaleScanReaper() {
	ticker := time.NewTicker(staleScanReapInterval)
	defer ticker.Stop()
	tracker := newStaleScanTracker()
	for range ticker.C {
		s.reapStaleRunningScans(tracker, time.Now())
	}
}

// reapStaleRunningScans samples every reap-eligible running instance, updates the
// tracker, and force-finalizes any whose counters have been frozen for the whole
// window. It returns the number reaped (for tests). now is injected for tests.
func (s *Server) reapStaleRunningScans(tracker *staleScanTracker, now time.Time) int {
	type candidate struct {
		inst *ScanInstance
		sig  scanActivitySig
	}
	var candidates []candidate
	live := make(map[string]bool)

	s.instancesMu.RLock()
	for id, inst := range s.instances {
		inst.mu.RLock()
		eligible := reapEligibleLocked(inst)
		sig := scanActivitySig{
			tokens:     inst.TotalTokens,
			iterations: inst.Iterations,
			toolCalls:  inst.ToolCalls,
			events:     len(inst.events),
			progress:   inst.AssessmentProgress,
			vulns:      inst.VulnCount,
		}
		inst.mu.RUnlock()
		if eligible {
			live[id] = true
			candidates = append(candidates, candidate{inst: inst, sig: sig})
		}
	}
	s.instancesMu.RUnlock()

	// Forget instances that are no longer eligible (finished, paused, gone) so a
	// later re-run of the same id starts its stall clock fresh.
	tracker.prune(live)

	// Update every candidate's stall clock and collect those frozen for the full
	// window. observe must run for all candidates so a progressing one resets.
	var stale []*ScanInstance
	for _, c := range candidates {
		if tracker.observe(c.inst.ID, c.sig, now) >= staleScanReapAfter {
			stale = append(stale, c.inst)
		}
	}

	// Systemic-stall guard: if EVERY eligible running scan is frozen at once (and
	// there is more than one), the cause is almost certainly environmental — a
	// provider outage or quota storm that stalled the whole fleet — not a
	// per-scan hang. Reaping them all would destroy recoverable in-flight work,
	// so skip this sweep. An isolated hang alongside at least one scan that is
	// still making progress proves the engine works, so those are reaped.
	if len(stale) > 1 && len(stale) == len(candidates) {
		log.Printf("[stale-reaper] %d/%d running scans frozen simultaneously; treating as a systemic stall and not reaping this sweep", len(stale), len(candidates))
		return 0
	}

	reaped := 0
	for _, inst := range stale {
		if s.reapInstance(inst, now) {
			reaped++
			tracker.forget(inst.ID)
		}
	}
	return reaped
}

// reapEligibleLocked reports whether inst is a candidate for stale reaping. The
// caller must hold inst.mu. Only a top-level, single-host, work-started running
// scan qualifies. Wildcard parents and child records are excluded: a wildcard
// parent can legitimately show no own-counter movement while its child sub-scans
// do the work, so reaping it on frozen parent counters would be wrong.
func reapEligibleLocked(inst *ScanInstance) bool {
	return inst.Status == "running" &&
		inst.WorkStarted &&
		inst.ParentTarget == "" &&
		inst.ScanMode != "wildcard" &&
		inst.SubScanRunning == 0
}

// reapInstance force-finalizes one hung instance as stopped/stalled_no_progress,
// mirroring the per-instance finalize in handleStop, then durably persists the
// terminal snapshot so a restart cannot revive it and an external reconciler can
// reconcile it. It returns false if the instance already left "running" (a
// concurrent finalize won the race). now is injected for tests.
func (s *Server) reapInstance(inst *ScanInstance, now time.Time) bool {
	inst.mu.Lock()
	if inst.Status != "running" {
		inst.mu.Unlock()
		return false
	}
	inst.Status = "stopped"
	inst.StopReason = staleScanReapReason
	inst.FinishedAt = now.Format(time.RFC3339Nano)
	normalizeTerminalWildcardInstanceLocked(inst)
	cancel := inst.cancel
	agnt := inst.agent
	id := inst.ID
	inst.mu.Unlock()

	// Unwind a still-live-but-blocked driver so it stops consuming resources.
	if cancel != nil {
		cancel()
	}
	if agnt != nil {
		agnt.Stop()
	}

	log.Printf("[stale-reaper] force-finalized scan %s: no work progress for %s (reason=%s)", id, staleScanReapAfter, staleScanReapReason)

	// Durably record the terminal status so a restart cannot revive the zombie
	// and an external reconciler can reconcile it. persistExactInstanceSnapshot takes
	// dispatchMu then inst.mu (the declared lock order), so it is called with
	// neither held, and its dispatchMu serialization makes it safe against a
	// concurrently-exiting driver persisting the same instance.
	if err := s.persistExactInstanceSnapshot(inst); err != nil {
		log.Printf("[stale-reaper] persist terminal snapshot for %s failed: %v", id, err)
	}
	s.broadcastToInstance(id, WSEvent{Type: "stopped", Content: "Scan stopped: no work progress within the activity window; saved findings are preserved."})
	return true
}
