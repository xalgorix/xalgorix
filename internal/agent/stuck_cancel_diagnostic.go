package agent

import (
	"context"
	"log"
	"runtime"
	"sync"
	"time"
)

// stuck_cancel_diagnostic.go captures goroutine stacks when a scan's context is
// canceled but the owner loop does not wind down — the signature of the
// "running + no worker" zombie, where instance.Status never terminalizes because
// the per-scan goroutine never completes runSession's post-Run finalize.
//
// A healthy loop observes cancellation (watchdog idle-expiry, deadline, stop, or
// stopForHook), emits its terminal event, drains and returns within seconds. If
// the goroutine is instead wedged past a generous grace window, this dumps every
// goroutine's stack to the server log so the exact blocking frame is captured for
// a precise fix next time it happens in production.
//
// This is OBSERVABILITY ONLY. It changes no scan status, emits no terminal event
// (it deliberately does not touch the possibly-wedged event channel), and never
// cancels or finalizes anything — it only logs.

// stuckCancelDumpGrace is how long after context cancellation the owner loop is
// given to wind down before its goroutine stacks are dumped. A var (not a const)
// so tests can shrink it; <= 0 disables the diagnostic entirely.
var stuckCancelDumpGrace = 90 * time.Second

// stuckCancelDumpMinInterval throttles process-wide dumps so a fleet-wide stall
// (every scan wedged by one shared deadlock) logs a handful of all-goroutine
// dumps rather than one per scan — each dump is large and stops the world.
var stuckCancelDumpMinInterval = 5 * time.Minute

var (
	lastStuckDumpMu sync.Mutex
	lastStuckDumpAt time.Time
)

// watchStuckCancel blocks until ctx is canceled, waits grace, and then calls
// dump once — unless done is closed first (the owner loop finished winding down,
// so there is nothing wedged to report). Pure and self-contained so the timing
// logic is unit-tested without a live Agent.
func watchStuckCancel(ctx context.Context, done <-chan struct{}, grace time.Duration, dump func()) {
	select {
	case <-done:
		return
	case <-ctx.Done():
	}
	if grace > 0 {
		t := time.NewTimer(grace)
		defer t.Stop()
		select {
		case <-done:
			return
		case <-t.C:
		}
	}
	// Final check: if the owner loop finished winding down by now (including the
	// case where ctx and done became ready together above), there is nothing
	// wedged to report. select picks a ready case at random, so this guards
	// against dumping right after the loop completed.
	select {
	case <-done:
		return
	default:
	}
	dump()
}

// startStuckCancelDiagnostic arms the watcher for this scan and returns a stop
// func (mirroring startWatchdog / startSemanticWatchdog). The stop func, deferred
// in Run, closes `done` when the owner loop returns normally, so the dump only
// fires when the goroutine is genuinely wedged past the grace window.
func (a *Agent) startStuckCancelDiagnostic() func() {
	ctx := a.ctx
	if ctx == nil || stuckCancelDumpGrace <= 0 {
		return func() {}
	}
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		watchStuckCancel(ctx, done, stuckCancelDumpGrace, a.dumpStuckCancelStacks)
	}()
	return func() {
		close(done)
		<-stopped
	}
}

// dumpStuckCancelStacks logs every goroutine's stack, throttled process-wide.
func (a *Agent) dumpStuckCancelStacks() {
	if !claimStuckCancelDump(time.Now()) {
		return
	}
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		if len(buf) >= 16<<20 {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	scanID := ""
	if a.scanCtx != nil {
		scanID = a.scanCtx.ID
	}
	log.Printf("[STUCK-CANCEL] scan %s: context canceled but the owner loop did not wind down within %s; dumping all goroutine stacks for diagnosis:\n%s",
		scanID, stuckCancelDumpGrace, buf)
}

// claimStuckCancelDump reports whether a dump may run now, enforcing the
// process-wide minimum interval between dumps.
func claimStuckCancelDump(now time.Time) bool {
	lastStuckDumpMu.Lock()
	defer lastStuckDumpMu.Unlock()
	if stuckCancelDumpMinInterval > 0 && !lastStuckDumpAt.IsZero() &&
		now.Sub(lastStuckDumpAt) < stuckCancelDumpMinInterval {
		return false
	}
	lastStuckDumpAt = now
	return true
}
