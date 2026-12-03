package agent

import (
	"context"
	"testing"
	"time"
)

// A completed owner loop (done closed before any cancellation) must never dump.
func TestWatchStuckCancel_NoDumpWhenDoneBeforeCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	close(done)
	called := false
	watchStuckCancel(ctx, done, 10*time.Millisecond, func() { called = true })
	if called {
		t.Fatal("dump fired even though the owner loop finished before cancellation")
	}
}

// Canceled, but the owner loop winds down within the grace window → no dump.
func TestWatchStuckCancel_NoDumpWhenDoneWithinGrace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	called := make(chan struct{}, 1)
	go func() {
		time.Sleep(10 * time.Millisecond)
		close(done)
	}()
	watchStuckCancel(ctx, done, 2*time.Second, func() { called <- struct{}{} })
	select {
	case <-called:
		t.Fatal("dump fired even though the owner loop wound down within grace")
	default:
	}
}

// Canceled and the owner loop never winds down (wedged) → dump fires once.
func TestWatchStuckCancel_DumpsWhenWedgedPastGrace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{}) // never closed: the goroutine is wedged
	called := make(chan struct{}, 1)
	go watchStuckCancel(ctx, done, 15*time.Millisecond, func() { called <- struct{}{} })
	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("dump did not fire for a loop wedged past the grace window")
	}
}

// grace <= 0 still dumps, immediately after cancellation.
func TestWatchStuckCancel_ZeroGraceDumpsAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	called := make(chan struct{}, 1)
	go watchStuckCancel(ctx, done, 0, func() { called <- struct{}{} })
	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("zero grace did not dump after cancellation")
	}
}

// Dumps are throttled process-wide so a fleet-wide stall does not flood the log.
func TestClaimStuckCancelDump_Throttles(t *testing.T) {
	lastStuckDumpMu.Lock()
	savedAt := lastStuckDumpAt
	lastStuckDumpMu.Unlock()
	savedInterval := stuckCancelDumpMinInterval
	t.Cleanup(func() {
		lastStuckDumpMu.Lock()
		lastStuckDumpAt = savedAt
		lastStuckDumpMu.Unlock()
		stuckCancelDumpMinInterval = savedInterval
	})

	lastStuckDumpMu.Lock()
	lastStuckDumpAt = time.Time{}
	lastStuckDumpMu.Unlock()
	stuckCancelDumpMinInterval = time.Minute

	base := time.Now()
	if !claimStuckCancelDump(base) {
		t.Fatal("first dump should be allowed")
	}
	if claimStuckCancelDump(base.Add(30 * time.Second)) {
		t.Fatal("a dump within the min interval should be throttled")
	}
	if !claimStuckCancelDump(base.Add(90 * time.Second)) {
		t.Fatal("a dump after the min interval should be allowed")
	}
}
