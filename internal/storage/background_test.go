package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// slowDisk makes every sync wait until release is called.
func slowDisk(t *testing.T) (syncs *atomic.Int64, release func()) {
	t.Helper()
	old := syncFile
	gate := make(chan struct{})
	syncs = new(atomic.Int64)
	syncFile = func(*os.File) error {
		<-gate
		syncs.Add(1)
		return nil
	}
	released := false
	release = func() {
		if !released {
			released = true
			close(gate)
		}
	}
	t.Cleanup(func() {
		release()
		for busy := true; busy; time.Sleep(time.Millisecond) {
			queuesMu.Lock()
			busy = len(queues) > 0
			queuesMu.Unlock()
		}
		syncFile = old
	})
	return syncs, release
}

func content(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestSlowDiskDoesNotHoldUpTheCaller(t *testing.T) {
	syncs, release := slowDisk(t)
	dir := t.TempDir()
	state, budget := filepath.Join(dir, "state"), filepath.Join(dir, "budget")
	var open []*Write
	started := time.Now()
	for i := range 50 {
		var err error
		open, err = Settle(0, append(open, WriteLater(budget, fmt.Appendf(nil, "b%d", i)), WriteLater(state, fmt.Appendf(nil, "s%d", i)))...)
		if err != nil {
			t.Fatal(err)
		}
	}
	if took := time.Since(started); took > time.Second || len(open) == 0 {
		t.Fatalf("50 saves took %s with %d unfinished writes", took, len(open))
	}
	release()
	if open, err := Settle(UntilWritten, open...); err != nil || len(open) > 0 {
		t.Fatalf("unfinished %d, %v", len(open), err)
	}
	if got := content(t, budget) + content(t, state); got != "b49s49" {
		t.Errorf("the newest versions are not on disk: %s", got)
	}
	// Two batches at most three syncs each: the versions in between are skipped.
	if n := syncs.Load(); n > 6 {
		t.Errorf("%d syncs", n)
	}
}

func TestFailedWriteIsReportedLater(t *testing.T) {
	_, release := slowDisk(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "state")
	if err := os.MkdirAll(filepath.Join(path, "blocked"), 0o700); err != nil {
		t.Fatal(err)
	}
	open, err := Settle(0, WriteLater(path, []byte("1")))
	if err != nil || len(open) != 1 {
		t.Fatalf("unfinished %d, %v", len(open), err)
	}
	release()
	WaitWritten(path)
	if open, err = Settle(0, open...); err == nil || len(open) != 0 {
		t.Fatalf("the failure was not reported: unfinished %d", len(open))
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if _, err := Settle(UntilWritten, WriteLater(path, []byte("2"))); err != nil || content(t, path) != "2" {
		t.Fatalf("the next write failed too: %v", err)
	}
}

// A disk that hangs must stop the scan at some point, or a crash could cost any
// amount of progress.
func TestHangingDiskIsWaitedFor(t *testing.T) {
	_, release := slowDisk(t)
	old := maxBehind
	maxBehind = 50 * time.Millisecond
	t.Cleanup(func() { maxBehind = old })
	w := WriteLater(filepath.Join(t.TempDir(), "state"), []byte("1"))
	time.Sleep(2 * maxBehind)
	settled := make(chan int, 1)
	go func() {
		open, _ := Settle(0, w)
		settled <- len(open)
	}()
	select {
	case <-settled:
		t.Fatal("went on although the file is far behind")
	case <-time.After(100 * time.Millisecond):
	}
	release()
	if n := <-settled; n != 0 {
		t.Errorf("%d unfinished", n)
	}
}

func TestUnchangedFileIsNotWrittenAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "coverage")
	if _, err := Settle(UntilWritten, WriteLater(path, []byte("same"))); err != nil {
		t.Fatal(err)
	}
	old := syncFile
	t.Cleanup(func() { syncFile = old })
	syncFile = func(*os.File) error { return errors.New("written again") }
	if _, err := Settle(UntilWritten, WriteLater(path, []byte("same")), nil); err != nil {
		t.Error(err)
	}
}
