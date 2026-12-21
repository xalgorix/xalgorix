package web

import (
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/tools/terminal"
)

// Cleaning up a session that never created its scan context leaves other
// scans alone: their processes keep running and their work directory stays
// set. The cleanup used to fall back to the package-level terminal calls,
// which reach whichever scan is the default context.
func TestCleanupWithoutScanContextLeavesOtherScansAlone(t *testing.T) {
	if _, err := exec.LookPath("sleep"); err != nil {
		t.Skip("sleep is not available")
	}
	scanctx.ResetAll()
	other := scanctx.New("cleanup-other-scan", t.TempDir())
	scanctx.Activate(other)
	t.Cleanup(func() {
		terminal.CleanupContext(other.ID)
		scanctx.Deactivate(other.ID)
	})
	workDir := t.TempDir()
	terminal.SetWorkDirForContext(other.ID, workDir)

	cmd := exec.Command("sleep", "30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-exited
	})
	terminal.TrackProcessForContext(other.ID, cmd, func() {}, "sleep 30")

	sess := &scanSession{id: "never-started", server: &Server{}}
	sess.cleanup()

	select {
	case <-exited:
		t.Fatal("cleaning up a session without a context killed another scan's process")
	case <-time.After(500 * time.Millisecond):
	}
	if got := terminal.ActiveProcessCountForContext(other.ID); got != 1 {
		t.Errorf("the other scan tracks %d processes after the cleanup, want 1", got)
	}
	if got := terminal.GetWorkDirForContext(other.ID); got != workDir {
		t.Errorf("the other scan's work directory is %q after the cleanup, want %q", got, workDir)
	}
	if scanctx.Get("cli-default") != nil {
		t.Error("the cleanup created the CLI default context")
	}
}
