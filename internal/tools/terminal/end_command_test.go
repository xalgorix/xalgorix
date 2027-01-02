//go:build linux

package terminal

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

func setDuration(t *testing.T, d *time.Duration, to time.Duration) {
	t.Helper()
	old := *d
	*d = to
	t.Cleanup(func() { *d = old })
}

func testScan(t *testing.T) *scanctx.ScanContext {
	t.Helper()
	sc := scanctx.New(strings.NewReplacer("/", "-", " ", "-").Replace(t.Name()), t.TempDir())
	sc.Terminal.SetWorkDir(sc.ScanDir)
	scanctx.Activate(sc)
	t.Cleanup(func() { CleanupContext(sc.ID); scanctx.Deactivate(sc.ID); sc.Close() })
	return sc
}

// startCommand runs command in the scan and returns once it made the file ready.
func startCommand(t *testing.T, sc *scanctx.ScanContext, command string) <-chan string {
	t.Helper()
	done := make(chan string, 1)
	go func() { out, _ := runShellWithContext(sc.ID, command); done <- out }()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(sc.ScanDir, "ready")); err == nil {
			return done
		}
		if time.Now().After(deadline) {
			t.Fatal("the command did not get ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// ended ends command as the watchdog does and returns what the model reads.
func ended(t *testing.T, command string) string {
	t.Helper()
	sc := testScan(t)
	done := startCommand(t, sc, command)
	sc.Terminal.EndAll()
	select {
	case out := <-done:
		return out
	case <-time.After(20 * time.Second):
		t.Fatal("the command did not end")
		return ""
	}
}

func TestEndedCommandKeepsWhatItPrinted(t *testing.T) {
	for name, command := range map[string]string{
		"pipe":           `(echo found-80; echo found-443; : > ready; exec sleep 300) | tail -5`,
		"two filters":    `(echo found-80; echo noise; echo found-443; : > ready; exec sleep 300) | grep found | tail -5`,
		"under timeout":  `timeout 300 sh -c 'echo found-80; echo found-443; : > ready; sleep 300' 2>&1 | tail -5`,
		"stderr is kept": `timeout 300 sh -c 'echo found-80; echo found-443; : > ready; sleep 300' | tail -5`,
		"loop":           `for p in 80 443; do echo found-$p; done | sort; for i in 1 2 3; do : > ready; sleep 300; done | tail -1; echo went-on`,
		"python":         `python3 -c "import time; print('found-80'); print('found-443'); open('ready', 'w'); time.sleep(300)" | tail -5`,
		"ignores TERM":   `(trap '' TERM; echo found-80; echo found-443; : > ready; exec sleep 300) | tail -5`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out := ended(t, command)
			if !strings.Contains(out, "found-80") || !strings.Contains(out, "found-443") || !strings.Contains(out, "[TIMEOUT] Command killed after") {
				t.Errorf("out = %q", out)
			}
			if strings.Contains(out, "went-on") {
				t.Errorf("the command went on after it was ended: %q", out)
			}
		})
	}
}

func TestEndedWithoutOutput(t *testing.T) {
	silent := ended(t, `: > ready; sleep 300`)
	if !EndedWithoutOutput(silent) {
		t.Errorf("a silent command was not recognized: %q", silent)
	}
	for _, out := range []string{
		ended(t, `echo 80/tcp open; : > ready; sleep 300`),
		ended(t, `echo warning >&2; : > ready; sleep 300`),
		"", "done", "[exit code: 1]",
	} {
		if EndedWithoutOutput(out) {
			t.Errorf("counted as silent: %q", out)
		}
	}
}

// A program below "timeout" has its own process group and used to live on.
func TestNothingOfAnEndedCommandStays(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pids")
	ended(t, `timeout 300 sh -c 'echo $$ >> `+pidFile+`; sleep 300 & echo $! >> `+pidFile+`; : > ready; wait'`)
	pids, err := os.ReadFile(pidFile)
	if err != nil || len(strings.Fields(string(pids))) != 2 {
		t.Fatalf("pids = %q, %v", pids, err)
	}
	for _, f := range strings.Fields(string(pids)) {
		pid, _ := strconv.Atoi(f)
		if p, ok := readProcess(pid); ok && !p.zombie {
			t.Errorf("process %d (%s) still runs", pid, p.name)
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

func TestStoppedScanEndsItsCommandAtOnce(t *testing.T) {
	setDuration(t, &endGrace, time.Minute)
	sc := testScan(t)
	done := startCommand(t, sc, `(trap '' TERM; echo found; : > ready; exec sleep 300) | tail -5`)
	sc.Cancel()
	select {
	case out := <-done:
		if !strings.Contains(out, "Command canceled.") {
			t.Errorf("out = %q", out)
		}
	case <-time.After(15 * time.Second):
		t.Error("the command kept the stopped scan waiting")
	}
}

// The word nmap makes these heavy commands, the only ones that are watched.
func TestStuckCommandIsEnded(t *testing.T) {
	setDuration(t, &stuckAfter, 2*time.Second)
	setDuration(t, &stuckCheck, 200*time.Millisecond)
	run := func(t *testing.T, command string) (string, time.Duration) {
		sc := testScan(t)
		began := time.Now()
		out, _ := runShellWithContext(sc.ID, command)
		return out, time.Since(began)
	}
	t.Run("waits for input that never comes", func(t *testing.T) {
		fifo := filepath.Join(t.TempDir(), "fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		out, took := run(t, `echo nmap-found; timeout 40 cat <>`+fifo+` | tail -5`)
		if !strings.Contains(out, "[STUCK] Command ended after") || !strings.Contains(out, "nmap-found") || took > 20*time.Second {
			t.Errorf("after %s: %q", took, out)
		}
	})
	for name, command := range map[string]string{
		"pauses on purpose": `sleep 5; echo nmap done`,
		"prints slowly":     `python3 -c "import time; [(print(i), time.sleep(1)) for i in range(5)]; print('nmap done')"`,
		"works silently":    `python3 -c "import time; e=time.time()+5; n=0` + "\nwhile time.time()<e: n+=1\nprint('nmap done')\"",
		"reads slowly":      `python3 -c "import time; [(open('/etc/hosts').read(), time.sleep(1)) for i in range(5)]; print('nmap done')"`,
	} {
		t.Run(name, func(t *testing.T) {
			if out, _ := run(t, command); !strings.Contains(out, "nmap done") || strings.Contains(out, "[STUCK]") {
				t.Errorf("out = %q", out)
			}
		})
	}
}
