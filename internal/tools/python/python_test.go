package python

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	egressproxy "github.com/xalgord/xalgorix/v4/internal/proxy"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

func TestExecutePython_ValidationErrors(t *testing.T) {
	if _, err := executePython(map[string]string{}); err == nil {
		t.Fatal("missing code did not return an error")
	}

	res, err := executePython(map[string]string{"code": "print('x')", "timeout": "abc"})
	if err != nil {
		t.Fatalf("invalid timeout returned hard error: %v", err)
	}
	if !strings.Contains(res.Error, "invalid timeout") {
		t.Fatalf("invalid timeout result = %#v", res)
	}
}

func TestExecutePython_SuccessAndStderr(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		if _, err := exec.LookPath("python"); err != nil {
			t.Skip("python is not installed")
		}
	}

	res, err := executePython(map[string]string{
		"code":    "import sys\nprint('stdout ok')\nprint('stderr ok', file=sys.stderr)",
		"timeout": "5",
	})
	if err != nil {
		t.Fatalf("executePython returned hard error: %v", err)
	}
	if !strings.Contains(res.Output, "stdout ok") || !strings.Contains(res.Output, "STDERR:") || !strings.Contains(res.Output, "stderr ok") {
		t.Fatalf("unexpected python output: %q", res.Output)
	}
}

func TestExecutePython_UsesScanContextWorkDir(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		if _, err := exec.LookPath("python"); err != nil {
			t.Skip("python is not installed")
		}
	}

	sc := scanctx.New("python-ctx", t.TempDir())
	sc.Terminal.SetWorkDir(sc.ScanDir)
	scanctx.Activate(sc)
	defer func() {
		scanctx.Deactivate(sc.ID)
	}()

	res, err := executePythonForContext(sc.ID, map[string]string{
		"code":    "import os\nprint(os.getcwd())",
		"timeout": "5",
	})
	if err != nil {
		t.Fatalf("executePythonForContext returned hard error: %v", err)
	}
	if strings.TrimSpace(res.Output) != sc.ScanDir {
		t.Fatalf("python cwd = %q, want %q", strings.TrimSpace(res.Output), sc.ScanDir)
	}
}

func TestExecutePython_RunsInSeparateProcessGroup(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		if _, err := exec.LookPath("python"); err != nil {
			t.Skip("python is not installed")
		}
	}

	parentPGID, err := syscall.Getpgid(0)
	if err != nil {
		t.Fatalf("Getpgid(parent): %v", err)
	}

	res, err := executePython(map[string]string{
		"code":    "import os\nprint(os.getpgrp())",
		"timeout": "5",
	})
	if err != nil {
		t.Fatalf("executePython returned hard error: %v", err)
	}
	fields := strings.Fields(res.Output)
	if len(fields) == 0 {
		t.Fatalf("missing process group output: %q", res.Output)
	}
	childPGID, err := strconv.Atoi(fields[0])
	if err != nil {
		t.Fatalf("parse child process group from %q: %v", res.Output, err)
	}
	if childPGID == parentPGID {
		t.Fatalf("python_action used parent process group %d; cleanup could kill xalgorix", parentPGID)
	}
}

func TestScriptOfAnEndedScanDoesNotRun(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python is not installed")
	}
	sc := scanctx.New(t.Name(), t.TempDir())
	scanctx.Activate(sc)
	scanctx.Deactivate(sc.ID)
	sc.Close()
	marker := filepath.Join(t.TempDir(), "ran")
	res, err := executePythonForContext(sc.ID, map[string]string{"code": "open(" + strconv.Quote(marker) + ", 'w')"})
	if err != nil || !strings.Contains(res.Output, "[CANCELED]") {
		t.Errorf("result = %q, %v, want [CANCELED]", res.Output, err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the script ran after the scan had stopped")
	}
}

// A script opens its own connections, so it must not start where nothing keeps
// it behind the required proxy.
func TestScriptThatCannotBeKeptBehindTheProxyIsRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can keep scripts behind the proxy")
	}
	if err := egressproxy.InitWithPolicy(true, true, "http://127.0.0.1:1", "", "", time.Second); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(egressproxy.Reset)
	started := filepath.Join(t.TempDir(), "started")
	result, err := executePython(map[string]string{"code": "open(" + strconv.Quote(started) + ", 'w')"})
	if err != nil || !strings.HasPrefix(result.Output, "[BLOCKED] ") {
		t.Fatalf("output %q, err %v", result.Output, err)
	}
	if _, err := os.Stat(started); err == nil {
		t.Fatal("the script ran")
	}
}
