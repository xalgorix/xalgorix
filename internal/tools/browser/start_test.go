package browser

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// script writes an executable shell script and returns its path.
func script(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { //nolint:gosec // G306: test program
		t.Fatal(err)
	}
	return path
}

// frozenBrowser makes scans use a browser that starts and never answers.
func frozenBrowser(t *testing.T) *scanctx.ScanContext {
	t.Helper()
	old := config.Get().BrowserPath
	config.Get().BrowserPath = script(t, filepath.Join(t.TempDir(), "browser"), "exec sleep 60")
	t.Cleanup(func() { config.Get().BrowserPath = old })
	sc := scanctx.New(strings.ReplaceAll(t.Name(), "/", "-"), t.TempDir())
	t.Cleanup(sc.Close)
	t.Cleanup(func() { CleanupContext(sc.ID) })
	return sc
}

func setLimit(t *testing.T, limit *time.Duration, d time.Duration) {
	t.Helper()
	old := *limit
	*limit = d
	t.Cleanup(func() { *limit = old })
}

func startInBackground(id string) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := withBrowserTransportRecovery(id, func() (tools.Result, error) { return launchBrowser(id, "about:blank", "") })
		done <- err
	}()
	return done
}

func within(t *testing.T, limit time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("%s took longer than %s", what, limit)
	}
}

func TestFrozenStartEndsAtTheLimit(t *testing.T) {
	setLimit(t, &browserStartLimit, time.Second)
	sc := frozenBrowser(t)
	before, _ := filepath.Glob(filepath.Join(os.TempDir(), profilePrefix+"*"))
	within(t, 15*time.Second, "a frozen start", func() {
		if err := <-startInBackground(sc.ID); !errors.Is(err, errStartCutShort) || !strings.Contains(err.Error(), "no answer within 1s") {
			t.Errorf("err = %v", err)
		}
	})
	deadline := time.Now().Add(15 * time.Second)
	for {
		after, _ := filepath.Glob(filepath.Join(os.TempDir(), profilePrefix+"*"))
		if len(after) <= len(before) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the profile folder stays: %v", after)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Stopping a scan or cleaning up after it used to wait for the frozen start.
func TestFrozenStartCanBeGivenUp(t *testing.T) {
	for name, giveUp := range map[string]func(id string){"interrupt": Interrupt, "cleanup": CleanupContext} {
		t.Run(name, func(t *testing.T) {
			sc := frozenBrowser(t)
			done := startInBackground(sc.ID)
			s := getBrowserStoreByID(sc.ID)
			for s.starting.Load() == nil {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(500 * time.Millisecond) // the browser process is running
			within(t, 10*time.Second, name, func() { giveUp(sc.ID) })
			within(t, 10*time.Second, "the start", func() {
				if err := <-done; !errors.Is(err, errStartCutShort) {
					t.Errorf("err = %v", err)
				}
			})
		})
	}
}

const healthyBrowser = "echo run >> \"$(dirname \"$0\")/runs\"\necho '<html><head></head><body></body></html>'"

func testBrowser(t *testing.T, body string) (b *launcher.Browser, path string) {
	t.Helper()
	b = launcher.NewBrowser()
	b.RootDir = t.TempDir()
	b.Hosts = nil // a download fails at once
	path = b.BinPath()
	if body != "" {
		script(t, path, body)
	}
	return b, path
}

func TestDownloadedBrowserIsCheckedOnce(t *testing.T) {
	b, path := testBrowser(t, healthyBrowser)
	for range 3 {
		if got, err := downloadedBrowser(context.Background(), b); err != nil || got != path {
			t.Fatalf("got %q, %v", got, err)
		}
	}
	if runs, err := os.ReadFile(filepath.Join(filepath.Dir(path), "runs")); err != nil || string(runs) != "run\n" {
		t.Errorf("runs = %q, %v", runs, err)
	}
}

// A browser that froze once is not damaged: it must be there for the next start.
func TestFrozenCheckKeepsTheBrowser(t *testing.T) {
	setLimit(t, &browserCheckLimit, 500*time.Millisecond)
	b, path := testBrowser(t, "exec sleep 60")
	within(t, 10*time.Second, "the check", func() {
		if _, err := downloadedBrowser(context.Background(), b); !errors.Is(err, errStartCutShort) {
			t.Errorf("err = %v", err)
		}
	})
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the browser was removed: %v", err)
	}
}

func TestWaitingForAnotherScansDownloadCanEnd(t *testing.T) {
	downloadTurn <- struct{}{}
	defer func() { <-downloadTurn }()
	b, _ := testBrowser(t, healthyBrowser)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	within(t, 5*time.Second, "the wait", func() {
		if _, err := downloadedBrowser(ctx, b); !errors.Is(err, errStartCutShort) {
			t.Errorf("err = %v", err)
		}
	})
}

func TestDamagedBrowserIsDownloadedAgain(t *testing.T) {
	b, path := testBrowser(t, "exit 1")
	if _, err := downloadedBrowser(context.Background(), b); err == nil || errors.Is(err, errStartCutShort) {
		t.Errorf("err = %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the damaged browser is still there: %v", err)
	}
}
