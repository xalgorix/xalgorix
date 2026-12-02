package web

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

// writeExpiredScan seeds a finished top-level scan whose last activity is
// 30 days old, so any retention window of 1-29 days treats it as expired.
func writeExpiredScan(t *testing.T, s *Server, slug string) string {
	t.Helper()
	rel := "expired.example/2026-01-01/" + slug
	writeScanRecord(t, s.dataDir, rel, ScanRecord{
		ID:         slug,
		Target:     "https://expired.example",
		Status:     "completed",
		StartedAt:  time.Now().AddDate(0, 0, -31).UTC().Format(time.RFC3339),
		FinishedAt: time.Now().AddDate(0, 0, -30).UTC().Format(time.RFC3339),
	})
	return filepath.Join(s.dataDir, filepath.FromSlash(rel))
}

// runRetentionSweeper starts the real sweeper loop with a short interval and
// stops it when the test ends.
func runRetentionSweeper(t *testing.T, s *Server) {
	t.Helper()
	old := retentionCheckInterval
	retentionCheckInterval = 5 * time.Millisecond
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.startRetentionSweeper()
	}()
	t.Cleanup(func() {
		close(s.shutdownChan)
		<-done
		retentionCheckInterval = old
	})
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func dirExists(dir string) bool {
	_, err := os.Stat(dir)
	return err == nil
}

// TestRetentionSweeperStopsWhenSetToZero is the regression test for the
// Settings page saving XALGORIX_SCAN_RETENTION_DAYS=0 while the server runs.
// The sweeper used to copy the window it saw at startup, so it kept deleting
// finished scans every interval until the next restart although the page
// said "0 keeps all scans forever".
func TestRetentionSweeperStopsWhenSetToZero(t *testing.T) {
	t.Setenv("XALGORIX_SCAN_RETENTION_DAYS", "")
	s := newTestServer(t, &config.Config{ScanRetentionDays: 7})
	first := writeExpiredScan(t, s, "scan_first")
	runRetentionSweeper(t, s)
	waitUntil(t, "the startup sweep to apply the 7-day window", func() bool { return !dirExists(first) })

	if _, err := s.applyEnvironmentUpdates(map[string]string{"XALGORIX_SCAN_RETENTION_DAYS": "0"}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	// Let a pass that read 7 just before the save finish before seeding.
	time.Sleep(4 * retentionCheckInterval)
	second := writeExpiredScan(t, s, "scan_second")
	time.Sleep(50 * retentionCheckInterval)
	if !dirExists(second) {
		t.Fatal("retention set to 0 on the Settings page, but the running sweeper still deleted a finished scan")
	}
}

// TestRetentionSweeperStartsWhenEnabledLive covers the other direction: a
// server that booted with retention off applies a window saved on the
// Settings page without a restart, matching the setting's description.
func TestRetentionSweeperStartsWhenEnabledLive(t *testing.T) {
	t.Setenv("XALGORIX_SCAN_RETENTION_DAYS", "")
	s := newTestServer(t, &config.Config{ScanRetentionDays: 0})
	runRetentionSweeper(t, s)
	expired := writeExpiredScan(t, s, "scan_expired")
	time.Sleep(20 * retentionCheckInterval)
	if !dirExists(expired) {
		t.Fatal("retention is off, but the sweeper deleted a scan")
	}

	if _, err := s.applyEnvironmentUpdates(map[string]string{"XALGORIX_SCAN_RETENTION_DAYS": "3"}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	waitUntil(t, "the live 3-day window to prune the expired scan", func() bool { return !dirExists(expired) })
}
