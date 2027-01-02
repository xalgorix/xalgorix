package web

import "testing"

// TestRunningInstanceIDsOnlyActive guards the retention no-op regression: only
// instances whose Status is active ("running"/"paused") count as running. A
// completed/stopped/saved instance still living in s.instances must NOT be
// treated as running, otherwise pruneExpiredScans skips it forever and the
// configured retention window never deletes anything.
func TestRunningInstanceIDsOnlyActive(t *testing.T) {
	s := &Server{instances: map[string]*ScanInstance{
		"run":    {Status: "running"},
		"pause":  {Status: "paused"},
		"RUN":    {Status: "Running"}, // case-insensitive per instanceIsActive
		"wait":   {Status: "pending"}, // queued, or about to be resumed after a restart
		"done":   {Status: "finished"},
		"stop":   {Status: "stopped"},
		"saved":  {Status: "saved"},
		"empty":  {Status: ""},
		"nilent": nil,
	}}

	got := s.runningInstanceIDs()

	wantActive := []string{"run", "pause", "RUN", "wait"}
	for _, id := range wantActive {
		if !got[id] {
			t.Errorf("instance %q should be treated as running", id)
		}
	}
	for _, id := range []string{"done", "stop", "saved", "empty", "nilent"} {
		if got[id] {
			t.Errorf("inactive instance %q must NOT be treated as running (retention no-op bug)", id)
		}
	}
	if len(got) != len(wantActive) {
		t.Errorf("runningInstanceIDs() = %v; want exactly %v", got, wantActive)
	}
}

// TestRetentionKeepsScansThatResumeAfterARestart covers the first sweep after a
// restart. It runs seconds before the interrupted scans are resumed, and a long
// scan may have started before the retention window.
func TestRetentionKeepsScansThatResumeAfterARestart(t *testing.T) {
	s := newTestServer(t, nil)
	q := writeInterruptedQueue(t, s, "550e8400-e29b-41d4-a716-446655441900", "quick")
	restarted := restartedServer(t, s)
	if removed := restarted.pruneExpiredScans(7); removed != 0 || !dirExists(q.dir) {
		t.Fatalf("the cleanup removed %d scan(s), the interrupted one is there: %t", removed, dirExists(q.dir))
	}
}
