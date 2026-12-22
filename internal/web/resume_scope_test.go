package web

import (
	"path/filepath"
	"testing"
	"time"
)

// A resume that has no saved folder for a target falls back to the newest
// folder on disk for that target. The fallback must stay inside the resuming
// queue: on a shared server another queue's folder for the same target can
// belong to a different operator or API token.
func TestScanDirForResumeNeverAdoptsAnotherQueuesFolder(t *testing.T) {
	s := newTestServer(t, nil)
	const target = "shared.example.test"
	now := time.Now().UTC()

	other := s.makeScanDir(target)
	s.saveScanRecordTo(&ScanRecord{
		ID:         filepath.Base(other),
		InstanceID: "queue-other",
		Target:     target,
		StartedAt:  now.Format(time.RFC3339Nano),
		Status:     "running",
	}, other)

	// The resuming queue was on another target when it stopped, so this
	// target has no saved folder and takes the fallback.
	req := ScanRequest{IsResume: true, InstanceID: "queue-mine", ResumeActiveTarget: "first.example.test"}
	dir, resumed := s.scanDirForResume(req, target)
	if resumed || filepath.Clean(dir) == filepath.Clean(other) {
		t.Fatalf("queue-mine resumed queue-other's folder %q (resumed=%v)", dir, resumed)
	}

	// A request without an instance ID has nothing to match.
	dir, resumed = s.scanDirForResume(ScanRequest{IsResume: true}, target)
	if resumed || filepath.Clean(dir) == filepath.Clean(other) {
		t.Fatalf("a resume without an instance ID adopted %q (resumed=%v)", dir, resumed)
	}

	// The queue's own folder is still resumed, even though the other
	// queue's folder is newer.
	own := s.makeScanDir(target)
	s.saveScanRecordTo(&ScanRecord{
		ID:         filepath.Base(own),
		InstanceID: "queue-mine",
		Target:     target,
		StartedAt:  now.Add(-time.Hour).Format(time.RFC3339Nano),
		Status:     "stopped",
	}, own)
	dir, resumed = s.scanDirForResume(req, target)
	if !resumed || filepath.Clean(dir) != filepath.Clean(own) {
		t.Fatalf("queue-mine resumed %q (resumed=%v), want its own folder %q", dir, resumed, own)
	}
}

// Seeding a resumed instance from disk takes the same fallback and must not
// copy another queue's scan settings into the resuming instance.
func TestSeedResumeInstanceIgnoresAnotherQueuesRecord(t *testing.T) {
	s := newTestServer(t, nil)
	const target = "shared.example.test"

	other := s.makeScanDir(target)
	s.saveScanRecordTo(&ScanRecord{
		ID:          filepath.Base(other),
		InstanceID:  "queue-other",
		Name:        "other queue",
		Target:      target,
		Instruction: "other queue instruction",
		StartedAt:   time.Now().UTC().Format(time.RFC3339Nano),
		Status:      "running",
	}, other)

	// Resume requests reach the seed step without an instance ID; the
	// instance being rebuilt is what identifies the queue.
	req := ScanRequest{IsResume: true, Targets: []string{target}}
	inst := &ScanInstance{ID: "queue-mine", Name: "mine", Instruction: "mine"}
	s.seedResumeInstanceFromRecord(inst, req)
	if inst.Name != "mine" || inst.Instruction != "mine" {
		t.Fatalf("resumed instance took another queue's record: name=%q instruction=%q", inst.Name, inst.Instruction)
	}

	// The queue's own record is still used.
	own := s.makeScanDir(target)
	s.saveScanRecordTo(&ScanRecord{
		ID:          filepath.Base(own),
		InstanceID:  "queue-mine",
		Name:        "mine, saved",
		Target:      target,
		Instruction: "mine, saved",
		StartedAt:   time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano),
		Status:      "stopped",
	}, own)
	s.seedResumeInstanceFromRecord(inst, req)
	if inst.Name != "mine, saved" || inst.Instruction != "mine, saved" {
		t.Fatalf("resumed instance ignored its own record: name=%q instruction=%q", inst.Name, inst.Instruction)
	}
}

// A wildcard scan stores its root host as a child record with the parent's
// instance ID and target. The fallback must resume the parent's folder, not
// the newer child's.
func TestScanDirForResumeSkipsWildcardChildRecords(t *testing.T) {
	s := newTestServer(t, nil)
	const target = "wild.example.test"
	now := time.Now().UTC()

	parent := s.makeScanDir(target)
	s.saveScanRecordTo(&ScanRecord{
		ID:         filepath.Base(parent),
		InstanceID: "queue-mine",
		Target:     target,
		ScanMode:   "wildcard",
		StartedAt:  now.Add(-time.Hour).Format(time.RFC3339Nano),
		Status:     "stopped",
	}, parent)
	child := s.makeScanDir(target)
	s.saveScanRecordTo(&ScanRecord{
		ID:           filepath.Base(child),
		InstanceID:   "queue-mine",
		Target:       target,
		ParentTarget: target,
		StartedAt:    now.Format(time.RFC3339Nano),
		Status:       "stopped",
	}, child)

	req := ScanRequest{IsResume: true, InstanceID: "queue-mine", ResumeActiveTarget: "first.example.test"}
	dir, resumed := s.scanDirForResume(req, target)
	if !resumed || filepath.Clean(dir) != filepath.Clean(parent) {
		t.Fatalf("resumed %q (resumed=%v), want the parent folder %q", dir, resumed, parent)
	}
}
