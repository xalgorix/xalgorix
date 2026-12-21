package agent

import (
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

// TestReconMemorySaveThenSeed exercises the full wiring: a root scan saves its
// discovered endpoints, and a later root scan of the same host seeds them back
// as an advisory, clearly-unconfirmed note.
func TestReconMemorySaveThenSeed(t *testing.T) {
	cfg := &config.Config{ReconMemory: true, ReconMemoryTTLHours: 168, DataDir: t.TempDir()}

	sctx := scanctx.New("scan-1", t.TempDir())
	sctx.SetTargets([]string{"https://example.com"})
	sctx.Coverage.Mark("https://example.com/api/users", "idor")
	sctx.Coverage.Mark("https://example.com/login", "sqli")
	(&Agent{cfg: cfg, scanCtx: sctx, events: make(chan Event, 16)}).saveReconMemory()

	sctx2 := scanctx.New("scan-2", t.TempDir())
	(&Agent{cfg: cfg, scanCtx: sctx2, events: make(chan Event, 16)}).
		seedReconMemory([]string{"http://example.com/whatever"}) // different URL form, same host

	note, ok := sctx2.Notes.Get("Prior Recon (re-verify)")
	if !ok {
		t.Fatal("expected a Prior Recon note after seeding a known target")
	}
	if !strings.Contains(note, "/api/users") || !strings.Contains(note, "/login") {
		t.Errorf("seed note missing prior endpoints: %q", note)
	}
	if !strings.Contains(note, "UNCONFIRMED") {
		t.Errorf("seed note must flag endpoints as unconfirmed: %q", note)
	}
}

// TestReconMemoryDisabledIsNoOp confirms the default (disabled) config neither
// saves nor seeds — the guarantee that keeps default scans unchanged.
func TestReconMemoryDisabledIsNoOp(t *testing.T) {
	cfg := &config.Config{ReconMemory: false, DataDir: t.TempDir()}
	sctx := scanctx.New("scan", t.TempDir())
	sctx.SetTargets([]string{"https://example.com"})
	sctx.Coverage.Mark("https://example.com/x", "sqli")
	a := &Agent{cfg: cfg, scanCtx: sctx, events: make(chan Event, 16)}
	a.saveReconMemory()
	a.seedReconMemory([]string{"https://example.com"})
	if _, ok := sctx.Notes.Get("Prior Recon (re-verify)"); ok {
		t.Error("disabled recon memory must not seed a note")
	}
}

// TestReconMemoryUnknownTargetNoSeed confirms a first-ever scan of a target
// (no stored record) is not seeded.
func TestReconMemoryUnknownTargetNoSeed(t *testing.T) {
	cfg := &config.Config{ReconMemory: true, ReconMemoryTTLHours: 168, DataDir: t.TempDir()}
	sctx := scanctx.New("scan", t.TempDir())
	a := &Agent{cfg: cfg, scanCtx: sctx, events: make(chan Event, 16)}
	a.seedReconMemory([]string{"https://never-scanned.example"})
	if _, ok := sctx.Notes.Get("Prior Recon (re-verify)"); ok {
		t.Error("unknown target must not seed a note")
	}
}

// TestReconMemoryChildAgentDoesNotSave confirms delegated specialists do not
// write recon memory (only the root agent does), so coverage is persisted once.
func TestReconMemoryChildAgentDoesNotSave(t *testing.T) {
	cfg := &config.Config{ReconMemory: true, ReconMemoryTTLHours: 168, DataDir: t.TempDir()}
	sctx := scanctx.New("scan", t.TempDir())
	sctx.SetTargets([]string{"https://child.example"})
	sctx.Coverage.Mark("https://child.example/x", "sqli")
	(&Agent{cfg: cfg, scanCtx: sctx, events: make(chan Event, 16), delegatedAgentID: "lane-1"}).saveReconMemory()

	sctx2 := scanctx.New("scan2", t.TempDir())
	(&Agent{cfg: cfg, scanCtx: sctx2, events: make(chan Event, 16)}).
		seedReconMemory([]string{"https://child.example"})
	if _, ok := sctx2.Notes.Get("Prior Recon (re-verify)"); ok {
		t.Error("a delegated agent must not persist recon memory")
	}
}
