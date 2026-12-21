package agent

import (
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/reconmemory"
)

// maxSeededEndpoints bounds how many prior-scan endpoints are written into the
// seeding note, so a huge target cannot bloat the agent's context.
const maxSeededEndpoints = 500

// reconMemoryStore returns the cross-scan recon store when the feature is
// enabled and a data directory is configured, else nil. Callers treat nil as
// "feature off" and do nothing.
func (a *Agent) reconMemoryStore() *reconmemory.Store {
	if a.cfg == nil || !a.cfg.ReconMemory || strings.TrimSpace(a.cfg.DataDir) == "" {
		return nil
	}
	s := reconmemory.New(filepath.Join(a.cfg.DataDir, "recon-memory"))
	// Isolate per tenant when configured, so a DataDir shared across tenants
	// cannot seed one tenant's endpoints into another's scan.
	if ns := strings.TrimSpace(a.cfg.ReconMemoryNamespace); ns != "" {
		s = s.WithNamespace(ns)
	}
	return s
}

// seedReconMemory, when the feature is enabled, loads the attack surface found in
// a prior scan of the primary target (within the TTL) and records it as a note
// so the planner can re-verify those endpoints instead of rediscovering them.
// The endpoints are explicitly UNCONFIRMED: nothing is marked tested and nothing
// may be reported without fresh proof. Root agent only; safe no-op otherwise.
func (a *Agent) seedReconMemory(targets []string) {
	store := a.reconMemoryStore()
	if store == nil || a.scanCtx == nil || a.scanCtx.Notes == nil || len(targets) == 0 {
		return
	}
	ttl := time.Duration(a.cfg.ReconMemoryTTLHours) * time.Hour
	rec, ok := store.Load(targets[0], ttl)
	if !ok || len(rec.Endpoints) == 0 {
		return
	}
	eps := rec.Endpoints
	truncated := false
	if len(eps) > maxSeededEndpoints {
		eps = eps[:maxSeededEndpoints]
		truncated = true
	}
	age := time.Since(rec.UpdatedAt).Round(time.Hour)
	note := fmt.Sprintf(
		"Endpoints seen in a PRIOR scan of %s (~%s ago). Treat every one as UNCONFIRMED: it may be stale, removed, or changed. Re-verify with a live request before relying on it, and never report one as a finding without fresh proof from this scan.\nDiscovered Endpoints:\n%s",
		rec.Target, age, strings.Join(eps, "\n"))
	if truncated {
		note += fmt.Sprintf("\n… (%d more omitted)", len(rec.Endpoints)-maxSeededEndpoints)
	}
	a.scanCtx.Notes.Set("Prior Recon (re-verify)", note)
	a.emit(Event{Type: "message", Content: fmt.Sprintf(
		"🗂️ Recon memory: seeded %d endpoint(s) from a prior scan of %s (~%s ago) as unconfirmed leads to re-verify.",
		len(eps), rec.Target, age)})
}

// saveReconMemory, when the feature is enabled, persists this scan's discovered
// endpoints keyed by the primary target host so a later scan can reuse them.
// Root agent only (delegated specialists share the same coverage and must not
// double-write); a failure is logged and never affects the scan.
func (a *Agent) saveReconMemory() {
	store := a.reconMemoryStore()
	if store == nil || a.delegatedAgentID != "" || a.scanCtx == nil || a.scanCtx.Coverage == nil {
		return
	}
	targets := a.scanCtx.Targets()
	if len(targets) == 0 {
		return
	}
	eps := a.scanCtx.Coverage.Endpoints()
	if len(eps) == 0 {
		return
	}
	if err := store.Save(targets[0], eps); err != nil {
		log.Printf("[recon-memory] save failed: %v", err)
	}
}
