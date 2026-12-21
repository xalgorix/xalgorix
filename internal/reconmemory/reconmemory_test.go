package reconmemory

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	s := New(t.TempDir())
	if err := s.Save("https://example.com/app", []string{"/a", "/b"}); err != nil {
		t.Fatalf("save: %v", err)
	}
	rec, ok := s.Load("example.com", time.Hour)
	if !ok {
		t.Fatal("expected a fresh record")
	}
	if rec.Target != "example.com" {
		t.Errorf("target = %q, want example.com", rec.Target)
	}
	if len(rec.Endpoints) != 2 || rec.Endpoints[0] != "/a" || rec.Endpoints[1] != "/b" {
		t.Errorf("endpoints = %v, want sorted [/a /b]", rec.Endpoints)
	}
}

func TestHostNormalizationMatches(t *testing.T) {
	s := New(t.TempDir())
	// Saved under one URL form; must load under another form of the same host.
	if err := s.Save("http://user@Example.COM/first?x=1", []string{"/x"}); err != nil {
		t.Fatalf("save: %v", err)
	}
	if _, ok := s.Load("https://example.com/second#frag", time.Hour); !ok {
		t.Error("expected scheme/path/case/userinfo differences to resolve to the same host")
	}
	// A different port is a different key.
	if _, ok := s.Load("example.com:8443", time.Hour); ok {
		t.Error("a different port must not match")
	}
}

func TestTTLExpiry(t *testing.T) {
	s := New(t.TempDir())
	if err := s.Save("example.com", []string{"/a"}); err != nil {
		t.Fatalf("save: %v", err)
	}
	// Any elapsed time exceeds a 1ns TTL.
	time.Sleep(2 * time.Millisecond)
	if _, ok := s.Load("example.com", time.Nanosecond); ok {
		t.Error("expected the record to be treated as stale")
	}
	// ttl<=0 disables the freshness check.
	if _, ok := s.Load("example.com", 0); !ok {
		t.Error("ttl<=0 should ignore staleness")
	}
}

func TestSaveMergesUnion(t *testing.T) {
	s := New(t.TempDir())
	if err := s.Save("example.com", []string{"/a", "/b"}); err != nil {
		t.Fatalf("save1: %v", err)
	}
	if err := s.Save("example.com", []string{"/b", "/c", "  ", ""}); err != nil {
		t.Fatalf("save2: %v", err)
	}
	rec, ok := s.Load("example.com", time.Hour)
	if !ok {
		t.Fatal("expected a record")
	}
	want := []string{"/a", "/b", "/c"} // sorted union, blanks dropped
	if len(rec.Endpoints) != len(want) {
		t.Fatalf("endpoints = %v, want %v", rec.Endpoints, want)
	}
	for i := range want {
		if rec.Endpoints[i] != want[i] {
			t.Fatalf("endpoints = %v, want %v", rec.Endpoints, want)
		}
	}
}

func TestNamespaceIsolation(t *testing.T) {
	dir := t.TempDir() // one shared DataDir, as a multi-tenant deployment might have
	a := New(dir).WithNamespace("org-a")
	b := New(dir).WithNamespace("org-b")
	flat := New(dir) // no namespace (self-host / single tenant)

	if err := a.Save("example.com", []string{"/secret-a"}); err != nil {
		t.Fatalf("save a: %v", err)
	}
	// A different tenant must NOT see org-a's record for the same host.
	if _, ok := b.Load("example.com", time.Hour); ok {
		t.Error("tenant b leaked tenant a's record for the same host")
	}
	// The flat (un-namespaced) store must not see a namespaced record either.
	if _, ok := flat.Load("example.com", time.Hour); ok {
		t.Error("flat store leaked a namespaced record")
	}
	// org-a still reads its own record.
	rec, ok := a.Load("example.com", time.Hour)
	if !ok || len(rec.Endpoints) != 1 || rec.Endpoints[0] != "/secret-a" {
		t.Errorf("org-a should read its own record; got %v ok=%v", rec, ok)
	}
	// A nil receiver stays nil; empty-dir stays disabled regardless of namespace.
	var nilStore *Store
	if nilStore.WithNamespace("x") != nil {
		t.Error("nil receiver WithNamespace should stay nil")
	}
	if _, ok := New("").WithNamespace("x").Load("example.com", time.Hour); ok {
		t.Error("empty-dir store should stay disabled under a namespace")
	}
}

func TestConcurrentSavesNoCorruption(t *testing.T) {
	s := New(t.TempDir())
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = s.Save("example.com", []string{fmt.Sprintf("/p%d", i)})
		}(i)
	}
	wg.Wait()
	// The unique-temp + atomic-rename write must leave a parseable file after
	// concurrent saves (the read-merge-write race may drop some endpoints, but
	// never corrupt the record).
	rec, ok := s.Load("example.com", time.Hour)
	if !ok {
		t.Fatal("expected a readable record after concurrent saves")
	}
	if len(rec.Endpoints) == 0 {
		t.Error("expected at least one endpoint to survive")
	}
}

func TestMisses(t *testing.T) {
	s := New(t.TempDir())
	if _, ok := s.Load("never-saved.example", time.Hour); ok {
		t.Error("unknown target should miss")
	}
	// Saving nothing, or for an empty target, is a no-op that writes no record.
	if err := s.Save("example.com", nil); err != nil {
		t.Errorf("empty save: %v", err)
	}
	if _, ok := s.Load("example.com", time.Hour); ok {
		t.Error("empty save should not create a record")
	}
	if err := s.Save("", []string{"/a"}); err != nil {
		t.Errorf("empty-target save: %v", err)
	}
	// A disabled store (no dir) never errors and never loads.
	var disabled *Store
	if err := disabled.Save("example.com", []string{"/a"}); err != nil {
		t.Errorf("nil store save: %v", err)
	}
	if _, ok := disabled.Load("example.com", time.Hour); ok {
		t.Error("nil store should miss")
	}
	if _, ok := New("").Load("example.com", time.Hour); ok {
		t.Error("empty-dir store should miss")
	}
}
