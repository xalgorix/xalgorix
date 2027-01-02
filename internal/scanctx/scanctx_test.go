package scanctx

import (
	"context"
	"os/exec"
	"strings"
	"sync"
	"testing"
)

// ── Helpers ──

func resetRegistry(t *testing.T) {
	t.Helper()
	ResetAll()
}

// ══════════════════════════════════════════════════════════
// Registry lifecycle tests
// ══════════════════════════════════════════════════════════

func TestNew(t *testing.T) {
	sc := New("test-1", "/tmp/scan")
	if sc.ID != "test-1" {
		t.Fatalf("ID = %q, want %q", sc.ID, "test-1")
	}
	if sc.ScanDir != "/tmp/scan" {
		t.Fatalf("ScanDir = %q, want %q", sc.ScanDir, "/tmp/scan")
	}
	if sc.Terminal == nil || sc.Browser == nil || sc.Ledger == nil || sc.Coverage == nil {
		t.Fatal("sub-stores must not be nil after New()")
	}
	if sc.Ctx == nil || sc.Cancel == nil {
		t.Fatal("context/cancel must not be nil after New()")
	}
	sc.Close()
}

func TestRequestRatePolicy(t *testing.T) {
	sc := New("policy-1", "")
	policy := RequestRatePolicy{MaxRPS: 3.5, Source: "test"}
	sc.SetRequestRatePolicy(policy)

	got := sc.RequestRatePolicy()
	if got != policy {
		t.Fatalf("RequestRatePolicy = %+v, want %+v", got, policy)
	}
	if got.CommandRPS() != 3 {
		t.Fatalf("CommandRPS = %d, want 3", got.CommandRPS())
	}
	if got.Delay().String() != "286ms" {
		t.Fatalf("Delay = %s, want 286ms", got.Delay())
	}

	sc.SetRequestRatePolicy(RequestRatePolicy{MaxRPS: 10, Source: "weaker"})
	if got := sc.RequestRatePolicy(); got != policy {
		t.Fatalf("weaker policy replaced stricter policy: %+v", got)
	}

	stricter := RequestRatePolicy{MaxRPS: 2, Source: "stricter"}
	sc.SetRequestRatePolicy(stricter)
	if got := sc.RequestRatePolicy(); got != stricter {
		t.Fatalf("stricter policy not applied: %+v", got)
	}
}

func TestRequestRatePolicyNormalizesSubOneRPS(t *testing.T) {
	sc := New("policy-sub-one", "")
	sc.SetRequestRatePolicy(RequestRatePolicy{MaxRPS: 0.5, Source: "custom instructions"})

	got := sc.RequestRatePolicy()
	if got.MaxRPS != 1 {
		t.Fatalf("MaxRPS = %v, want minimum supported 1", got.MaxRPS)
	}
	if !strings.Contains(got.Source, "minimum supported 1 rps") {
		t.Fatalf("Source = %q, want minimum note", got.Source)
	}
}

func TestCancelContextOfAnEndedScan(t *testing.T) {
	ResetAll()
	t.Cleanup(ResetAll)
	sc := New("scan", "")
	if err := CancelContext(sc.ID).Err(); err != nil {
		t.Errorf("a scan that never started: %v", err)
	}
	Activate(sc)
	if CancelContext(sc.ID) != sc.Ctx {
		t.Error("a running scan must give its own context")
	}
	Deactivate("another scan")
	Deactivate(sc.ID)
	if CancelContext(sc.ID).Err() == nil {
		t.Error("an ended scan must give a canceled context")
	}
	if err := CancelContext("another scan").Err(); err != nil {
		t.Errorf("a scan that was never active: %v", err)
	}
	resumed := New(sc.ID, "")
	Activate(resumed)
	if CancelContext(sc.ID) != resumed.Ctx {
		t.Error("a resumed scan must give its new context")
	}
}

func TestActivateDeactivate(t *testing.T) {
	resetRegistry(t)
	defer resetRegistry(t)

	sc := New("a", "")
	Activate(sc)

	if got := Get("a"); got != sc {
		t.Fatal("Get should return activated context")
	}
	if ActiveCount() != 1 {
		t.Fatalf("ActiveCount = %d, want 1", ActiveCount())
	}

	Deactivate("a")

	if got := Get("a"); got != nil {
		t.Fatal("Get should return nil after Deactivate")
	}
	if ActiveCount() != 0 {
		t.Fatalf("ActiveCount = %d, want 0", ActiveCount())
	}
}

func TestDeactivatePromotesDefault(t *testing.T) {
	resetRegistry(t)
	defer resetRegistry(t)

	a := New("a", "")
	b := New("b", "")
	Activate(a) // becomes default
	Activate(b)

	Deactivate("a") // should promote b

	got := Default()
	if got.ID != "b" {
		t.Fatalf("Default().ID = %q, want %q", got.ID, "b")
	}
}

func TestDefaultFallback(t *testing.T) {
	resetRegistry(t)
	defer resetRegistry(t)

	got := Default()
	if got == nil {
		t.Fatal("Default() must never return nil")
		return
	}
	if got.ID != "cli-default" {
		t.Fatalf("fallback ID = %q, want %q", got.ID, "cli-default")
	}
	if ActiveCount() != 1 {
		t.Fatal("fallback should register itself")
	}
	// Calling again should return the same instance
	if Default() != got {
		t.Fatal("Default() should be idempotent")
	}
}

func TestDeactivateNonExistent(t *testing.T) {
	resetRegistry(t)
	defer resetRegistry(t)
	// Should not panic
	Deactivate("does-not-exist")
}

func TestGetNonExistent(t *testing.T) {
	resetRegistry(t)
	defer resetRegistry(t)
	if Get("nope") != nil {
		t.Fatal("Get for unknown ID should return nil")
	}
}

func TestResetAll(t *testing.T) {
	resetRegistry(t)

	Activate(New("x", ""))
	Activate(New("y", ""))
	ResetAll()

	if ActiveCount() != 0 {
		t.Fatalf("ActiveCount after ResetAll = %d, want 0", ActiveCount())
	}
	if Get("x") != nil || Get("y") != nil {
		t.Fatal("contexts should be gone after ResetAll")
	}
}

// ══════════════════════════════════════════════════════════
// Close idempotency
// ══════════════════════════════════════════════════════════

func TestCloseIdempotent(t *testing.T) {
	sc := New("close-test", "")
	sc.Close()
	sc.Close() // must not panic
	sc.Close()

	// Context should be canceled
	if err := sc.Ctx.Err(); err != context.Canceled {
		t.Fatalf("context err = %v, want Canceled", err)
	}
}

func TestScanContextTargetsAreCopied(t *testing.T) {
	sc := New("targets-test", "")
	input := []string{" https://one.example ", "", "https://two.example"}
	sc.SetTargets(input)
	input[0] = "mutated"

	got := sc.Targets()
	if len(got) != 2 || got[0] != "https://one.example" || got[1] != "https://two.example" {
		t.Fatalf("Targets() = %#v, want trimmed defensive copy", got)
	}
	got[0] = "mutated-again"
	if again := sc.Targets(); again[0] != "https://one.example" {
		t.Fatalf("Targets leaked caller mutation: %#v", again)
	}
}

// ══════════════════════════════════════════════════════════
// TerminalState
// ══════════════════════════════════════════════════════════

func TestTerminalState_WorkDir(t *testing.T) {
	ts := NewTerminalState()
	if ts.GetWorkDir() != "" {
		t.Fatal("initial workdir should be empty")
	}
	ts.SetWorkDir("/scans/target")
	if ts.GetWorkDir() != "/scans/target" {
		t.Fatalf("GetWorkDir = %q", ts.GetWorkDir())
	}
}

func TestTerminalState_ActiveProcessCount(t *testing.T) {
	ts := NewTerminalState()
	if ts.ActiveProcessCount() != 0 {
		t.Fatal("initial count should be 0")
	}
}

func TestTerminalState_TrackUntrack(t *testing.T) {
	ts := NewTerminalState()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := &exec.Cmd{}
	ts.TrackProcess(cmd, cancel, "nmap -sV target")

	if ts.ActiveProcessCount() != 1 {
		t.Fatal("count should be 1 after track")
	}
	name, dur := ts.GetActiveCommand()
	if name != "nmap -sV target" {
		t.Fatalf("active command = %q", name)
	}
	if dur < 0 {
		t.Fatal("duration should be non-negative")
	}
	_ = ctx

	ts.UntrackProcess(cmd)
	if ts.ActiveProcessCount() != 0 {
		t.Fatal("count should be 0 after untrack")
	}
	name, _ = ts.GetActiveCommand()
	if name != "" {
		t.Fatal("active command should be cleared")
	}
}

func TestTerminalState_TrackTruncatesLongCommand(t *testing.T) {
	ts := NewTerminalState()
	_, cancel := context.WithCancel(context.Background())
	defer cancel()

	long := strings.Repeat("a", 250)
	ts.TrackProcess(&exec.Cmd{}, cancel, long)

	name, _ := ts.GetActiveCommand()
	if len(name) != 203 { // 200 + "..."
		t.Fatalf("truncated len = %d, want 203", len(name))
	}
}

func TestTerminalState_StreamCallback(t *testing.T) {
	ts := NewTerminalState()
	if ts.GetStreamCallback() != nil {
		t.Fatal("initial callback should be nil")
	}

	called := false
	ts.SetStreamCallback(func(s string) { called = true })
	cb := ts.GetStreamCallback()
	if cb == nil {
		t.Fatal("callback should be set")
	}
	cb("test")
	if !called {
		t.Fatal("callback was not invoked")
	}

	ts.ClearStreamCallback()
	if ts.GetStreamCallback() != nil {
		t.Fatal("callback should be nil after clear")
	}
}

func TestTerminalState_KillAllClearsState(t *testing.T) {
	ts := NewTerminalState()
	_, cancel := context.WithCancel(context.Background())
	ts.TrackProcess(&exec.Cmd{}, cancel, "sleep 99")

	ts.KillAll()
	if ts.ActiveProcessCount() != 0 {
		t.Fatal("KillAll should clear process group")
	}
	name, _ := ts.GetActiveCommand()
	if name != "" {
		t.Fatal("KillAll should clear active command")
	}
}

func TestTerminalState_KillAllIdempotent(t *testing.T) {
	ts := NewTerminalState()
	ts.KillAll()
	ts.KillAll() // must not panic
}

// ══════════════════════════════════════════════════════════
// BrowserState
// ══════════════════════════════════════════════════════════

func TestBrowserState_SessionPath(t *testing.T) {
	bs := NewBrowserState()
	if bs.GetSessionPath() != "" {
		t.Fatal("initial path should be empty")
	}
	bs.SetSessionPath("/tmp/session")
	if bs.GetSessionPath() != "/tmp/session" {
		t.Fatalf("GetSessionPath = %q", bs.GetSessionPath())
	}
}

func TestBrowserState_Close(t *testing.T) {
	bs := NewBrowserState()
	bs.SetSessionPath("/tmp/x")
	bs.Close()

	if bs.GetSessionPath() != "" {
		t.Fatal("path should be cleared after Close")
	}
}

func TestBrowserState_CloseIdempotent(t *testing.T) {
	bs := NewBrowserState()
	bs.Close()
	bs.Close() // must not panic
}

// ══════════════════════════════════════════════════════════
// Concurrency — run with -race
// ═══════════════════════��══════════════════════════════════

func TestConcurrentTerminalState(t *testing.T) {
	ts := NewTerminalState()
	var wg sync.WaitGroup

	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ts.SetWorkDir("/tmp")
			ts.GetWorkDir()
			ts.ActiveProcessCount()
			ts.GetActiveCommand()
		}()
	}
	wg.Wait()
}

func TestConcurrentBrowserState(t *testing.T) {
	bs := NewBrowserState()
	var wg sync.WaitGroup

	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			bs.SetSessionPath("/tmp")
			bs.GetSessionPath()
		}()
	}
	wg.Wait()
}

func TestConcurrentRegistry(t *testing.T) {
	resetRegistry(t)
	defer resetRegistry(t)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			id := string(rune('A' + n%26))
			sc := New(id, "")
			Activate(sc)
			Get(id)
			ActiveCount()
			Default()
			Deactivate(id)
		}(i)
	}
	wg.Wait()
}

// ══════════════════════════════════════════════════════════
// Session isolation
// ══════════════════════════════════════════════════════════

func TestSessionIsolation(t *testing.T) {
	resetRegistry(t)
	defer resetRegistry(t)

	a := New("session-a", "/a")
	b := New("session-b", "/b")
	Activate(a)
	Activate(b)

	a.Ledger.Upsert(Hypothesis{VulnClass: "xss", Endpoint: "/a"})
	b.Coverage.Mark("/b", "sqli")

	if got := len(a.Ledger.All()); got != 1 {
		t.Fatalf("a has %d hypotheses, want 1", got)
	}
	if got := len(b.Ledger.All()); got != 0 {
		t.Fatalf("b has %d hypotheses, want 0", got)
	}
	if a.Coverage.Has("/b", "sqli") {
		t.Fatal("a sees coverage recorded by b")
	}
	if !b.Coverage.Has("/b", "sqli") {
		t.Fatal("b lost its own coverage")
	}
}

// TestCloseReleasesEveryLeaseUnderPanic exercises Task 13.3's lease
// conservation property: every Tool_Lease cached on a Scan_Context must be
// released exactly once during Close, even if an earlier sub-step panics.
//
// We can't reach for a real *resources.ToolLease in this package without an
// import cycle, so we use BrowserState's session path as a
// stand-in for "the lease-holding sub-step ran". Once Task 10.1 caches a
// lease on BrowserState the same recovered-closure structure exercised here
// will release it.
//
// The test injects a panicking CancelFunc into Terminal.KillAll so the
// terminal sub-step blows up mid-shutdown. If the recovery boundary in
// Close were missing, Browser.Close would never run and any cached lease
// would leak. Because each sub-step is wrapped in its own deferred recover,
// Browser.Close still runs and the cached state is reset.
func TestCloseReleasesEveryLeaseUnderPanic(t *testing.T) {
	sc := New("close-panic-lease", "")

	// Pretend the browser has a lease attached — the session path is the
	// visible signal that Browser.Close ran, and Close releases a real lease
	// right after clearing it.
	sc.Browser.SetSessionPath("/tmp/scan-session")

	// Track a "process" whose CancelFunc panics so Terminal.KillAll panics
	// mid-iteration. killTrackedProcess(&exec.Cmd{}) is a no-op (no Process
	// attached), so the panic comes from the cancel func.
	cancelInvoked := false
	panicCancel := context.CancelFunc(func() {
		cancelInvoked = true
		panic("synthetic terminal cleanup panic")
	})
	sc.Terminal.TrackProcess(&exec.Cmd{}, panicCancel, "panic-cmd")

	// Close must not propagate the panic and must still tear down Browser
	// state so any cached lease is released.
	sc.Close()

	if !cancelInvoked {
		t.Fatal("expected Terminal.KillAll to invoke the panicking cancel func")
	}
	if sc.Browser.GetSessionPath() != "" {
		t.Fatal("Browser.Close did not run after Terminal.KillAll panicked — " +
			"lease conservation under panic is broken")
	}
	if err := sc.Ctx.Err(); err != context.Canceled {
		t.Fatalf("scan context not canceled after Close: err=%v", err)
	}

	// Idempotency: a second Close must not panic and must keep the lease
	// release invariant (no double-release).
	sc.Close()
}
