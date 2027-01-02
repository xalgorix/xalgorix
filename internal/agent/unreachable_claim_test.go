package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

// unreachableClaimAgent has an engine plan for a small application and url as
// its target. Local addresses are allowed, since the test servers listen there.
func unreachableClaimAgent(url string) *Agent {
	s := NewScanState()
	s.ReconDone, s.EndpointInventorySaved = true, true
	RecordSurfaceObservation(s, SurfaceObservation{Endpoint: "/search", Method: "GET",
		Parameters: []SurfaceParameter{{Name: "q", Location: "query"}}, Source: "request", Promote: true})
	s.Plan = AutoPlanFromState(s)
	return &Agent{state: s, ctx: context.Background(), targets: []string{url},
		localGuard: scopeguard.Config{AllowLocalTargets: true}}
}

func closeTask(t *testing.T, a *Agent, id, status, notes string) string {
	t.Helper()
	result, err := a.updatePlanTool(map[string]string{"task_id": id, "status": status, "notes": notes})
	if err != nil {
		t.Fatal(err)
	}
	return result.Error
}

const firewallNote = "The firewall returns 403 for every request of the scanner, so this class is not reachable."

func TestUnreachableClaimIsRefusedWhileTheTargetAnswers(t *testing.T) {
	var requests atomic.Int32
	for _, status := range []int{200, 401, 403, 404, 429, 500} {
		requests.Store(0)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			w.WriteHeader(status)
		}))
		a := unreachableClaimAgent(srv.URL)
		refused := 0
		for _, task := range a.state.Plan.Tasks {
			if task.VulnClass == "" {
				continue
			}
			if msg := closeTask(t, a, task.ID, "blocked_unreachable", firewallNote); msg != "" {
				refused++
				if !strings.Contains(msg, "answered just now") || task.Status != TaskPending {
					t.Fatalf("HTTP %d, %s: status %s, message %q", status, task.ID, task.Status, msg)
				}
			} else {
				t.Errorf("HTTP %d: %s was closed as unreachable", status, task.ID)
			}
		}
		if refused < 10 {
			t.Fatalf("only %d checks in the plan", refused)
		}
		if got := requests.Load(); got != 1 {
			t.Errorf("HTTP %d: %d requests for %d claims in a row, want 1", status, got, refused)
		}
		srv.Close()
	}
}

func TestUnreachableClaimIsAcceptedWhenTheTargetIsDown(t *testing.T) {
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer gateway.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	for name, url := range map[string]string{"no backend": gateway.URL, "connection refused": closed.URL, "no concrete target": "*.example.test"} {
		a := unreachableClaimAgent(url)
		if msg := closeTask(t, a, "test-sqli", "blocked_unreachable", "Every request ends without an answer from the application."); msg != "" {
			t.Errorf("%s: refused: %s", name, msg)
		}
		if task := a.state.Plan.Get("test-sqli"); task.Disposition != DispositionBlockedUnreachable {
			t.Errorf("%s: disposition = %q", name, task.Disposition)
		}
		if len(a.state.UnreachableClaims) > 0 {
			t.Errorf("%s: a correct claim counts as refuted", name)
		}
	}
}

func TestPassiveScanIsNotProbedForAnUnreachableClaim(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer srv.Close()
	a := unreachableClaimAgent(srv.URL)
	a.scanIntensity = ActivityModePassive
	if msg := closeTask(t, a, "test-sqli", "blocked_unreachable", "Passive scan: the application is not contacted."); msg != "" || requests.Load() != 0 {
		t.Fatalf("message %q after %d requests, want the claim accepted without one", msg, requests.Load())
	}
}

// After a wrong "unreachable", the same untested checks must not be closed as
// blocked by policy instead. One that was sent and refused may be.
func TestPolicyBlockNeedsATestAfterAWrongUnreachableClaim(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	untouched := unreachableClaimAgent(srv.URL)
	if msg := closeTask(t, untouched, "test-sqli", "blocked_policy", "The operator excluded database tests from this engagement."); msg != "" {
		t.Fatalf("a policy block without a wrong claim before it was refused: %s", msg)
	}

	a := unreachableClaimAgent(srv.URL)
	if closeTask(t, a, "test-sqli", "blocked_unreachable", firewallNote) == "" {
		t.Fatal("the claim was accepted")
	}
	if msg := closeTask(t, a, "test-sqli", "blocked_policy", firewallNote); !strings.Contains(msg, "no sqli test has been sent") {
		t.Fatalf("closed without a test: %q", msg)
	}
	if msg := closeTask(t, a, "test-ssrf", "blocked_policy", "The scan instructions exclude server-side request tests."); msg != "" {
		t.Fatalf("asks for a test the operator ruled out: %s", msg)
	}
	hookWorkTracker(a.state, map[string]string{"tool_name": "http_request", "url": srv.URL + "/other?q=' OR '1'='1"})
	if msg := closeTask(t, a, "test-sqli", "blocked_policy", firewallNote); msg != "" {
		t.Fatalf("refused after the test was sent: %s", msg)
	}
	if msg := closeTask(t, a, "test-business-logic", "blocked_policy", firewallNote); a.state.Plan.Get("test-business-logic") != nil && msg != "" {
		t.Fatalf("a class without a recognizable request was refused: %s", msg)
	}
}

func TestFirstAnsweringTarget(t *testing.T) {
	var asked []string
	probe := func(target string) (int, error) {
		asked = append(asked, target)
		switch target {
		case "http://second.test":
			return 404, nil
		case "https://first.test":
			return 522, nil
		}
		return 0, errors.New("request failed: no route to host")
	}
	origin, status := firstAnsweringTarget([]string{"*.wild.test", "first.test", "second.test", "third.test"}, probe)
	if origin != "http://second.test" || status != 404 {
		t.Fatalf("got %q %d after %v", origin, status, asked)
	}
	if strings.Join(asked, " ") != "https://first.test http://first.test https://second.test http://second.test" {
		t.Fatalf("asked %v", asked)
	}
}

func TestReachabilityIsCheckedAgainLater(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer srv.Close()
	a := unreachableClaimAgent(srv.URL)
	a.targetAnswersNow()
	a.reachability.at = time.Now().Add(-reachabilityCheckTTL - time.Second)
	a.targetAnswersNow()
	if requests.Load() != 2 {
		t.Fatalf("%d requests, want a second check once the first is old", requests.Load())
	}
}

// A firewall that turns every test away leaves nothing known about the target.
// The scan must not read as full coverage because each test was sent once.
func TestFirewalledScanIsNotFullCoverage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	a := unreachableClaimAgent(srv.URL)
	for _, task := range a.state.Plan.Tasks {
		if task.VulnClass == "" {
			task.Status = TaskCompleted
			continue
		}
		if closeTask(t, a, task.ID, "blocked_unreachable", firewallNote) == "" {
			t.Fatalf("%s was closed as unreachable", task.ID)
		}
		a.state.VulnClassesTested[task.VulnClass] = true
		if msg := closeTask(t, a, task.ID, "blocked_policy", firewallNote); msg != "" {
			t.Fatalf("%s: %s", task.ID, msg)
		}
	}
	if status, reasons := settleCompletion(a.state); status != CompletionStatusIncomplete {
		t.Fatalf("completion = %s (%v), want %s", status, reasons, CompletionStatusIncomplete)
	}
	// The same checks under another name are no better.
	for _, task := range a.state.Plan.Tasks {
		if task.VulnClass != "" {
			task.Disposition = DispositionNotApplicable
		}
	}
	if status, reasons := settleCompletion(a.state); status != CompletionStatusIncomplete {
		t.Fatalf("not applicable: completion = %s (%v), want %s", status, reasons, CompletionStatusIncomplete)
	}
}
