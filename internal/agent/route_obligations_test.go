package agent

import (
	"slices"
	"testing"
)

func requestRoute(s *ScanState, command, output string) {
	args := map[string]string{"tool_name": "terminal_execute", "command": command, "output": output}
	hookWorkTracker(s, args)
	hookReconResultTracker(s, args)
	hookCoverageCredit(s, args)
}

// One plain request cannot show that a route takes no input, so the route must
// not drop out of the plan with it.
func TestPlainRequestKeepsARouteInThePlan(t *testing.T) {
	s := NewScanState()
	s.DiscoveredEndpoints = []string{"/greet", "/orders"}
	if got := ApplicableClassesForEndpoint(s, "/greet"); len(got) < len(requiredCoverageClasses()) {
		t.Fatalf("a route known by its path owes every baseline class, got %v", got)
	}

	requestRoute(s, "curl -s https://app.test/greet", "<h1>Hello</h1>")
	if got := ApplicableClassesForEndpoint(s, "/greet"); !slices.Equal(got, []string{"parameter_mining"}) {
		t.Fatalf("after one plain request the route owes the search for parameters, got %v", got)
	}

	requestRoute(s, "arjun -u https://app.test/greet", "[*] Scanning 0/1: https://app.test/greet\n[+] Parameters found: user")
	got := ApplicableClassesForEndpoint(s, "/greet")
	for _, class := range append([]string{"parameter_mining"}, inputTestedClasses...) {
		if !slices.Contains(got, class) {
			t.Errorf("a route that takes input owes %s, got %v", class, got)
		}
	}
}

// A search over a list of routes covers each route it names, and only those.
func TestOneParameterSearchCoversManyRoutes(t *testing.T) {
	s := NewScanState()
	s.DiscoveredEndpoints = []string{"/a", "app.test/b", "other.test/a", "/c"}
	requestRoute(s, "arjun -i urls.txt --stable",
		"[*] Scanning 0/2: https://app.test/a\n[-] No parameters were discovered.\n[*] Scanning 1/2: https://app.test/b\n[-] No parameters were discovered.")
	for endpoint, want := range map[string]bool{"/a": true, "app.test/b": true, "other.test/a": false, "/c": false} {
		if got := endpointTestedForClass(s, endpoint, "parameter_mining"); got != want {
			t.Errorf("%s searched = %v, want %v", endpoint, got, want)
		}
	}

	// A search that did not run covers nothing.
	failed := NewScanState()
	failed.DiscoveredEndpoints = []string{"/c"}
	args := map[string]string{"tool_name": "terminal_execute", "command": "arjun -i urls.txt # https://app.test/c", "error": "arjun: command not found"}
	hookReconResultTracker(failed, args)
	if endpointTestedForClass(failed, "/c", "parameter_mining") {
		t.Error("a failed search counts as done")
	}
}

// A check no route owes is closed as not applicable, never as completed, and
// only once the search for parameters can no longer turn up input.
func TestCheckWithoutARouteIsNotCompleted(t *testing.T) {
	s := NewScanState()
	s.EndpointInventorySaved = true
	s.DiscoveredEndpoints = []string{"/about"}
	s.Plan = AutoPlanFromState(s)
	s.PlanBuilt = true
	requestRoute(s, "curl -s https://app.test/about", "<h1>About</h1>")
	reconcilePlan(s)
	if got := s.Plan.Get("test-sqli"); got.Status != TaskPending {
		t.Fatalf("sqli is %s (%s) while the page was not searched for parameters", got.Status, got.Disposition)
	}
	if got := s.Plan.Get("test-csrf"); got.Status != TaskSkipped || got.Disposition != DispositionNotApplicable {
		t.Errorf("csrf is %s (%s) although no route changes anything", got.Status, got.Disposition)
	}

	requestRoute(s, "arjun -u https://app.test/about", "[*] Scanning 0/1: https://app.test/about\n[-] No parameters were discovered.")
	reconcilePlan(s)
	reconcilePlan(s)
	if got := s.Plan.Get("test-parameter_mining"); got.Status != TaskCompleted {
		t.Errorf("parameter mining is %s after the only page was searched", got.Status)
	}
	if got := s.Plan.Get("test-sqli"); got.Status != TaskSkipped || got.Disposition != DispositionNotApplicable {
		t.Errorf("sqli is %s (%s), want not applicable: nothing takes input", got.Status, got.Disposition)
	}

	// Input that shows up later brings the check back.
	requestRoute(s, "curl -s 'https://app.test/search?q=x'", "results")
	refreshPlanForSurface(s)
	reconcilePlan(s)
	if got := s.Plan.Get("test-sqli"); got.Status != TaskPending {
		t.Errorf("sqli is %s (%s) although /search takes input", got.Status, got.Disposition)
	}
}
