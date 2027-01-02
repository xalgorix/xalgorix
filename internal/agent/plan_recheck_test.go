package agent

import (
	"strings"
	"testing"
)

// recheckState is a scan in coverage rounds with one dynamic route, whose XXE
// check was judged not applicable while the SQL injection check is open.
func recheckState(t *testing.T) (*ScanState, *Task) {
	t.Helper()
	s := NewScanState()
	s.EpochCoverage = true
	s.ReconDone, s.EndpointInventorySaved = true, true
	s.ScanTargets = []string{"https://app.test"}
	observe(s, "app.test/search", "GET", "text/html", "q")
	s.Plan = AutoPlanFromState(s)
	s.PlanBuilt = true
	ensureCoverageEpoch(s)
	xxe := s.Plan.Get("test-xxe")
	if xxe == nil {
		t.Fatal("no test-xxe task")
	}
	a := &Agent{state: s}
	if r, _ := a.updatePlanTool(map[string]string{"task_id": "test-xxe", "status": "skipped", "disposition": "not_applicable",
		"notes": "No route of this application reads XML; every body observed is a plain form."}); r.Error != "" {
		t.Fatal(r.Error)
	}
	return s, xxe
}

func observe(s *ScanState, endpoint, method, contentType string, parameters ...string) {
	o := SurfaceObservation{Endpoint: endpoint, Method: method, ContentType: contentType, Source: "request", Promote: true}
	for _, p := range parameters {
		o.Parameters = append(o.Parameters, SurfaceParameter{Name: p, Location: "query"})
	}
	RecordSurfaceObservation(s, o)
}

// settleOthers closes every open check except the named one.
func settleOthers(s *ScanState, except string) {
	for _, t := range s.Plan.Tasks {
		if t.ID != except && (t.Status == TaskPending || t.Status == TaskActive) {
			t.Status = TaskCompleted
		}
	}
}

func TestOutdatedJudgmentWaitsForTheEndOfTheRound(t *testing.T) {
	s, xxe := recheckState(t)
	for _, route := range []string{"app.test/import", "app.test/soap", "app.test/feed"} {
		observe(s, route, "POST", "application/xml")
		refreshEnginePlan(s)
		if xxe = s.Plan.Get("test-xxe"); xxe.Status != TaskSkipped || !xxe.Recheck {
			t.Fatalf("after %s: status=%s recheck=%v, want it to wait", route, xxe.Status, xxe.Recheck)
		}
		if phase := dispositionForPhase(s, xxe.Phase, true); phase.Status != PhasePending && phase.Status != PhaseActive {
			t.Fatalf("its phase reads %s while the check waits", phase.Status)
		}
	}

	settleOthers(s, "test-xxe")
	s.CoverageBaseline = append([]string(nil), s.DiscoveredEndpoints...)
	reconcilePlan(s)
	if xxe.Status != TaskPending || xxe.Recheck || xxe.Disposition != "" {
		t.Fatalf("not reopened at the end of the round: %+v", xxe)
	}
	for _, want := range []string{"Reopened", "app.test/import", "No route of this application reads XML"} {
		if !strings.Contains(xxe.Notes, want) {
			t.Errorf("the notes do not say %q: %s", want, xxe.Notes)
		}
	}
	if phase := dispositionForPhase(s, xxe.Phase, true); phase.Status == PhaseCompleted {
		t.Error("its phase counts as completed")
	}

	// Judged again with the new routes in view, it stays closed.
	a := &Agent{state: s}
	if r, _ := a.updatePlanTool(map[string]string{"task_id": "test-xxe", "status": "skipped", "disposition": "not_applicable",
		"notes": "The three XML routes answer 415 to every XML body, so no parser is reachable."}); r.Error != "" {
		t.Fatal(r.Error)
	}
	reconcilePlan(s)
	refreshEnginePlan(s)
	if xxe = s.Plan.Get("test-xxe"); xxe.Status != TaskSkipped || xxe.Recheck {
		t.Fatalf("reopened without anything new: %+v", xxe)
	}
}

// A finish cannot pass over a judgment the surface has outgrown.
func TestFinishSeesOutdatedJudgments(t *testing.T) {
	s, _ := recheckState(t)
	observe(s, "app.test/import", "POST", "application/xml")
	refreshEnginePlan(s)
	settleOthers(s, "test-xxe")
	s.CoverageBaseline = append([]string(nil), s.DiscoveredEndpoints...)
	if r := hookFinishGatekeeper(s, map[string]string{}); !r.Block {
		t.Error("the finish goes through")
	}
	if xxe := s.Plan.Get("test-xxe"); xxe.Status != TaskPending {
		t.Fatalf("the judgment still stands: %+v", xxe)
	}
}

func TestSaturatedFinishCountsOutdatedJudgmentsAsUntested(t *testing.T) {
	s, _ := recheckState(t)
	s.ConvergeFinish = true
	observe(s, "app.test/import", "POST", "application/xml")
	refreshEnginePlan(s)
	before := untestedAtFinishCount(s)
	closeSoftTasksForFinish(s)
	if xxe := s.Plan.Get("test-xxe"); xxe.Recheck || xxe.Disposition == DispositionNotApplicable {
		t.Fatalf("closed as not applicable: %+v", xxe)
	}
	if untestedAtFinishCount(s) <= before {
		t.Error("the finish does not count it as untested")
	}
}

// Without rounds there is no later point to look again, so it reopens at once.
func TestOutdatedJudgmentReopensAtOnceWithoutRounds(t *testing.T) {
	s, _ := recheckState(t)
	s.EpochCoverage = false
	observe(s, "app.test/import", "POST", "application/xml")
	refreshEnginePlan(s)
	if xxe := s.Plan.Get("test-xxe"); xxe.Status != TaskPending {
		t.Fatalf("status %s, want pending", xxe.Status)
	}
}

func TestEachCheckIsPlannedOnce(t *testing.T) {
	s := NewScanState()
	s.DetectedTechs = map[string]bool{"php": true}
	observe(s, "app.test/view", "GET", "text/html", "file")
	s.Plan = AutoPlanFromState(s)
	seen := map[string]string{}
	for _, task := range s.Plan.Tasks {
		class := CanonicalVulnClassID(task.VulnClass)
		if class == "" {
			continue
		}
		if other, dup := seen[class]; dup {
			t.Errorf("%s and %s both plan %s", other, task.ID, class)
		}
		seen[class] = task.ID
	}
	if seen["path_traversal"] == "" {
		t.Fatal("no path traversal check")
	}
	// A plan, or a model, that still says test-lfi means this check.
	a := &Agent{state: s}
	if r, _ := a.updatePlanTool(map[string]string{"task_id": "test-lfi", "status": "active"}); r.Error != "" {
		t.Errorf("test-lfi: %s", r.Error)
	}
	if s.Plan.Get("test-path_traversal").Status != TaskActive {
		t.Error("test-lfi does not reach the path traversal check")
	}
}

func TestPrototypePollutionNeedsJavaScript(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(*ScanState)
		want    bool
	}{
		"Node.js backend":            {func(s *ScanState) { s.DetectedTechs["nodejs"] = true }, true},
		"client routes from scripts": {func(s *ScanState) { s.ClientRoutesDiscovered = true }, true},
		"JSON API, backend unknown":  {func(s *ScanState) { observe(s, "app.test/api/items", "POST", "application/json") }, true},
		"JSON API on a known backend": {func(s *ScanState) {
			s.DetectedTechs["php"] = true
			observe(s, "app.test/api/items", "POST", "application/json")
		}, false},
		"plain pages": {func(s *ScanState) { observe(s, "app.test/about", "GET", "text/html") }, false},
	} {
		s := NewScanState()
		tc.prepare(s)
		s.Plan = AutoPlanFromState(s)
		var task *Task
		for _, candidate := range s.Plan.Tasks {
			if CanonicalVulnClassID(candidate.VulnClass) == "prototype-pollution" {
				task = candidate
			}
		}
		if (task != nil) != tc.want {
			t.Errorf("%s: planned = %v, want %v", name, task != nil, tc.want)
			continue
		}
		if task == nil {
			continue
		}
		s.PlanBuilt = true
		a := &Agent{state: s}
		complete := map[string]string{"task_id": task.ID, "status": "completed", "notes": "Sent __proto__ keys to the JSON routes; no other object changed."}
		if r, _ := a.updatePlanTool(complete); r.Error == "" {
			t.Errorf("%s: completed without a test", name)
		}
		hookWorkTracker(s, map[string]string{"tool_name": "http_request", "method": "POST", "url": "https://app.test/api/items", "body": `{"__proto__":{"x":1}}`})
		if r, _ := a.updatePlanTool(complete); r.Error != "" {
			t.Errorf("%s: a real test does not complete it: %s", name, r.Error)
		}
	}
}
