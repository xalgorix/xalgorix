package agent

import (
	"sort"
	"time"
)

// withRateLimitBackoff overrides the progressive rate-limit backoff policy.
// Used by tests to verify retry loops without sleeping real seconds.
func withRateLimitBackoff(fn func(int) time.Duration) AgentOption {
	return func(a *Agent) {
		a.rateLimitBackoffFn = fn
	}
}

// authPendingDimensions lists applicable-but-unsettled dimensions, for
// plan-brief nudges and telemetry.
func authPendingDimensions(state *ScanState) []string {
	var pending []string
	for _, dim := range sortedAuthDimensions(state) {
		switch state.AuthCoverage[dim] {
		case "complete", "not_applicable", "blocked":
		default:
			pending = append(pending, dim)
		}
	}
	return pending
}

// SetStatus transitions a task and returns the task (or nil if not found).
func (p *Plan) SetStatus(id string, status TaskStatus) *Task {
	t := p.Get(id)
	if t == nil {
		return nil
	}
	t.Status = status
	return t
}

// AutoPlan builds a coverage-grounded plan from the seeded attack surface and
// the methodology, without needing the LLM to call build_plan. It is the
// fallback when the operator supplied an OpenAPI/HAR/Postman context (so the
// engine already knows the real endpoints) or when recon has surfaced
// endpoints via notes. Tasks are grouped per vuln class across endpoints to
// keep the graph tractable.
//
// endpoints may be empty (pure black-box): the plan then covers the methodology
// phases as whole-target tasks, which the model refines once it discovers
// surface. detectedTechs nudges the tech-specific classes (e.g. java → ssti).
//
// AutoPlan is the FULL-methodology entry (no phase restriction); the
// phase-scoped variant is AutoPlanFromState, which consults
// state.AllowedPhases and derives bounded technical prerequisites.
func AutoPlan(endpoints []string, detectedTechs map[string]bool) *Plan {
	return buildEnginePlan(nil, endpoints, detectedTechs, phaseScopeFor(nil))
}

// MarkReconDimensionNA records a typed not-applicable disposition. Returns
// false (and records nothing) when the dimension name is unknown, or engine
// evidence contradicts the N/A. The typed syntax in update_plan notes is
// "dimension: not_applicable \u2014 reason"; a bare "dimension: <prose>" line
// is NOT accepted.
func MarkReconDimensionNA(state *ScanState, dimension string) bool {
	return markReconDisposition(state, dimension, "not_applicable") == nil
}

// MarkReconDispositionBlocked records a typed blocked disposition
// ("dimension: blocked \u2014 reason").
func MarkReconDispositionBlocked(state *ScanState, dimension string) bool {
	return markReconDisposition(state, dimension, "blocked") == nil
}

// endpointProvenance returns the sorted observation sources of an endpoint.
func endpointProvenance(state *ScanState, endpoint string) []string {
	if state == nil || state.EndpointProvenance == nil {
		return nil
	}
	set := state.EndpointProvenance[endpoint]
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
