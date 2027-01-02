package agent

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/tools/httpclient"
)

const maxAvailabilityProbeTargets = 8

// reachabilityCheckTTL is how long one availability check answers for. Plan
// tasks are often closed by the dozen in one turn, and the target should not
// get a request for each of them.
const reachabilityCheckTTL = 2 * time.Minute

// reachabilityCheck is the last answer targetAnswersNow got.
type reachabilityCheck struct {
	at     time.Time
	origin string // the address that answered, "" when none did
	status int
}

// confirmTargetUnresponsive only authorizes a scan-wide stop when every
// configured, concrete target independently fails two fresh availability
// checks. A failed discovered subdomain must not cancel work on other hosts.
func (a *Agent) confirmTargetUnresponsive() bool {
	contextID := ""
	if a.scanCtx != nil {
		contextID = a.scanCtx.ID
	}
	confirmed := confirmTargetUnresponsive(a.targets, func(target string) (int, error) {
		if err := a.ctx.Err(); err != nil {
			return 0, err
		}
		return httpclient.ProbeTarget(a.ctx, contextID, target, a.checkDialAddr)
	})
	return confirmed && a.ctx.Err() == nil
}

// operatorRuleRe matches a note that gives the operator's own rules, not the
// target's behavior, as the reason.
var operatorRuleRe = regexp.MustCompile(`(?i)\boperator\b|\binstruct(?:ion|ed)|\brules? of engagement|\bout[ -]of[ -]scope\b`)

// unreachableClaimRejection returns why an engine-owned check cannot be closed
// as blocked because of the target, or "" when it can.
//
// "blocked_unreachable" says the target cannot be reached, and the engine can
// check that, so it does: a target that answers is reachable, also when a
// firewall refuses some requests. Once such a claim was wrong, the neighboring
// label "blocked_policy" needs a request of the class to have been sent,
// so that the same untested checks are not closed under another name. A test
// the operator ruled out is never asked for.
func (a *Agent) unreachableClaimRejection(t *Task, disposition, notes string) string {
	if t == nil || t.Origin != "auto" || t.VulnClass == "" || a.state == nil {
		return ""
	}
	switch disposition {
	case DispositionBlockedUnreachable:
		origin, status := a.targetAnswersNow()
		if origin == "" {
			return ""
		}
		if a.state.UnreachableClaims == nil {
			a.state.UnreachableClaims = make(map[string]bool)
		}
		a.state.UnreachableClaims[t.ID] = true
		return fmt.Sprintf(
			"task %q (%s) cannot be closed as blocked_unreachable: %s answered just now with HTTP %d. Test the class on its applicable routes, at a slower pace if requests are being refused. A refused request (403, 406, 429) is an answer: if the target still refuses this class after you sent it, use blocked_policy and name the routes and the responses.",
			t.ID, t.VulnClass, origin, status)
	case DispositionBlockedPolicy:
		if len(a.state.UnreachableClaims) == 0 || operatorRuleRe.MatchString(notes) ||
			!classNeedsRequestEvidence(t.VulnClass) || classExercisedTargetWide(a.state, t.VulnClass) ||
			a.state.RefusedClasses[CanonicalVulnClassID(t.VulnClass)] {
			return ""
		}
		return fmt.Sprintf(
			"task %q (%s) cannot be closed as blocked_policy yet: the target answers, and no %s test has been sent to it. Send at least one to an applicable route, then record which route refused it and how. If the operator ruled this test out, say so in the note.",
			t.ID, t.VulnClass, t.VulnClass)
	}
	return ""
}

// classNeedsRequestEvidence reports whether the engine recognizes a test of
// this class by the request it sends. Authentication is tracked by dimension,
// and lanes about the whole target or judged by their notes have no such
// request. Ordinary requests can test the classes in the list too, so they are
// not held to it either.
func classNeedsRequestEvidence(class string) bool {
	def, ok := LookupVulnClass(class)
	if !ok || def.WholeTarget || def.Exploratory {
		return false
	}
	switch def.ID {
	case "auth", "business-logic":
		return false
	}
	return true
}

// targetAnswersNow sends a plain request to the scan's targets and returns the
// first address that answers as an application and its status. It returns ""
// when none does, or when that cannot be told: without a concrete target, in a
// passive scan, or when the scan is ending.
func (a *Agent) targetAnswersNow() (string, int) {
	if a.ctx == nil || a.ctx.Err() != nil || NormalizeActivityMode(a.scanIntensity) == ActivityModePassive {
		return "", 0
	}
	if time.Since(a.reachability.at) < reachabilityCheckTTL {
		return a.reachability.origin, a.reachability.status
	}
	contextID := ""
	if a.scanCtx != nil {
		contextID = a.scanCtx.ID
	}
	origin, status := firstAnsweringTarget(a.targets, func(target string) (int, error) {
		return httpclient.ProbeTarget(a.ctx, contextID, target, a.checkDialAddr)
	})
	a.reachability = reachabilityCheck{at: time.Now(), origin: origin, status: status}
	return origin, status
}

func firstAnsweringTarget(targets []string, probe func(string) (int, error)) (string, int) {
	if len(targets) > maxAvailabilityProbeTargets {
		targets = targets[:maxAvailabilityProbeTargets]
	}
	for _, raw := range targets {
		for _, origin := range targetOrigins(raw) {
			if status, err := probe(origin); err == nil && !gatewayDownStatus(status) {
				return origin, status
			}
		}
	}
	return "", 0
}

// targetOrigins returns the web addresses a configured target can mean, or nil
// when it names no concrete one. A bare hostname does not identify the
// protocol, so it means both.
func targetOrigins(raw string) []string {
	target := strings.TrimSpace(raw)
	if target == "" || strings.ContainsAny(target, "*{}") {
		return nil
	}
	candidates := []string{target}
	if !strings.Contains(target, "://") {
		candidates = []string{"https://" + target, "http://" + target}
	}
	origins := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		parsed, err := url.Parse(candidate)
		if err != nil || parsed.User != nil || parsed.Hostname() == "" ||
			(parsed.Scheme != "http" && parsed.Scheme != "https") {
			return nil
		}
		origins = append(origins, parsed.Scheme+"://"+parsed.Host)
	}
	return origins
}

// gatewayDownStatus reports a status a proxy or load balancer sends when no
// backend serves the request.
func gatewayDownStatus(status int) bool {
	return status == 502 || status == 503 || status == 504 || (status >= 521 && status <= 524)
}

func confirmTargetUnresponsive(targets []string, probe func(string) (int, error)) bool {
	if len(targets) == 0 || len(targets) > maxAvailabilityProbeTargets {
		return false
	}
	seen := make(map[string]bool, len(targets))
	for _, raw := range targets {
		// Every origin a target can mean must fail before an outage can be
		// confirmed.
		origins := targetOrigins(raw)
		if len(origins) == 0 {
			return false
		}
		for _, origin := range origins {
			if seen[origin] {
				continue
			}
			seen[origin] = true
			// Two fresh failures are required. An ordinary 4xx or application
			// 500 is inconclusive, so it cannot justify canceling the scan.
			for attempt := 0; attempt < 2; attempt++ {
				status, err := probe(origin)
				if err != nil {
					if !strings.Contains(err.Error(), "request failed:") {
						return false
					}
					continue
				}
				if !gatewayDownStatus(status) {
					return false
				}
			}
		}
	}
	return len(seen) > 0
}
