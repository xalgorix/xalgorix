package agent

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// discovery_wait.go keeps host discovery from waiting for a source that does
// not come back. Discovery has no plan and no finish contract, so a model that
// kept retrying one failing source behind ever longer sleeps could hold up a
// wildcard scan for a day without finding another host.

const (
	// discoverySourceTries is how often one request to a source may be made.
	discoverySourceTries = 4
	// discoveryWaitLimit is how long discovery may sleep in total. A background
	// enumeration tool is usually done well before that.
	discoveryWaitLimit = 15 * time.Minute
	// discoveryRefusals is how many refused commands end discovery.
	discoveryRefusals = 6
	// shortestWait leaves out the pauses that only pace requests.
	shortestWait = 10 * time.Second
)

var (
	sleepRe = regexp.MustCompile(`(?i)\bsleep[\s(]+(\d+(?:\.\d+)?)([smhd]?)\b\)?`)
	loopRe  = regexp.MustCompile(`(?m)(?:^|[;&|(]|\s)(?:for|while|until)\s`)
)

// hookDiscoveryWait refuses a repeated request to a source and a wait beyond
// the limit, and ends discovery when the model does not stop trying. The hosts
// found so far are kept: the scan reads them from the session's files.
func hookDiscoveryWait(state *ScanState, args map[string]string) HookResult {
	if state == nil || !state.DiscoveryMode || state.ReconOnlyMode || state.DelegatedAgent {
		return HookResult{}
	}
	command := args["command"]
	switch args["tool_name"] {
	case "terminal_execute":
	case "python_action":
		if command = args["code"]; command == "" {
			command = args["script"]
		}
	default:
		return HookResult{}
	}

	source, wait := splitWait(command)
	reason := ""
	if wait >= shortestWait {
		if state.DiscoveryWaited+wait > discoveryWaitLimit {
			reason = fmt.Sprintf("discovery has already waited %s", state.DiscoveryWaited.Round(time.Second))
		} else {
			state.DiscoveryWaited += wait
		}
	}
	if strings.Contains(source, "://") {
		if state.DiscoverySources == nil {
			state.DiscoverySources = make(map[string]int)
		}
		if state.DiscoverySources[source] >= discoverySourceTries {
			reason = fmt.Sprintf("this source was already asked %d times", discoverySourceTries)
		} else if reason == "" {
			state.DiscoverySources[source]++
		}
	}
	if reason == "" {
		return HookResult{}
	}
	state.DiscoveryRefused++
	if state.DiscoveryRefused >= discoveryRefusals {
		return HookResult{
			StopReason:  "stuck_loop_limit",
			EmitMessage: "Host discovery ended: it kept waiting for a source that does not answer. The hosts found so far are kept.",
		}
	}
	return HookResult{
		ForceSkip: true,
		Nudge: fmt.Sprintf("⛔ Not run: %s. A source that still fails will not come back during this scan. "+
			"Leave it out, run any enumeration step you have not run yet, save the hosts you have to live_subdomains.txt, "+
			"add the note and call finish.", reason),
	}
}

// splitWait returns a command without its sleeps, with single spaces, and how
// long those sleeps last. One inside a loop is taken to run ten times.
func splitWait(command string) (rest string, wait time.Duration) {
	for _, m := range sleepRe.FindAllStringSubmatch(command, -1) {
		n, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			continue
		}
		unit := map[string]time.Duration{"m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}[strings.ToLower(m[2])]
		if unit == 0 {
			unit = time.Second
		}
		wait += time.Duration(n * float64(unit))
	}
	if loopRe.MatchString(command) {
		wait *= 10
	}
	rest = sleepRe.ReplaceAllString(command, " ")
	return strings.Trim(strings.Join(strings.Fields(rest), " "), "; &"), wait
}
