package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func runDiscovery(state *ScanState, tool, command string) HookResult {
	key := "command"
	if tool == "python_action" {
		key = "code"
	}
	return hookDiscoveryWait(state, map[string]string{"tool_name": tool, key: command})
}

func TestDiscoveryStopsAskingASourceThatFails(t *testing.T) {
	state := NewScanState()
	state.DiscoveryMode = true
	refused := 0
	for i := range 20 {
		r := runDiscovery(state, "terminal_execute", fmt.Sprintf("sleep %d; curl -s  'https://source.test/?q=x'", i+1))
		if r.StopReason != "" {
			if refused != discoveryRefusals-1 || r.EmitMessage == "" {
				t.Fatalf("ended after %d refusals: %+v", refused, r)
			}
			return
		}
		if r.ForceSkip != (i >= discoverySourceTries) {
			t.Fatalf("call %d: refused = %v", i+1, r.ForceSkip)
		}
		if r.ForceSkip {
			refused++
			if !strings.Contains(r.Nudge, "finish") {
				t.Fatalf("the refusal does not say what to do: %q", r.Nudge)
			}
		}
	}
	t.Fatal("discovery never ended")
}

// The same wait behind a different request each time is a wait all the same.
func TestDiscoveryWaitHasALimit(t *testing.T) {
	for _, form := range []struct{ tool, command string }{
		{"terminal_execute", "sleep 5m && curl -s https://source.test/?page=%d"},
		{"terminal_execute", "for i in 1 2 3; do curl -s https://source.test/%d; sleep 30; done"},
		{"python_action", "import time, requests\ntime.sleep(300)\nrequests.get('https://source.test/%d')"},
	} {
		state := NewScanState()
		state.DiscoveryMode = true
		for i := range 3 {
			if r := runDiscovery(state, form.tool, fmt.Sprintf(form.command, i)); r.ForceSkip {
				t.Fatalf("%s: refused wait %d", form.command, i+1)
			}
		}
		if r := runDiscovery(state, form.tool, fmt.Sprintf(form.command, 9)); !r.ForceSkip {
			t.Errorf("%s: waited past the limit", form.command)
		}
		if r := runDiscovery(state, "terminal_execute", "subfinder -d app.test -o passive.txt"); r.ForceSkip {
			t.Error("the limit also stops enumeration that does not wait")
		}
	}
}

func TestDiscoveryWaitLeavesOrdinaryWorkAlone(t *testing.T) {
	discovery := NewScanState()
	discovery.DiscoveryMode = true
	for i := range 30 {
		for _, command := range []string{"wc -l ./live_subdomains.txt", "sleep 1; dig +short a.app.test", fmt.Sprintf("curl -s https://source.test/%d", i)} {
			if r := runDiscovery(discovery, "terminal_execute", command); r.ForceSkip || r.StopReason != "" {
				t.Fatalf("round %d refused %q: %+v", i, command, r)
			}
		}
	}

	scan := NewScanState()
	recon := NewScanState()
	recon.DiscoveryMode, recon.ReconOnlyMode = true, true
	for range 30 {
		for name, state := range map[string]*ScanState{"scan": scan, "recon-only": recon} {
			if r := runDiscovery(state, "terminal_execute", "sleep 600; curl https://app.test/"); r.ForceSkip || r.StopReason != "" {
				t.Fatalf("%s: the discovery limit applied", name)
			}
		}
	}
}

func TestSplitWait(t *testing.T) {
	for command, want := range map[string]struct {
		rest string
		wait time.Duration
	}{
		"sleep 30; curl https://a.test":                      {"curl https://a.test", 30 * time.Second},
		"curl https://a.test && sleep 2m":                    {"curl https://a.test", 2 * time.Minute},
		"time.sleep(1.5)\nx()":                               {"time. x()", 1500 * time.Millisecond},
		"while true; do curl https://a.test; sleep 20; done": {"while true; do curl https://a.test; ; done", 200 * time.Second},
		"curl https://a.test/asleep/5":                       {"curl https://a.test/asleep/5", 0},
		"curl 'https://a.test/?q=sleep'":                     {"curl 'https://a.test/?q=sleep'", 0},
	} {
		if rest, wait := splitWait(command); rest != want.rest || wait != want.wait {
			t.Errorf("splitWait(%q) = %q, %s; want %q, %s", command, rest, wait, want.rest, want.wait)
		}
	}
}
