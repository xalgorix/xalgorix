package agent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

func modelErrorAgent(t *testing.T, cfg *config.Config, backoff time.Duration) *Agent {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &Agent{
		ctx: ctx, cancel: cancel, cfg: cfg, state: NewScanState(), scanBudget: newScanBudget(),
		events: make(chan Event, 256), rateLimitBackoffFn: func(int) time.Duration { return backoff },
	}
}

// A provider outage is waited for and then pauses the scan, like an overload.
// It used to end the scan for good after 25 attempts.
func TestOutagePausesTheScan(t *testing.T) {
	for name, text := range map[string]string{
		"500":                `LLM request failed after 5 retries: API returned 500: {"error":{"message":"internal error"}}`,
		"502":                "LLM request failed after 5 retries: API returned 502: <html>Bad Gateway</html>",
		"503":                "LLM request failed after 5 retries: API returned 503: Service Unavailable",
		"connection refused": `LLM request failed after 5 retries: request failed: Post "http://provider.invalid/v1/chat/completions": dial tcp 192.0.2.1:443: connect: connection refused`,
		"unknown host":       `LLM request failed after 5 retries: request failed: Post "http://provider.invalid/v1/chat/completions": dial tcp: lookup provider.invalid: no such host`,
		"no answer":          `LLM request canceled: request failed: Post "http://provider.invalid/v1/chat/completions": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`,
	} {
		t.Run(name, func(t *testing.T) {
			a := modelErrorAgent(t, &config.Config{MaxRateLimitWaitSec: 1}, 20*time.Millisecond)
			a.state.ConsecutiveErrors = 24 // one more unexplained error would end the scan
			attempts := 1
			for !a.handleModelError(errors.New(text), 0) {
				attempts++
			}
			close(a.events)
			var seen []string
			var last Event
			for event := range a.events {
				seen = append(seen, event.Type)
				last = event
			}
			if attempts < 25 {
				t.Errorf("the scan gave up after %d attempts, before its wait was used up", attempts)
			}
			if last.Type != "paused" || last.AbortReason != "provider_overloaded" || a.terminalOutcome.Load() != nil {
				t.Errorf("the scan ended with %+v, want a pause", last)
			}
			// The log names the error once, not for each attempt.
			if strings.Join(seen, " ") != "error paused" {
				t.Errorf("events %v, want one error and the pause", seen)
			}
		})
	}
}

// A request that hangs for minutes uses up the wait as well. Otherwise a scan
// would wait for the configured time in backoffs alone, 15 to 60 seconds each
// between requests of 10 minutes.
func TestTimeInFailedRequestsIsPartOfTheWait(t *testing.T) {
	err := errors.New("API returned 504: ")
	a := modelErrorAgent(t, &config.Config{MaxRateLimitWaitSec: 1800}, time.Millisecond)
	for i := range 3 {
		if stop, last := a.handleModelError(err, 10*time.Minute), i == 2; stop != last {
			t.Fatalf("after %d requests of 10 minutes each with a 30-minute limit: stop=%v", i+1, stop)
		}
	}
}

// Waiting does not help against a wrong key, model or request. Those still end
// the scan with the provider's message.
func TestPermanentModelErrorsStillEndTheScan(t *testing.T) {
	for name, text := range map[string]string{
		"wrong key":     `LLM request failed: API returned 401: {"error":{"message":"Incorrect API key provided"}}`,
		"no permission": `LLM request failed: API returned 403: {"error":{"message":"key has no access"}}`,
		"unknown model": `LLM request failed: API returned 404: {"error":{"message":"no such model"}}`,
		"bad request":   `LLM request failed: API returned 400: {"error":{"message":"unsupported value"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			a := modelErrorAgent(t, &config.Config{MaxRateLimitWaitSec: 1800}, time.Millisecond)
			a.state.ConsecutiveErrors = 24
			if !a.handleModelError(errors.New(text), time.Hour) {
				t.Fatal("the scan goes on")
			}
			close(a.events)
			var last Event
			for event := range a.events {
				last = event
			}
			if last.Type != "finished" || last.AbortReason != "llm_repeated_errors" || !strings.Contains(last.Content, text) {
				t.Fatalf("the scan ended with %+v", last)
			}
		})
	}
}

// The verifier waits out an outage as it does a refusal: a server error says
// nothing about the finding.
func TestVerifierWaitsOutAnOutage(t *testing.T) {
	var outage atomic.Bool
	outage.Store(true)
	accepted := 0 // the verifier sends one request at a time
	h := newVerifierHarness(t, true, func(h *verifierHarness, _ int, w http.ResponseWriter) {
		if outage.Load() {
			// "not found" makes the client hand the error over at once, without
			// its own retries, which would take the test half a minute.
			http.Error(w, "upstream not found", http.StatusBadGateway)
			return
		}
		accepted++
		retestThenConfirm(t)(h, accepted-1, w)
	})
	h.agent.rateLimitBackoffFn = func(refused int) time.Duration {
		outage.Store(refused < 5)
		return time.Millisecond
	}
	if verdict := h.verify(); !verdict.Confirmed {
		t.Fatalf("verdict = %+v, want confirmed once the provider is back", verdict)
	}
}

// A specialist agent that hits an outage has not finished its task. It was
// recorded as completed, so the resumed scan never ran it again.
func TestOutageLeavesDelegatedWorkToTheResumedScan(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	sctx := scanctx.New("delegated-outage", dir)
	t.Cleanup(sctx.Close)
	cfg := &config.Config{LLM: "custom/test-model", APIBase: srv.URL + "/v1", APIKey: "test-key", SkillsDir: t.TempDir(), LLMTimeoutSeconds: 1, MaxRateLimitWaitSec: 1}
	a := NewAgent(cfg, "root", make(chan Event, 256), scopeguard.Config{BindAddr: "127.0.0.1"}, sctx)
	t.Cleanup(a.Stop)
	if _, err := a.RestoreExecutionCheckpoint(); err != nil {
		t.Fatal(err)
	}
	if result, err := a.registry.Execute("spawn_agent", map[string]string{"name": "specialist", "task": "test account boundaries"}); err != nil || result.Error != "" {
		t.Fatalf("spawn: %+v, %v", result, err)
	}
	if !a.WaitForDelegatedAgents(30 * time.Second) {
		t.Fatal("the specialist is still running")
	}
	saved, err := os.ReadFile(filepath.Join(dir, "execution-graph.json"))
	if err != nil {
		t.Fatal(err)
	}
	// This is the state a resumed scan starts again.
	if !strings.Contains(string(saved), `"status":"failed"`) || !strings.Contains(string(saved), `"error":"parent scan stopped"`) {
		t.Fatalf("saved specialist: %s", saved)
	}
}

// requestClock is an idle clock that has run for used when a model request is sent.
func requestClock(used time.Duration) (c *idleClock, sent time.Time) {
	c, sent = new(idleClock), time.Now()
	c.restart(sent.Add(-used))
	c.requestStarted(sent)
	return c, sent
}

func TestFailedRequestIsNotIdleTime(t *testing.T) {
	const limit = time.Hour
	for _, tt := range []struct {
		name     string
		failed   bool
		wantIdle time.Duration
	}{
		{"failed", true, 55 * time.Minute},
		{"answered", false, 65 * time.Minute},
	} {
		c, sent := requestClock(55 * time.Minute)
		// The limit passes while the request is open. Whether its time counts is
		// not known yet, so the watchdog looks again later.
		for _, open := range []time.Duration{5 * time.Minute, 9 * time.Minute} {
			if got := c.untilStop(sent.Add(open), limit); got != idleRecheck {
				t.Fatalf("%s: request open for %s: look again in %s, want %s", tt.name, open, got, idleRecheck)
			}
		}
		ended := sent.Add(10 * time.Minute)
		c.requestEnded(ended, sent, tt.failed)
		if got := c.idle(ended); got != tt.wantIdle {
			t.Errorf("%s: idle for %s, want %s", tt.name, got, tt.wantIdle)
		}
		if got := c.untilStop(ended, limit); (got == limit-tt.wantIdle) != tt.failed {
			t.Errorf("%s: look again in %s", tt.name, got)
		}
		if got := c.untilStop(ended.Add(idleStopGrace), limit); (got == 0) == tt.failed {
			t.Errorf("%s: after the grace, look again in %s", tt.name, got)
		}
	}
}

// Requests sent one after another must not keep an idle scan alive.
func TestWatchdogDoesNotWaitForALaterRequest(t *testing.T) {
	const limit = time.Hour
	c, sent := requestClock(2 * time.Hour)
	_ = c.untilStop(sent.Add(-time.Second), limit) // the limit was reached before
	if got := c.untilStop(sent, limit); got != 0 {
		t.Fatalf("look again in %s, want the scan stopped", got)
	}
}

// Another agent's evidence starts a new idle period while a request hangs. Only
// the part of the request after it may be left out, or the clock runs ahead and
// the scan gets more idle time than configured.
func TestFailedRequestDoesNotPushTheClockAhead(t *testing.T) {
	c, sent := requestClock(0)
	c.restart(sent.Add(9 * time.Minute))
	c.requestEnded(sent.Add(10*time.Minute), sent, true)
	if got := c.idle(sent.Add(30 * time.Minute)); got != 20*time.Minute {
		t.Fatalf("idle for %s, want the 20 minutes since the request failed", got)
	}
}
