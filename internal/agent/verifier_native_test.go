package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
)

// verifierRequest is one request the fake provider received.
type verifierRequest struct {
	Messages []struct {
		Role       string            `json:"role"`
		Content    string            `json:"content"`
		ToolCalls  []json.RawMessage `json:"tool_calls"`
		ToolCallID string            `json:"tool_call_id"`
	} `json:"messages"`
	Tools []struct {
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	} `json:"tools"`
}

func (r verifierRequest) toolNames() map[string]bool {
	names := make(map[string]bool, len(r.Tools))
	for _, tool := range r.Tools {
		names[tool.Function.Name] = true
	}
	return names
}

// structuredCall renders a reply that calls one tool through the native
// channel and, as such replies usually do, carries no text.
func structuredCall(t *testing.T, id, name string, args map[string]string) string {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`{"choices":[{"message":{"content":"","tool_calls":[{"id":%q,"type":"function","function":{"name":%q,"arguments":%s}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`, id, name, encoded)
}

type verifierHarness struct {
	agent      *Agent
	targetURL  string
	targetHits *atomic.Int32

	mu       sync.Mutex
	requests []verifierRequest
}

func (h *verifierHarness) seen() []verifierRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]verifierRequest(nil), h.requests...)
}

// newVerifierHarness wires a real verifier to a fake provider and a local
// target. reply answers the nth request (from 0) to the provider.
func newVerifierHarness(t *testing.T, native bool, reply func(h *verifierHarness, n int, w http.ResponseWriter)) *verifierHarness {
	t.Helper()
	h := &verifierHarness{targetHits: new(atomic.Int32)}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.targetHits.Add(1)
		_, _ = io.WriteString(w, "controlled target response")
	}))
	t.Cleanup(target.Close)
	h.targetURL = target.URL

	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req verifierRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		h.mu.Lock()
		n := len(h.requests)
		h.requests = append(h.requests, req)
		h.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		reply(h, n, w)
	}))
	t.Cleanup(provider.Close)

	cfg := &config.Config{
		LLM: "test-model", APIBase: provider.URL, APIKey: "test-key",
		NativeToolCalls: native, BindAddr: "127.0.0.1", SkillsDir: t.TempDir(),
	}
	sctx := scanctx.New(t.Name(), t.TempDir())
	t.Cleanup(sctx.Close)
	h.agent = NewAgent(cfg, "verifier-native", make(chan Event, 256), scopeguard.Config{
		BindAddr: "127.0.0.1", Port: 9137, AllowLoopbackPorts: []int{portOf(t, target.URL)},
	}, sctx, withRateLimitBackoff(func(int) time.Duration { return time.Millisecond }))
	t.Cleanup(h.agent.Stop)
	h.agent.nativeToolCalling = native
	return h
}

func (h *verifierHarness) verify() reporting.VerificationVerdict {
	return h.agent.verifyFinding(reporting.VerificationRequest{
		Title: "Controlled candidate", Severity: "medium", Endpoint: h.targetURL + "/item",
	})
}

func retestThenConfirm(t *testing.T) func(h *verifierHarness, n int, w http.ResponseWriter) {
	return func(h *verifierHarness, n int, w http.ResponseWriter) {
		if n == 0 {
			_, _ = io.WriteString(w, structuredCall(t, "call_a", "http_request", map[string]string{"url": h.targetURL + "/item", "method": "GET"}))
			return
		}
		_, _ = io.WriteString(w, structuredCall(t, "call_b", "submit_verdict", map[string]string{"verdict": "confirmed", "reason": "reproduced"}))
	}
}

// A model that answers through the native channel puts its calls in tool_calls
// and leaves the text empty. The verifier used to read only the text, so it
// never re-tested anything and every finding came back inconclusive.
func TestVerifierRunsStructuredToolCalls(t *testing.T) {
	for _, native := range []bool{true, false} {
		t.Run(fmt.Sprintf("native=%t", native), func(t *testing.T) {
			h := newVerifierHarness(t, native, retestThenConfirm(t))
			verdict := h.verify()
			if !verdict.Confirmed {
				t.Fatalf("verdict = %+v, want confirmed after a re-test", verdict)
			}
			if h.targetHits.Load() != 1 {
				t.Fatalf("target was re-tested %d times, want 1", h.targetHits.Load())
			}
			if got := len(h.seen()); got != 2 {
				t.Fatalf("provider got %d requests, want 2", got)
			}
		})
	}
}

func TestVerifierOffersToolsOnlyOnTheNativeChannel(t *testing.T) {
	h := newVerifierHarness(t, true, retestThenConfirm(t))
	h.verify()
	first, second := h.seen()[0], h.seen()[1]
	names := first.toolNames()
	for _, want := range []string{"http_request", "terminal_execute", "submit_verdict"} {
		if !names[want] {
			t.Errorf("native verifier request did not offer %s", want)
		}
	}
	for _, banned := range []string{"report_vulnerability", "create_agent", "finish"} {
		if names[banned] {
			t.Errorf("native verifier request offered %s", banned)
		}
	}
	system := first.Messages[0].Content
	if strings.Contains(system, "<parameter") || strings.Contains(system, "XML format") {
		t.Error("native verifier prompt still asks for XML calls")
	}
	if !strings.Contains(system, "native tool interface") {
		t.Error("native verifier prompt does not name the native tool interface")
	}
	last := second.Messages[len(second.Messages)-1]
	if last.Role != "tool" || last.ToolCallID != "call_a" || !strings.Contains(last.Content, "controlled target response") {
		t.Errorf("re-test result was not returned as the answer to its call: %+v", last)
	}
	if prev := second.Messages[len(second.Messages)-2]; prev.Role != "assistant" || len(prev.ToolCalls) != 1 {
		t.Errorf("assistant turn lost its tool call: %+v", prev)
	}

	text := newVerifierHarness(t, false, retestThenConfirm(t))
	text.verify()
	for i, req := range text.seen() {
		if len(req.Tools) != 0 {
			t.Errorf("request %d on the text channel offered native tools", i)
		}
		for _, m := range req.Messages {
			if m.Role == "tool" || len(m.ToolCalls) != 0 {
				t.Errorf("request %d on the text channel carried native history", i)
			}
		}
	}
}

// A refused request says nothing about the finding, so it must not use up the
// verifier's turns or end the check.
func TestVerifierWaitsOutRefusedRequests(t *testing.T) {
	// Counted in retries, not in requests at the server: while a provider refuses
	// everything, most retries are held back without sending anything.
	const refusals = verifierMaxTurns + 4
	var retries atomic.Int32
	accepted := 0 // the verifier sends one request at a time
	h := newVerifierHarness(t, true, func(h *verifierHarness, _ int, w http.ResponseWriter) {
		if retries.Load() < refusals {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"message":"rate limit exceeded"}}`)
			return
		}
		accepted++
		retestThenConfirm(t)(h, accepted-1, w)
	})
	h.agent.rateLimitBackoffFn = func(int) time.Duration {
		retries.Add(1)
		return time.Millisecond
	}
	if verdict := h.verify(); !verdict.Confirmed {
		t.Fatalf("verdict = %+v, want confirmed once the provider accepts requests", verdict)
	}
}

func TestVerifierFinalRoundOffersOnlyTheVerdict(t *testing.T) {
	h := newVerifierHarness(t, true, func(h *verifierHarness, n int, w http.ResponseWriter) {
		if n < verifierMaxTurns {
			_, _ = io.WriteString(w, structuredCall(t, fmt.Sprintf("call_%d", n), "http_request", map[string]string{"url": h.targetURL + "/item", "method": "GET"}))
			return
		}
		_, _ = io.WriteString(w, structuredCall(t, "call_last", "submit_verdict", map[string]string{"verdict": "rejected", "reason": "disproved"}))
	})
	verdict := h.verify()
	if verdict.Confirmed || verdict.Inconclusive {
		t.Fatalf("verdict = %+v, want rejected", verdict)
	}
	reqs := h.seen()
	names := reqs[len(reqs)-1].toolNames()
	if len(names) != 1 || !names["submit_verdict"] {
		t.Fatalf("final round offered %v, want only submit_verdict", names)
	}
}

// One model request may take longer than report_vulnerability is allowed to
// run, which would discard the report. The verifier must give up first, and
// hand the client back usable.
func TestVerifierStopsAtItsWallClock(t *testing.T) {
	prev := verifierMaxWall
	verifierMaxWall = 200 * time.Millisecond
	t.Cleanup(func() { verifierMaxWall = prev })
	release := make(chan struct{})
	defer close(release) // before the server's cleanup, which waits for the handler
	h := newVerifierHarness(t, true, func(h *verifierHarness, n int, w http.ResponseWriter) {
		if n == 0 {
			<-release
			return
		}
		_, _ = io.WriteString(w, structuredCall(t, "call_a", "submit_verdict", map[string]string{"verdict": "rejected", "reason": "late"}))
	})
	started := time.Now()
	verdict := h.verify()
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("verifier returned after %s", elapsed)
	}
	if !verdict.Inconclusive || !strings.Contains(verdict.Reason, "time budget") {
		t.Fatalf("verdict = %+v, want inconclusive for lack of time", verdict)
	}
	if _, _, err := h.agent.client.ChatWithUsage(nil); err != nil {
		t.Fatalf("the client kept the verifier's expired deadline: %v", err)
	}
}
