package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

func TestEmptyResponseHandler(t *testing.T) {
	st := NewScanState()
	if r := hookEmptyResponseHandler(st, map[string]string{"finish_reason": "stop"}); r.Nudge != "" || r.ForceSkip {
		t.Fatalf("one empty reply is retried as it is, got %+v", r)
	}
	if r := hookEmptyResponseHandler(st, map[string]string{"finish_reason": "stop"}); !strings.Contains(r.Nudge, "MUST call a tool") {
		t.Fatalf("second empty reply got no nudge: %+v", r)
	}
	for st.EmptyResponseCount < 11 {
		if r := hookEmptyResponseHandler(st, nil); r.ForceSkip {
			t.Fatalf("stopped after %d empty replies, want 12", st.EmptyResponseCount)
		}
	}
	if r := hookEmptyResponseHandler(st, map[string]string{"finish_reason": "length"}); !r.ForceSkip {
		t.Fatal("12 empty replies must stop the agent")
	}

	st = NewScanState()
	if r := hookEmptyResponseHandler(st, map[string]string{"finish_reason": "length"}); !strings.Contains(r.Nudge, "output limit") {
		t.Fatalf("a reply cut by the output limit needs its own nudge at once, got %+v", r)
	}
	if got := scannerTemperatureFor(st); got != 0.2 {
		t.Fatalf("temperature after an empty reply = %v, want 0.2", got)
	}
}

func TestEmptyResponseBackoffGrowsAndIsBounded(t *testing.T) {
	var total time.Duration
	for n, want := range map[int]time.Duration{1: 0, 2: 0, 3: 5 * time.Second, 5: 15 * time.Second, 8: 30 * time.Second, 11: 30 * time.Second} {
		if got := emptyResponseBackoff(n); got != want {
			t.Errorf("pause after %d empty replies = %s, want %s", n, got, want)
		}
	}
	for n := range 12 {
		total += emptyResponseBackoff(n)
	}
	if total < 2*time.Minute || total > 5*time.Minute {
		t.Errorf("12 empty replies span %s, want a few minutes", total)
	}
}

// TestRunTextChannelReadsStructuredCalls runs the agent loop without native tool
// calls against a server that first uses up its output limit on reasoning and
// then turns the model's tool-call tags into a structured call. The first must
// be answered with advice that fits, and the second must be executed and stay in
// the history as text, not be lost.
func TestRunTextChannelReadsStructuredCalls(t *testing.T) {
	type wireRequest struct {
		capturedChatRequest
		Temperature *float64 `json:"temperature"`
	}
	nudgeSeen := make(chan wireRequest, 1)
	resultSeen := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		var req wireRequest
		_ = json.Unmarshal(body, &req)
		_, content := req.lastMessage()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(content, "missing required parameter"):
			select {
			case resultSeen <- string(body):
			default:
			}
			<-r.Context().Done()
		case strings.Contains(content, "reached the output limit"):
			select {
			case nudgeSeen <- req:
			default:
			}
			_, _ = io.WriteString(w, `{"choices":[{"finish_reason":"tool_calls","message":{"content":"","tool_calls":[
				{"id":"call_1","type":"function","function":{"name":"add_note","arguments":"{\"key\":\"probe\"}"}}
			]}}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}`)
		default:
			_, _ = io.WriteString(w, `{"choices":[{"finish_reason":"length","message":{"content":""}}],"usage":{"prompt_tokens":10,"completion_tokens":8,"total_tokens":18}}`)
		}
	}))
	t.Cleanup(srv.Close)

	sctx := scanctx.New("text-channel-run", t.TempDir())
	t.Cleanup(sctx.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg := &config.Config{LLM: "test-model", APIBase: srv.URL, APIKey: "test-key"}
	events := make(chan Event, 1024)
	a := NewAgent(cfg, "text-channel-test", events, scopeguard.Config{BindAddr: "127.0.0.1"}, sctx, withParentContext(ctx))
	a.discoveryMode = true
	done := make(chan struct{})
	go func() {
		a.Run([]string{"https://example.invalid"}, "authorized assessment")
		close(done)
	}()
	go func() {
		for range events {
		}
	}()
	t.Cleanup(func() {
		a.Stop()
		cancel()
		select {
		case <-done:
			close(events)
		case <-time.After(30 * time.Second):
			t.Error("agent did not stop during test cleanup")
		}
	})

	select {
	case req := <-nudgeSeen:
		if len(req.Tools) != 0 {
			t.Error("tools were offered although native tool calls are off")
		}
		if req.Temperature == nil || *req.Temperature != 0.2 {
			t.Errorf("temperature after an empty reply = %v, want 0.2", req.Temperature)
		}
	case <-time.After(90 * time.Second):
		t.Fatal("the agent never reacted to the reply cut by the output limit")
	}
	select {
	case body := <-resultSeen:
		if !strings.Contains(body, `function=add_note`) {
			t.Error("the executed call is missing from the history")
		}
		if strings.Contains(body, `"tool_calls"`) || strings.Contains(body, `"role":"tool"`) {
			t.Error("structured call messages were sent on the text channel")
		}
	case <-time.After(90 * time.Second):
		t.Fatal("the structured call was never executed")
	}
}
