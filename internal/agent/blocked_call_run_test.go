package agent

import (
	"context"
	"encoding/json"
	"fmt"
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

// TestRunWarnsOnlyAboutBlockedCallsInARow runs the agent loop against a model
// stub that aims at the scanner's own listener, takes one allowed step, and then
// goes back to it. The model must be told about every blocked call, and the
// "change approach" warning must count only the blocked calls since the allowed
// step.
func TestRunWarnsOnlyAboutBlockedCallsInARow(t *testing.T) {
	blocked := func(i int) string {
		return fmt.Sprintf("<function=http_request><parameter=url>http://127.0.0.1:9137/%d</parameter></function>", i)
	}
	allowed := "<function=read_notes></function>"
	calls := []string{blocked(0), blocked(1), allowed, blocked(3), blocked(4), blocked(5)}

	answers := make(chan string, len(calls))
	turn := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req capturedChatRequest
		_ = json.Unmarshal(body, &req)
		if turn > 0 {
			_, last := req.lastMessage()
			answers <- last
		}
		if turn == len(calls) {
			<-r.Context().Done()
			return
		}
		reply, _ := json.Marshal(calls[turn])
		turn++
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"choices":[{"message":{"content":%s}}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}`, reply)
	}))
	t.Cleanup(srv.Close)

	sctx := scanctx.New("blocked-call-run", t.TempDir())
	t.Cleanup(sctx.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg := &config.Config{LLM: "test-model", APIBase: srv.URL, APIKey: "test-key"}
	events := make(chan Event, 1024)
	a := NewAgent(cfg, "blocked-call-test", events, scopeguard.Config{BindAddr: "127.0.0.1", Port: 9137}, sctx, withParentContext(ctx))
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

	for i := range calls {
		var answer string
		select {
		case answer = <-answers:
		case <-time.After(60 * time.Second):
			t.Fatalf("no answer to call %d", i)
		}
		isBlocked := calls[i] != allowed
		if got := strings.Contains(answer, "BLOCKED"); got != isBlocked {
			t.Errorf("call %d: blocked = %v, want %v:\n%s", i, got, isBlocked, answer)
		}
		warned := strings.Contains(answer, "Change approach")
		if want := i == len(calls)-1; warned != want {
			t.Errorf("call %d: warned = %v, want %v:\n%s", i, warned, want, answer)
		}
	}
}
