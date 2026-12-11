package agent

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

// configErrorResolver fails every resolution with a *llm.ConfigError, the way
// a scan whose endpoint was refused (or that has no provider configured) does.
type configErrorResolver struct{ calls *atomic.Int32 }

func (r configErrorResolver) Resolve(context.Context) (llm.Endpoint, error) {
	r.calls.Add(1)
	return llm.Endpoint{}, &llm.ConfigError{Msg: "test: no provider configured"}
}

// A configuration error cannot clear between attempts, so the agent must stop
// at once with a typed reason instead of running the 25-attempt error backoff
// (10s, 20s, ... capped at 120s: about 37 minutes before it gave up).
func TestAgentStopsAtOnceOnLLMConfigError(t *testing.T) {
	var calls atomic.Int32
	cfg := &config.Config{LLM: "test-model"}
	client := llm.NewClient(cfg, llm.WithResolver(configErrorResolver{calls: &calls}))

	events := make(chan Event, 256)
	ag := NewAgent(cfg, "config-error-test-agent", events, scopeguard.Config{BindAddr: "127.0.0.1", Port: 0}, WithLLMClient(client))

	var got []Event
	collected := make(chan struct{})
	go func() {
		defer close(collected)
		for ev := range events {
			got = append(got, ev)
		}
	}()

	ran := make(chan struct{})
	go func() {
		defer close(ran)
		ag.Run([]string{"example.com"}, "Run security assessment")
	}()

	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		ag.Stop()
		<-ran
		close(events)
		<-collected
		t.Fatalf("agent still retrying a configuration error after 5s (resolver calls: %d)", calls.Load())
	}
	close(events)
	<-collected

	// One resolution: neither the client nor the agent retries the error.
	if n := calls.Load(); n != 1 {
		t.Fatalf("resolver called %d times, want exactly 1", n)
	}
	var finished *Event
	for i := range got {
		ev := got[i]
		if ev.Type == "error" && strings.Contains(ev.Content, "LLM error (attempt") {
			t.Errorf("configuration error went through the retry backoff: %q", ev.Content)
		}
		if ev.Type == "finished" {
			finished = &got[i]
		}
	}
	if finished == nil {
		t.Fatal("no finished event emitted")
	}
	if !finished.Aborted || finished.AbortReason != "llm_config_error" {
		t.Fatalf("finished event = {Aborted:%v AbortReason:%q}, want aborted with llm_config_error", finished.Aborted, finished.AbortReason)
	}
	if !strings.Contains(finished.Content, "test: no provider configured") {
		t.Fatalf("finished event should carry the configuration error, got %q", finished.Content)
	}
	if strings.Contains(finished.Content, "LLM request failed") {
		t.Fatalf("finished event should carry the resolver's message without the client wrapper, got %q", finished.Content)
	}
}
