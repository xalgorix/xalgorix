package agent

import (
	"fmt"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

// TestForcePruneOfWideNativeTurnStaysProviderValid covers a native turn with
// more tool calls than forcePruneMessages keeps: the kept window then holds
// only tool results, with the assistant turn that made the calls pruned away.
// The request the agent sends after normalization must not contain a
// role:"tool" message without a preceding call, which providers reject on
// every retry.
func TestForcePruneOfWideNativeTurnStaysProviderValid(t *testing.T) {
	const calls = 25
	msgs := []llm.Message{{Role: "system", Content: "sys"}, {Role: "user", Content: "start"}}
	var toolCalls []llm.MessageToolCall
	for i := 0; i < calls; i++ {
		toolCalls = append(toolCalls, llm.MessageToolCall{ID: fmt.Sprintf("c%d", i), Type: "function"})
	}
	msgs = append(msgs, llm.Message{Role: "assistant", ToolCalls: toolCalls})
	for i := 0; i < calls; i++ {
		msgs = append(msgs, llm.Message{Role: "tool", ToolCallID: fmt.Sprintf("c%d", i), Content: "output"})
	}
	a := &Agent{scanCtx: scanctx.Default(), messages: msgs}
	a.forcePruneMessages()

	req := llm.NormalizeNativeToolHistory(a.messages)
	claimed := map[string]bool{}
	for _, m := range req {
		for _, tc := range m.ToolCalls {
			claimed[tc.ID] = true
		}
		if m.Role == "tool" && !claimed[m.ToolCallID] {
			t.Fatalf("orphaned tool result %q would be sent to the provider (%d messages after prune)", m.ToolCallID, len(a.messages))
		}
	}
}
