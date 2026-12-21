package llm

import (
	"encoding/json"
	"testing"
)

// mkMsgs builds n alternating user/assistant messages with non-empty content.
func mkMsgs(n int) []Message {
	msgs := make([]Message, n)
	for i := range msgs {
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		msgs[i] = Message{Role: role, Content: "turn content " + string(rune('A'+i))}
	}
	return msgs
}

// TestBuildAnthropicMessagesCachingOff: with caching disabled the messages are
// returned unchanged (byte-identical to the legacy string-content path).
func TestBuildAnthropicMessagesCachingOff(t *testing.T) {
	c := &Client{promptCaching: false}
	msgs := mkMsgs(6)
	out := c.buildAnthropicMessages(msgs)
	got, ok := out.([]Message)
	if !ok {
		t.Fatalf("caching off: expected []Message, got %T", out)
	}
	if len(got) != len(msgs) {
		t.Fatalf("caching off: len = %d, want %d", len(got), len(msgs))
	}
	for i := range got {
		if got[i].Role != msgs[i].Role || got[i].Content != msgs[i].Content {
			t.Errorf("caching off: msg %d altered: %+v", i, got[i])
		}
	}
}

// TestBuildAnthropicMessagesShortConversation: a conversation below the minimum
// length stays unchanged even with caching on (too small to cache, and keeps the
// single-message request byte-identical, which the cache-invariants test relies on).
func TestBuildAnthropicMessagesShortConversation(t *testing.T) {
	c := &Client{promptCaching: true}
	msgs := mkMsgs(minMsgsForRollingCache - 1)
	out := c.buildAnthropicMessages(msgs)
	if _, ok := out.([]Message); !ok {
		t.Fatalf("short convo: expected unchanged []Message, got %T", out)
	}
}

// TestBuildAnthropicMessagesRollingBreakpoints: a long conversation marks exactly
// the last rollingCacheBreakpoints non-empty messages with an ephemeral
// cache_control block, leaves the rest as plain string-content messages, and
// preserves every message's content.
func TestBuildAnthropicMessagesRollingBreakpoints(t *testing.T) {
	c := &Client{promptCaching: true}
	msgs := mkMsgs(6)
	out := c.buildAnthropicMessages(msgs)
	arr, ok := out.([]any)
	if !ok {
		t.Fatalf("long convo: expected []any, got %T", out)
	}
	if len(arr) != len(msgs) {
		t.Fatalf("long convo: len = %d, want %d", len(arr), len(msgs))
	}
	marked := 0
	for i, entry := range arr {
		switch v := entry.(type) {
		case Message:
			if v.Content != msgs[i].Content {
				t.Errorf("msg %d content altered: %q", i, v.Content)
			}
		case anthropicReqMessage:
			marked++
			if len(v.Content) != 1 || v.Content[0].Text != msgs[i].Content {
				t.Errorf("msg %d block content mismatch: %+v", i, v.Content)
			}
			if v.Content[0].CacheControl == nil || v.Content[0].CacheControl.Type != "ephemeral" {
				t.Errorf("msg %d missing ephemeral cache_control: %+v", i, v.Content[0].CacheControl)
			}
		default:
			t.Fatalf("msg %d unexpected type %T", i, entry)
		}
	}
	if marked != rollingCacheBreakpoints {
		t.Errorf("marked %d messages, want %d", marked, rollingCacheBreakpoints)
	}
	// The marked messages must be the last non-empty ones.
	for i := len(arr) - rollingCacheBreakpoints; i < len(arr); i++ {
		if _, ok := arr[i].(anthropicReqMessage); !ok {
			t.Errorf("expected message %d (near tail) to be marked, got %T", i, arr[i])
		}
	}
}

// TestBuildAnthropicMessagesSkipsEmptyTail: an empty-content trailing message is
// not marked; the breakpoint moves to the previous non-empty message.
func TestBuildAnthropicMessagesSkipsEmptyTail(t *testing.T) {
	c := &Client{promptCaching: true}
	msgs := mkMsgs(6)
	msgs[5].Content = "" // empty trailing message
	out := c.buildAnthropicMessages(msgs)
	arr, ok := out.([]any)
	if !ok {
		t.Fatalf("expected []any, got %T", out)
	}
	if _, ok := arr[5].(anthropicReqMessage); ok {
		t.Errorf("empty trailing message should not be marked")
	}
	// Serialize to confirm Anthropic gets valid mixed string/array content.
	if _, err := json.Marshal(anthropicRequest{Model: "m", Messages: out, MaxTokens: 1}); err != nil {
		t.Fatalf("request with mixed messages failed to marshal: %v", err)
	}
}
