package agent

import (
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

// A stray non-UTF-8 byte early in a tool output (a binary file, a Latin-1
// page) must not collapse the truncated text to the bytes before it: only the
// cut point may move.
func TestTrimToValidUTF8KeepsBudgetWithEarlyInvalidByte(t *testing.T) {
	s := strings.Repeat("a", 35) + "\xe9" + strings.Repeat("b", 9000)
	if got := trimToValidUTF8(s, 8000); len(got) != 8000 {
		t.Fatalf("trimToValidUTF8 kept %d bytes, want 8000 (an invalid byte at offset 35 must not shrink the result)", len(got))
	}

	// A cut inside a rune still backs off to that rune's start when an
	// invalid byte comes earlier.
	s = "\xff" + strings.Repeat("é", 10) // 0xff, then 2-byte runes at 1, 3, 5, ...
	if got, want := trimToValidUTF8(s, 6), "\xff"+"éé"; got != want {
		t.Fatalf("trimToValidUTF8 = %q, want %q", got, want)
	}

	// A stray continuation byte at the cut does not cost the complete rune
	// before it, and a rune that straddles the cut is never split.
	for _, tc := range []struct {
		in   string
		n    int
		want string
	}{
		{"x\U0001F600\x80yyy", 5, "x\U0001F600"},
		{"xx\u00e9\x80zz", 4, "xx\u00e9"},
		{"ab\x80\x80\x80\x80c", 4, "ab\x80\x80"},
		{"ab\u20ac", 3, "ab"},
		{"ab\U0001F600", 5, "ab"},
		{"abc\xc3z", 4, "abc\xc3"},
	} {
		if got := trimToValidUTF8(tc.in, tc.n); got != tc.want {
			t.Errorf("trimToValidUTF8(%q, %d) = %q, want %q", tc.in, tc.n, got, tc.want)
		}
	}

	for _, n := range []int{0, -1} {
		if got := trimToValidUTF8("abc", n); got != "" {
			t.Fatalf("trimToValidUTF8(%d) = %q, want empty", n, got)
		}
	}
}

// TestForcePruneKeepsTruncatedOutputWithInvalidByte drives a prune call site:
// a recent tool output holding a non-UTF-8 byte near its start keeps its
// maxRecentMsgBytes budget after truncation.
func TestForcePruneKeepsTruncatedOutputWithInvalidByte(t *testing.T) {
	big := strings.Repeat("a", 35) + "\xe9" + strings.Repeat("b", 3*maxRecentMsgBytes)
	a := &Agent{scanCtx: scanctx.Default(), messages: []llm.Message{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "start"},
		{Role: "assistant", Content: "run it"},
		{Role: "user", Content: big},
		{Role: "assistant", Content: "next"},
	}}
	a.forcePruneMessages()

	kept := ""
	for _, m := range a.messages {
		if strings.HasPrefix(m.Content, "aaaa") {
			kept = m.Content
		}
	}
	if kept == "" {
		t.Fatalf("tool output missing from the kept window: %d messages", len(a.messages))
	}
	body, _, found := strings.Cut(kept, "\n\n[OUTPUT TRUNCATED")
	if !found {
		t.Fatal("oversized tool output was not marked as truncated")
	}
	if len(body) != maxRecentMsgBytes {
		t.Fatalf("truncated tool output kept %d bytes, want %d", len(body), maxRecentMsgBytes)
	}
}
