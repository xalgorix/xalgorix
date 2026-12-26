package agent

import (
	"strings"
	"testing"
)

func TestSameApartFromChanges(t *testing.T) {
	order := func(owner, csrf string) string {
		return `{"order":1042,"owner":"` + owner + `","lines":"` + strings.Repeat("one more item, ", 30) + `","csrf":"` + csrf + `"}`
	}
	for _, test := range []struct {
		name                string
		first, again, other string
		want                bool
	}{
		{"identical", "abc", "abc", "abc", true},
		{"only the token differs", order("alice", "a81f"), order("alice", "77c0"), order("alice", "90be"), true},
		{"another owner", order("alice", "a81f"), order("alice", "77c0"), order("bobby", "90be"), false},
		{"another owner and no token", order("alice", ""), order("alice", ""), order("bobby", ""), false},
		{"a difference the repeat does not show", order("alice", "a81f"), order("alice", "a81f"), order("alice", "90be"), false},
		{"longer answer", order("alice", "a81f"), order("alice", "77c0"), order("alice", "90be") + " and more", false},
		{"nearly all of it changes", `{"data":"p0Qz81"}`, `{"data":"m3Kx42"}`, `{"data":"w7Rt05"}`, false},
		{"empty", "", "", "x", false},
	} {
		if got := sameApartFromChanges(test.first, test.again, test.other); got != test.want {
			t.Errorf("%s: got %v", test.name, got)
		}
	}
}
