package agent

import (
	"regexp"
	"strings"
)

var answerPartRe = regexp.MustCompile(`[A-Za-z0-9+/=_.%-]+|[^A-Za-z0-9+/=_.%-]+`)

// sameApartFromChanges reports whether other is the answer that first is.
// again repeats the request that gave first, so what differs between those two
// (a token, a time, a counter) changes on every request and may differ in
// other as well. Everything else has to be identical, and the changing part has
// to be small, because nothing can be said about it.
func sameApartFromChanges(first, again, other string) bool {
	if first == other {
		return true
	}
	a, b, c := answerPartRe.FindAllString(first, -1), answerPartRe.FindAllString(again, -1), answerPartRe.FindAllString(other, -1)
	if len(a) != len(b) || len(a) != len(c) {
		return false
	}
	changing := 0
	for i := range a {
		switch {
		case a[i] != b[i]:
			changing += max(len(a[i]), len(b[i]), len(c[i]))
		case a[i] != c[i]:
			return false
		}
	}
	return changing*10 <= len(strings.TrimSpace(first))
}
