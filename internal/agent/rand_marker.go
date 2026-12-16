package agent

import (
	"crypto/rand"
	"math/big"
	"strings"
)

const (
	markerLetters = "abcdefghijklmnopqrstuvwxyz"
	markerAlnum   = markerLetters + "0123456789"
)

// randToken returns n cryptographically-random characters, the first drawn
// from first and the rest from rest. It never returns a token that happens to
// contain the scanner's brand prefix. ok is false if the system RNG fails or,
// never in practice, if eight draws in a row all contain the prefix.
func randToken(n int, first, rest string) (token string, ok bool) {
	for attempt := 0; attempt < 8; attempt++ {
		b := make([]byte, n)
		for i := range b {
			set := rest
			if i == 0 {
				set = first
			}
			k, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
			if err != nil {
				return "", false
			}
			b[i] = set[k.Int64()]
		}
		if !strings.Contains(string(b), "xalg") {
			return string(b), true
		}
	}
	return "", false
}

// randMarker returns a short, neutral, cryptographically-random lowercase
// alphanumeric token for use as a probe value or a guaranteed-404 path segment.
// It is deliberately brand-free: a fixed marker like "xalg" would let a target's
// logs or WAF fingerprint the scanner. The first character is always a letter,
// so the token also works as an HTML tag or XML element name. Falls back to a
// fixed-but-neutral token only if the system RNG fails (never in practice).
func randMarker() string {
	if token, ok := randToken(10, markerLetters, markerAlnum); ok {
		return token
	}
	return "q7v2r9t4m0"
}

// randLetters returns n random lowercase letters (brand-free, see randToken).
func randLetters(n int) string {
	if token, ok := randToken(n, markerLetters, markerLetters); ok {
		return token
	}
	return strings.Repeat("q", n)
}
