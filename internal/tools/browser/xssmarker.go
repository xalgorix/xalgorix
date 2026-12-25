package browser

import (
	"html"
	"net/url"
	"regexp"
	"strings"
)

// A marker proves execution only when the payload's own code put it there. A
// page can also repeat what it was sent: in a console line with its address,
// in a "no results for ..." dialog, in its title. The two functions below
// tell these apart. printsMarker looks at what the browser reported and
// markerSent at what the request carried.

var (
	percentByte = regexp.MustCompile(`%[0-9a-fA-F]{2}`)
	plainTag    = regexp.MustCompile(`</?[a-zA-Z][a-zA-Z0-9]*\s*/?>`)
)

// decodedText undoes the encodings a page may show its input in, so that a
// payload reads the same in an address, in markup and in JSON.
func decodedText(s string) string {
	for range 2 { // a payload in an address inside an address
		s = percentByte.ReplaceAllStringFunc(s, func(b string) string {
			if d, err := url.PathUnescape(b); err == nil {
				return d
			}
			return b
		})
	}
	return strings.ReplaceAll(html.UnescapeString(s), `\`, "")
}

// printsMarker reports whether message holds the marker as a value, rather
// than only as part of the code that would print it: "XV-1", but not
// "loaded /search?q=<script>alert('XV-1')</script>".
func printsMarker(message, nonce string) bool {
	nonce = strings.TrimSpace(nonce)
	if nonce == "" {
		return false
	}
	n := regexp.QuoteMeta(nonce)
	code := regexp.MustCompile(`(?is)` +
		`(?:[(=,+\[]\s*['"` + "`" + `]|\bthrow\s*['"` + "`" + `]|\w` + "`" + `)[^'"` + "`" + `]*` + n + // alert('XV-1')
		`|\(\s*/[^/\s]*` + n + `/` + // alert(/XV-1/)
		`|\b(?:alert|confirm|prompt|log|info|warn|error|debug|dir|eval|__xss|title|name)\s*[(=]\s*` + n) // alert(123)
	rest := code.ReplaceAllString(decodedText(message), "")
	return strings.Contains(strings.ToLower(rest), strings.ToLower(nonce))
}

// repeated reports whether a signal holds the marker only as code.
func repeated(signals []ExecSignal, nonce string) bool {
	nonce = strings.ToLower(strings.TrimSpace(nonce))
	for _, s := range signals {
		if nonce != "" && strings.Contains(strings.ToLower(s.Message), nonce) && !printsMarker(s.Message, nonce) {
			return true
		}
	}
	return false
}

// markerSent reports whether a request to rawURL with the form body data
// carries the marker, and whether any place that does could be code. A marker
// sent as plain text (?q=XV-1) cannot run, so wherever it turns up afterwards
// the page only repeated it.
func markerSent(rawURL, data, nonce string) (sent, asCode bool) {
	nonce = strings.ToLower(strings.TrimSpace(nonce))
	if nonce == "" {
		return false, false
	}
	var places []string
	value := func(pair string) {
		if name, v, ok := strings.Cut(pair, "="); ok {
			places = append(places, name, v)
			return
		}
		places = append(places, pair)
	}
	address, fragment, _ := strings.Cut(rawURL, "#")
	address, query, _ := strings.Cut(address, "?")
	if _, rest, ok := strings.Cut(address, "://"); ok {
		address = rest
	}
	places = append(places, strings.Split(address, "/")...)
	for _, list := range []string{query, data} {
		for _, pair := range strings.Split(list, "&") {
			value(pair)
		}
	}
	for _, part := range strings.FieldsFunc(fragment, func(r rune) bool { return r == '?' || r == '&' || r == '/' }) {
		value(part)
	}
	for _, place := range places {
		text := plainTag.ReplaceAllString(decodedText(place), "")
		if !strings.Contains(strings.ToLower(text), nonce) {
			continue
		}
		sent = true
		if strings.ContainsAny(text, "(`=;'\":") {
			return true, true
		}
	}
	return sent, false
}
