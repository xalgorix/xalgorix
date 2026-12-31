package reporting

import (
	"log"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// bugIdentity is what decides whether two reports describe the same bug: the
// class each one claims, the address, the HTTP method, and where the input
// goes in. Anything a report leaves out is empty and does not tell two apart.
type bugIdentity struct {
	class  string
	target string
	route  string
	method string
	entry  string
}

func identifyBug(v Vulnerability) bugIdentity {
	method, endpoint, note := splitReportedEndpoint(v.Endpoint)
	if method == "" {
		method = singleHTTPMethod(v.Method)
	}
	target := strings.TrimSpace(v.Target)
	if target == "" {
		target = endpointOrigin(endpoint)
	}
	id := bugIdentity{
		class:  extractVulnTypeWithCWE(v.Title, v.Description, v.CWE),
		target: target,
		route:  dedupEndpointKeyForTarget(target, endpoint),
		method: method,
	}
	if isInjectionClass(id.class) {
		id.entry = clearerEntry(v.InputEntry, injectionEntry(v.Title+" "+note))
	}
	return id
}

// samePlace reports whether both bugs sit at the same address of the same
// target. A read and a delete of one address are different operations, and an
// injection through a header is not the one through a parameter, so a method
// or entry point that both reports name must agree.
func (b bugIdentity) samePlace(other bugIdentity) bool {
	return b.route != "" && b.route == other.route &&
		sameDedupTarget(b.target, other.target) &&
		agree(b.method, other.method) && sameEntry(b.entry, other.entry)
}

func (b bugIdentity) sameBug(other bugIdentity) bool {
	return b.class != "" && b.class == other.class && b.samePlace(other)
}

func agree(left, right string) bool {
	return left == "" || right == "" || left == right
}

// sameEntry is agree for entry points: an unnamed input is not told apart from
// a named one.
func sameEntry(left, right string) bool {
	return agree(left, right) ||
		left == anyInput && strings.HasPrefix(right, anyInput+":") ||
		right == anyInput && strings.HasPrefix(left, anyInput+":")
}

// clearerEntry returns the one of two agreeing entry points that says more.
func clearerEntry(first, second string) string {
	if first == "" || first == anyInput && second != "" {
		return second
	}
	return first
}

// recordDuplicateInput keeps where the input goes in when a report was dropped
// as a duplicate of a finding that does not say it. The finding then stands for
// that bug, and a report of the same class through another input is a new one
// instead of a duplicate or a replacement.
func recordDuplicateInput(contextID, vulnID string, dropped Vulnerability) {
	bug := identifyBug(dropped)
	if bug.entry == "" {
		return
	}
	store := getStoreByID(contextID)
	store.mu.Lock()
	defer store.mu.Unlock()
	for i := range store.vulns {
		v := &store.vulns[i]
		if v.ID != vulnID {
			continue
		}
		known := identifyBug(*v)
		if entry := clearerEntry(known.entry, bug.entry); entry != known.entry && bug.sameBug(known) {
			v.InputEntry = entry
			// The finding itself is already saved. Without this hint a resumed
			// scan only decides as it did before.
			if err := store.persistLocked(); err != nil {
				log.Printf("[reporting] could not save the input of %s: %v", vulnID, err)
			}
		}
		return
	}
}

// isInjectionClass lists the classes where one address can hold several bugs,
// one for each input that reaches the sink.
func isInjectionClass(class string) bool {
	switch class {
	case "sqli", "xss", "rce", "ssti", "ssrf", "lfi", "crlf", "open_redirect":
		return true
	}
	return false
}

var (
	namedHeaderRe = regexp.MustCompile(`\bx-[a-z0-9]+(?:-[a-z0-9]+)*|\b(?:authorization|user-agent|referer|host|origin|accept-language|forwarded)(?: request)? header`)
	// namedCookieRe matches a cookie the input goes in through ("in the
	// TrackingId tracking cookie", "cookie-based", "(cookie: TrackingId)"), not
	// one the bug only reaches, as in "steals the session cookie" or
	// "exfiltrates cookie values".
	namedCookieRe = regexp.MustCompile(`\b(?:in|via|through|into)\s+(?:the\s+|an?\s+)?(?:[\w.-]+\s+){0,2}cookies?\b|\bcookies?\s+(?:header|parameter|param|field)s?\b|\bcookie[- ]based\b|\(\s*cookies?\b|\bcookie\s*:`)
	// cookieTheftRe matches what a bug does to a cookie it reaches; it is
	// left out before namedCookieRe looks for the way in.
	cookieTheftRe = regexp.MustCompile(`\b(?:steal|steals|stealing|stole|stolen|leak|leaks|leaking|leaked|exfiltrates?|exfiltrating|hijacks?|hijacking)\s+(?:the\s+|an?\s+|their\s+|users?'?\s+)?(?:[\w.-]+\s+)?cookies?\b|\bcookies?\s+(?:theft|stealing|exfiltration|hijack\w*)\b|\bcookie[- ]based\s+session\s+hijack\w*`)
	// responseHeaders are set by the server. A report names them for what the
	// bug gets past ("bypasses X-XSS-Protection"); no input goes in through them.
	responseHeaders = []string{"x-xss-protection", "x-frame-options", "x-content-type-options", "x-powered-by",
		"x-permitted-cross-domain-policies", "x-dns-prefetch-control", "x-download-options", "x-ua-compatible"}
	namedInputRe = regexp.MustCompile(`\b(?:param|parameter|path segment|url segment|(?:form|body|json) field)s?\b`)
	// endpointNoteRe matches a remark that only says where the input goes in.
	// Other remarks ("(mutation deleteUser)") can be what tells two bugs apart.
	endpointNoteRe = regexp.MustCompile(`(?i)\s+\((?:(?:path|url) (?:parameter|param|segment)|x-[a-z0-9-]+(?: request)? header)\)$`)
)

// anyInput is the entry point of a report that names a parameter, field or path
// segment without saying which.
const anyInput = "input"

// injectionEntry names the input a report says it injects through: the header,
// or "input:<name>" for a parameter or field, or anyInput. It is empty when the
// text names neither or both.
func injectionEntry(text string) string {
	lower := strings.ReplaceAll(strings.ToLower(text), "x-www-form-urlencoded", "")
	header := ""
	for _, name := range namedHeaderRe.FindAllString(lower, -1) {
		if !slices.Contains(responseHeaders, name) {
			header = name
			break
		}
	}
	if header == "" && namedCookieRe.MatchString(cookieTheftRe.ReplaceAllStringFunc(lower, dropCookieTheft)) {
		header = "cookie"
	}
	input := namedInputRe.MatchString(lower)
	switch {
	case header != "" && !input:
		return strings.TrimSuffix(strings.TrimSuffix(header, " header"), " request")
	case header == "" && input:
		if name := namedInput(lower); name != "" {
			return anyInput + ":" + name
		}
		return anyInput
	}
	return ""
}

var (
	inputNameRe = regexp.MustCompile(`^[a-z_$][\w.$\[\]-]*$`)
	// quotedInputRe matches the name after the word, as in "parameter 'q'".
	quotedInputRe = regexp.MustCompile("^:?\\s*[\"'`]([^\"'`\\s]+)[\"'`]")
	// inputKinds stand between the name and the word: "id query parameter".
	inputKinds = []string{"query", "querystring", "string", "body", "json", "form", "post", "get", "put", "patch", "delete",
		"request", "http", "input"}
	// notInputNames come before the word without naming the input. The values of
	// a path go by different names in different reports ("{user}", "<id>").
	notInputNames = []string{"path", "url", "uri", "route", "the", "a", "an", "this", "that", "its", "each", "every", "any", "all",
		"some", "one", "two", "multiple", "several", "many", "various", "both", "other", "another", "same", "different", "via",
		"through", "in", "into", "on", "of", "for", "with", "by", "from", "to", "using", "and", "or", "vulnerable", "injectable",
		"injected", "unsanitized", "unsanitised", "unvalidated", "unescaped", "untrusted", "arbitrary", "user-supplied",
		"user-controlled", "attacker-controlled", "hidden", "numeric", "integer", "first", "second", "single", "injection",
		"crafted", "affected", "undocumented", "malicious", "specific", "certain", "optional", "additional", "extra",
		"unknown", "sensitive", "unsafe", "insecure", "unfiltered", "unencoded", "unchecked", "unauthenticated", "exposed",
		"tainted", "controllable", "validated", "sanitized", "filtered", "escaped", "encoded", "checked",
		"controlled", "supplied", "provided", "user-provided",
		"sqli", "xss", "ssrf", "lfi", "rce", "ssti", "crlf", "traversal", "inclusion", "reflected", "stored", "blind"}
)

// namedInput returns the one parameter or field a lower-case title names, or ""
// when it names none or several.
func namedInput(title string) string {
	found := ""
	for _, at := range namedInputRe.FindAllStringIndex(title, -1) {
		name := ""
		if word := title[at[0]:at[1]]; !strings.HasSuffix(word, "s") && !strings.HasSuffix(word, "segment") {
			name = inputNameBefore(strings.Fields(title[:at[0]]))
			if m := quotedInputRe.FindStringSubmatch(strings.TrimSpace(title[at[1]:])); name == "" && m != nil && inputNameRe.MatchString(m[1]) {
				name = m[1]
			}
		}
		if name == "" || found != "" && found != name {
			return ""
		}
		found = name
	}
	return found
}

func inputNameBefore(words []string) string {
	for len(words) > 0 && slices.Contains(inputKinds, kindWord(words[len(words)-1])) {
		words = words[:len(words)-1]
	}
	if len(words) == 0 {
		return ""
	}
	last := words[len(words)-1]
	name := strings.TrimSuffix(strings.TrimPrefix(strings.Trim(last, "\"'`("), "?"), "=")
	// A quoted word is a name even when it is also a common word: "the `extra`
	// parameter" names the input extra.
	quoted := strings.ContainsAny(last, "\"'`")
	if !inputNameRe.MatchString(name) || !quoted && describesInput(name) {
		return ""
	}
	if len(words) > 1 {
		// "username and password parameter", "username, password parameter"
		before, listed := strings.CutSuffix(words[len(words)-2], ",")
		if before == "and" || before == "or" || before == "&" || listed && !slices.Contains(inputKinds, before) {
			return ""
		}
	}
	return name
}

// kindWord returns the word to compare with inputKinds. A kind written in
// brackets, as in "id (query parameter)" or `id ("query" parameter)`, read as
// the name and made that report a different input from "id parameter". Only a
// word that opens a bracket is unwrapped: "the `query` parameter" names the
// input query.
func kindWord(word string) string {
	if strings.HasPrefix(word, "(") {
		return strings.Trim(word, "()\"'`")
	}
	return word
}

// describesInput reports a word that describes a parameter instead of naming
// it: "the crafted parameter", "an attacker-supplied parameter".
func describesInput(word string) bool {
	if slices.Contains(notInputNames, word) {
		return true
	}
	for _, suffix := range []string{"-supplied", "-controlled", "-controllable", "-provided", "-defined"} {
		if strings.HasSuffix(word, suffix) {
			return true
		}
	}
	return false
}

// dropCookieTheft removes theft wording that cookieTheftRe matched, unless a
// preposition filled its one-word slot: "leaking via cookie" names the way in.
func dropCookieTheft(match string) string {
	for _, word := range strings.Fields(match) {
		switch word {
		case "in", "via", "through", "into":
			return match
		}
	}
	return " "
}

// splitReportedEndpoint separates the address from what reports write around
// it, as in "POST /tokens" and "/user/{user} (path parameter)".
func splitReportedEndpoint(endpoint string) (method, address, note string) {
	address = strings.TrimSpace(endpoint)
	if first, rest, ok := strings.Cut(address, " "); ok {
		rest = strings.TrimSpace(rest)
		if m := singleHTTPMethod(first); m != "" && (strings.HasPrefix(rest, "/") || endpointOrigin(rest) != "") {
			method, address = m, rest
		}
	}
	if at := endpointNoteRe.FindStringIndex(address); at != nil {
		address, note = address[:at[0]], address[at[0]:]
	}
	return method, address, note
}

// singleHTTPMethod returns the one method a report names, or "" when it names
// none or several.
func singleHTTPMethod(value string) string {
	switch m := strings.ToUpper(strings.TrimSpace(value)); m {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return m
	}
	return ""
}

func endpointOrigin(endpoint string) string {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || !u.IsAbs() || u.Hostname() == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
