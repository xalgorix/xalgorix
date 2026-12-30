package reporting

import (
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
		id.entry = injectionEntry(v.Title + " " + note)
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
		agree(b.method, other.method) && agree(b.entry, other.entry)
}

func (b bugIdentity) sameBug(other bugIdentity) bool {
	return b.class != "" && b.class == other.class && b.samePlace(other)
}

func agree(left, right string) bool {
	return left == "" || right == "" || left == right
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

// injectionEntry names the input a report says it injects through: the header,
// or "input" for a parameter, field or path segment. It is empty when the text
// names neither or both.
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
		return "input"
	}
	return ""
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
