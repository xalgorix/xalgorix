package agent

import (
	"net/url"
	"regexp"
	"strings"
)

// abuse_evidence.go recognizes tests of five classes by the request they send:
// nosqli, auth-bypass, mass-assignment, privilege-escalation and
// business-logic. vulnClassesIn has no payload text for them, so a scan could
// test one thoroughly and still not complete its task; the model then filed it
// as not applicable, and the report left the work out.
//
// The bar is the same as for every class: the request has to carry something
// that tries to break the rule. Opening /admin or sending role=user does not.

// evidenceHints tells the model which requests the engine counts for classes
// where a test does not look like a payload.
var evidenceHints = map[string]string{
	"parameter_mining":     `Counts as tested when arjun, x8 or paramspider was run on the route. One run can cover many routes (arjun -i urls.txt) as long as their URLs show in the command or its output. A parameter found this way brings in the input checks for that route.`,
	"nosqli":               `Counts as tested when an operator is sent as input: {"name":{"$ne":null}} in JSON, or name[$ne]=x.`,
	"mass-assignment":      `Counts as tested when a write request carries a property the client may not set, such as "isAdmin":true or "role":"admin".`,
	"privilege-escalation": `Counts as tested when a higher role is sent (role=admin in a body, query, cookie or header) or authz_matrix compares two accounts on the route.`,
	"auth-bypass":          `Counts as tested with verify_authbypass or authz_matrix on the protected route, an X-Original-URL or X-Rewrite-URL request, an alg:none token, or an injection payload sent to the login route.`,
	"business-logic":       `Counts as tested when a write or workflow request carries a value the rule should refuse (negative quantity, zero or tiny price, huge amount). For rules about order or reuse, request every listed route, then complete with a note naming the rule you tried to break and what happened.`,
}

const (
	nosqlOperators = `(?:ne|eq|gte?|lte?|n?in|regex|where|exists|or|and|nor|not|expr|function)`
	// fieldSep is what stands between a field name and its value in JSON, a
	// form, a query string (also percent-encoded) or source code.
	fieldSep = `(?:\\?["'])?(?:\]|%5d)?(?:\\?["']|%22)?\s*(?::|=|%3a|%3d)[\s\\"'\[]*(?:%22)?`
	// fieldStart is what stands before a field name.
	fieldStart = `(?:^|[\s"'?&{,;\[]|%5b|%26|%22|%2c)`
)

var (
	nosqlOperatorRe = regexp.MustCompile(
		`["']\\?\$` + nosqlOperators + `\\?["']\s*:` +
			`|(?:\[|%5b)\\?(?:\$|%24)` + nosqlOperators + `(?:\]|%5d)(?:[=\[\\"']|%3d|%5b)` +
			`|%22(?:\$|%24)` + nosqlOperators + `%22` +
			`|[?&](?:\$|%24)where=` +
			`|nosqlmap`)

	// higherRoleRe matches a field that grants a role or a status, with the
	// value that grants it.
	higherRoleRe = regexp.MustCompile(
		fieldStart + `(?:(?:is_?)?(?:admin|staff|super_?user|super_?admin|root|verified|approved|privileged|premium)|(?:e?mail|account)_?verified)` +
			fieldSep + `(?:true|1|yes)\b` +
			`|` + fieldStart + `(?:(?:user_?|account_?)?(?:roles?|type|groups?|level)|role_?names?|privileges?|permissions?|access_?level|authorities|scopes?)` +
			fieldSep + `(?:role_)?(?:(?:super_?|sys_?)?admin(?:istrator)?|root|owner|staff|super_?user|moderator|manager)\b`)

	// refusedValueRe matches an amount a business rule should refuse.
	refusedValueRe = regexp.MustCompile(
		fieldStart + `(?:[a-z]+_?)?(?:price|amount|total|quantity|qty|discount|cost|fee|balance|credits?|points|seats|units|tip|shipping)(?:_?cents)?` +
			fieldSep + `(?:-\d|0+(?:\.0+)?(?:[^\d.]|$)|0\.0\d|\d{7}|\d+(?:\.\d+)?e\+?\d)`)

	unsignedTokenRe = regexp.MustCompile(
		`\balg` + fieldSep + `none\b|algorithm` + fieldSep + `none\b` +
			// The same header, base64-encoded and lowercased like the text.
			`|eyjhbgcioij(?:ub25l|ob25l|ot05f)|eyj0exaioijkv1qilcjhbgcioij(?:ub25l|ob25l|ot05f)`)

	pathOverrideRe = regexp.MustCompile(`x-(?:original-url|rewrite-url|override-url)["']?\s*[:,]\s*["']?(/[^\s"'\\]*)`)

	scriptWriteRe = regexp.MustCompile(`\.(?:post|put|patch)\(|method\s*=\s*["'](?:post|put|patch)|request\(\s*["'](?:post|put|patch)`)

	commandSeparatorRe = regexp.MustCompile(`\|\|?|&&|;|\n`)
)

// readingCommands only look at text, so a pattern in their arguments was not
// sent to the target.
var readingCommands = map[string]bool{
	"grep": true, "egrep": true, "fgrep": true, "rg": true, "jq": true, "sed": true, "awk": true,
	"head": true, "tail": true, "less": true, "wc": true, "sort": true, "cut": true, "#": true,
}

// sentCommandText returns a shell command without the parts that only read or
// print, so grep '"role":"admin"' is not taken for a request with that role.
func sentCommandText(command string) string {
	pipedBody := strings.Contains(command, "@-")
	var kept []string
	for _, part := range commandSeparatorRe.Split(command, -1) {
		words := strings.Fields(part)
		if len(words) > 0 && (readingCommands[words[0]] || (!pipedBody && (words[0] == "echo" || words[0] == "printf"))) {
			continue
		}
		kept = append(kept, part)
	}
	return strings.Join(kept, " ; ")
}

// recordAbuseCoverage records the five classes for one request. text is the
// request or script in lower case, write whether it changes something.
func recordAbuseCoverage(state *ScanState, endpoint, text string, write bool) {
	route, bentPath := straightenedRoute(endpoint)
	mark := func(class string) { markEndpointClassCoverage(state, route, class) }

	operator := nosqlOperatorRe.MatchString(text)
	if operator {
		mark("nosqli")
	}
	if higherRoleRe.MatchString(text) {
		mark("privilege-escalation")
		if write {
			mark("mass-assignment")
		}
	}

	surface := buildSurfaceEndpoint(state, route)
	if (write || surface.HasFeature("workflow")) && refusedValueRe.MatchString(text) {
		mark("business-logic")
	}

	login := surface.HasFeature("auth-surface")
	injected := operator || strings.Contains(text, "' or ") || strings.Contains(text, "'or'") ||
		strings.Contains(text, "%27+or+") || strings.Contains(text, "%27%20or%20") || strings.Contains(text, "' || ")
	if unsignedTokenRe.MatchString(text) || (login && injected) ||
		(bentPath && (login || surface.HasFeature("admin-surface"))) {
		mark("auth-bypass")
	}
	for _, m := range pathOverrideRe.FindAllStringSubmatch(text, -1) {
		mark("auth-bypass")
		// The header names the protected route; the request line often does not.
		markEndpointClassCoverage(state, hostPrefix(route)+m[1], "auth-bypass")
	}
}

// hostPrefix is the host part of a host-qualified endpoint, "" for a bare path.
func hostPrefix(endpoint string) string {
	if host, _, ok := strings.Cut(endpoint, "/"); ok {
		return host
	}
	return ""
}

// straightenedRoute undoes the path tricks that address a route by another
// spelling (/admin/..;/, /%2e/admin, //admin, /admin%20) and reports whether
// there were any, so the request counts for the route it was aimed at.
func straightenedRoute(endpoint string) (string, bool) {
	host := hostPrefix(endpoint)
	path := endpoint[len(host):]
	if path == "" {
		return endpoint, false
	}
	plain := path
	if decoded, err := url.PathUnescape(path); err == nil {
		plain = decoded
	}
	var segments []string
	for _, segment := range strings.Split(plain, "/") {
		segment, _, _ = strings.Cut(segment, ";")
		if segment = strings.Trim(segment, " \t\x00"); segment != "" && segment != "." && segment != ".." {
			segments = append(segments, segment)
		}
	}
	straight := "/" + strings.Join(segments, "/")
	if straight == path || straight == strings.TrimSuffix(path, "/") {
		return endpoint, false
	}
	bent := strings.Contains(path, "//") || strings.Contains(path, ";") ||
		strings.Contains(plain, "/.") || strings.ContainsAny(plain, " \t\x00")
	if !bent {
		return endpoint, false
	}
	return host + straight, true
}

// authzMatrixClasses returns the classes an access matrix tested besides idor,
// read from its report: a signed-out request is a sign-in bypass test, and a
// second account is one of privilege escalation.
func authzMatrixClasses(output string) []string {
	var classes []string
	for _, line := range strings.Split(output, "\n") {
		label, rest, ok := strings.Cut(line, ": status ")
		if !ok || rest == "" {
			continue
		}
		switch {
		case strings.HasSuffix(label, "anonymous"):
			classes = append(classes, "auth-bypass")
		case strings.Contains(label, "(role B"):
			classes = append(classes, "privilege-escalation")
		}
	}
	return classes
}

// businessLogicJudgedByNote reports whether a business-logic task can complete
// on the model's note. Rules about order, reuse or limits leave no payload the
// engine could recognize, so a concrete note is accepted, as for the
// exploratory classes, but only once every applicable route has been requested.
func businessLogicJudgedByNote(state *ScanState, t *Task, notes string) bool {
	if CanonicalVulnClassID(t.VulnClass) != "business-logic" || len(notes) < 40 || isVagueDispositionReason(notes) {
		return false
	}
	routes := ApplicableEndpointsForClass(state, "business-logic")
	for _, route := range routes {
		if !routeRequested(state, route) {
			return false
		}
	}
	return len(routes) > 0
}

// routeRequested reports whether the scan sent a request to a route.
func routeRequested(state *ScanState, route string) bool {
	wanted := endpointCoverageLookupAliases(route)
	for requested := range state.EndpointsTested {
		for _, alias := range endpointCoverageAliases(requested) {
			for _, want := range wanted {
				if alias == want || endpointTemplateMatches(want, alias) {
					return true
				}
			}
		}
	}
	return false
}
