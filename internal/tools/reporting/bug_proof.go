package reporting

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The word lists in false_positives.go and severity_caps.go match a word
// anywhere in a report. They also meet a report that only names such an issue
// next to its bug, as in "the page was found through robots.txt", and refused
// it or took its severity away. The functions here tell the two apart.

// accountControl is the class of mass assignment, privilege escalation and
// account takeover, which extractVulnType has no class for.
const accountControl = "account_control"

// accessClasses are proven by the same things: the data of somebody else, or a
// change that the caller may not make.
var accessClasses = []string{"idor", "auth_bypass", accountControl}

// bugProofs says what the proof of each serious class has to show. It asks for
// what the target gave back or what was done. A payload, a tool name or a
// sentence about what could follow is not enough.
var bugProofs = map[string]condition{
	"sqli":            anyOf(readsDatabase, opensAccounts(actsAsOtherRes, adminPageRes)),
	"ssti":            evaluatesTemplate,
	"lfi":             readsFile,
	"xxe":             readsFile,
	"ssrf":            demonstrates(cloudAccessRes, internalAnswerRes),
	"xss":             demonstrates(scriptRanRes, sessionTheftRes),
	"csrf":            demonstrates(criticalActionRes, stateChangedRes),
	"info_disclosure": demonstrates(secretValueRes),
	"idor":            reachesOthers,
	"auth_bypass":     reachesOthers,
	accountControl:    reachesOthers,
	"rce":             ranCommand,
	"deserialization": ranCommand,
}

// provenBug returns the class of the serious bug that a report is about and
// proves, or "", and whether a check of the engine proved it. engineProven
// holds the classes such checks have recorded proof of for this report.
//
// What a report is about is in its title, or in its CWE when the title names no
// class. Its description also names the issues around the bug. The class alone
// does not count: a missing header is often titled as the XSS it might lead to.
func provenBug(c claim, engineProven []string) (string, bool) {
	class := extractVulnTypeWithCWE(c.title, "", c.cwe)
	switch {
	case class == "rfi":
		class = "lfi"
	case class == "" && (anyContains(c.title, "mass assign", "mass-assign", "privilege escalation", "account takeover") ||
		hasCWE(c.cwe, "269", "915")):
		class = accountControl
	}
	shows, serious := bugProofs[class]
	if !serious {
		return "", false
	}
	for _, proven := range engineProven {
		if canonicalVerifierClass(proven) == canonicalVerifierClass(class) || proven == "rce" && mayBeCodeExecution(class) {
			return class, true
		}
	}
	if shows(c) || ranCommand(c) {
		return class, false
	}
	return "", false
}

// commandOutputRe matches what a command printed, in lowercased text.
var commandOutputRe = regexp.MustCompile(`uid=\d+(?:\(| gid=\d)|\bwhoami\b[^\n]{0,40}\b(?:returned|printed|gave|answered)\W{1,3}(?:root|www-data|apache|nginx|nobody)\b|\blinux \S+ \d+\.\d+\.\S+ [^\n]{0,180}\bgnu/linux\b`)

func ranCommand(c claim) bool {
	return hasConcreteRCEExecutionProof(c.rawProof) || commandOutputRe.MatchString(c.proof)
}

// templateProductRe matches the usual test of a template engine, {{7*7}}.
var templateProductRe = regexp.MustCompile(`\{\s*(\d{1,6})\s*\*\s*(\d{1,6})\s*\}`)

// evaluatesTemplate reports whether the product of a template test came back.
func evaluatesTemplate(c claim) bool {
	for _, m := range templateProductRe.FindAllStringSubmatchIndex(c.proof, -1) {
		a, _ := strconv.Atoi(c.proof[m[2]:m[3]])
		b, _ := strconv.Atoi(c.proof[m[4]:m[5]])
		answer := c.proof[m[1]:min(len(c.proof), m[1]+120)]
		if slices.Contains(cweDigitsRe.FindAllString(answer, -1), strconv.Itoa(a*b)) {
			return true
		}
	}
	return false
}

// fileContentRe matches the content of well-known files.
var fileContentRe = regexp.MustCompile(`root:[^:\s]*:0:0:|\b[a-z_][\w-]*:[x*!]:\d+:\d+:[^:\n]*:/|for 16-bit app support|\b127\.0\.0\.1\s+localhost\b|\bpath=/[\w/]*bin\b|\bpd9waha`)

func readsFile(c claim) bool {
	return fileContentRe.MatchString(c.proof) || demonstrates(secretValueRes)(c)
}

var (
	// sqlOutputRe matches what a database or sqlmap gives for a working
	// injection: the point it found, a dumped table, a version, an account with
	// its password hash.
	sqlOutputRe = regexp.MustCompile(`(?:identified|resumed) the following injection point|\btype: (?:boolean-based blind|time-based blind|error-based|union query|stacked queries|inline query)\s+title:|parameter '[^'\n]+' is vulnerable\. do you want|\bback-end dbms(?: is|:) \w|\bavailable databases \[\d+\]|` +
		`\b\d+\.\d+\.\d+-(?:\d+\.\d+\.\d+-)?(?:mariadb|\d+ubuntu)|\bmicrosoft sql server 20\d\d\b|\bpostgresql \d+\.\d+[^\n]{0,40} on x86_64|\[\d+ entr(?:y|ies)\]|(?:@@version|version\(\))[^\n]{0,60}(?:returned|gave|->|=>|→|:)\W{0,3}\d+\.\d+|\b(?:admin\w*|root|test\w*|[\w.+-]+@[\w.-]+)\s*[:|,]+\s*["']?(?:[0-9a-f]{32,128}\b|\$\d\w?\$)`)
	rowsReadRes = impactRes(
		`\b(?:dumped|extracted|exfiltrated|retrieved|leaked)~(?:rows?|records?|entries|tables?|columns?|schema|databases?|usernames?|users|hashes|passwords?|credentials)\b`,
		`\b[1-9]\d* (?:rows?|records?|entries|users|hashes)~(?:dumped|extracted|exfiltrated|retrieved|returned|leaked)\b`,
		`\breturned (?:[1-9]\d* |(?:all|every)~)(?:rows?|records?|entries|users|hashes|passwords?)\b`,
		`\breturned (?:the )?(?:table|column|database) names?\b|\bconfirmed data extraction\b`,
	)
	// slowAnswerRe matches a measured delay of three seconds or more.
	slowAnswerRe = regexp.MustCompile(`(?:^|[^\d.])(?:[3-9]|[1-9]\d)(?:\.\d+)?\s?s(?:ec\w*)?\b`)
	// trueAndFalseRe matches a test with a true and a false condition.
	trueAndFalseRe = regexp.MustCompile(`\b1'?\s*=\s*'?1\b[^\n]{0,160}\b1'?\s*=\s*'?2\b`)
)

func readsDatabase(c claim) bool {
	return LooksLikeSQLParserError(c.proof) ||
		anyContains(c.proof, "quoted string not properly terminated", "unterminated quoted string", "unclosed quotation mark after") ||
		sqlOutputRe.MatchString(c.proof) || demonstrates(rowsReadRes)(c) ||
		sqlDelayRe.MatchString(c.proof) && comparesTimings(c.proof) && slowAnswerRe.MatchString(c.proof) ||
		trueAndFalseRe.MatchString(c.proof) && !anyContains(c.proof, "same", "identical", "no difference", "unchanged")
}

// internalAnswerRes match the greeting of a service that is not a web server,
// and the listing of a cloud metadata service.
var internalAnswerRes = impactRes(`\bssh-2\.0-\w`, `\bredis_version:`, `\+pong\b`, `-err (?:unknown|wrong)\b`,
	`\b(?:ami-id|instance-id|instance-type)\W{1,4}(?:ami-|instance-|hostname|iam|local-)`, `"access_token"\s*:\s*"[\w.-]{16,}`)

// scriptRanRes match a browser running the script.
var scriptRanRes = impactRes(
	`\bbrowser-confirmed xss\b`,
	`\b(?:alert|confirm|prompt|dialog)\b(?:\([^)\n]*\))?[^.;\n]{0,40}\b(?:fired|popped|opened|captured|appeared)\b`,
	`\b(?:script|javascript|payload)~(?:executed|ran|fired)\b`,
)

const otherPeople = `(?:another|other) (?:\w+ )?(?:user|customer|account|tenant|member|person|people|compan|organi[sz]ation)\w*|victim\w*|(?:user|customer|account|tenant) (?:[a-z]|\d+)\b`

var (
	stateChangedRes = impactRes(
		`\b(?:was|were|been) (?:successfully )?(?:changed|updated|modified|deleted|created|added|removed|overwritten|replaced)\b`,
		`\b(?:changed|updated|raised|went|rose)~from~to\b`,
	)
	othersDataRes = impactRes(
		`\b(?:`+gotten+`|accessed|downloaded|opened|listed)~(?:`+otherPeople+`)`,
		`\b(?:`+gotten+`|accessed|downloaded|listed) [1-9]\d* `+people+`\b`,
	)
	// failedAccessRe matches an answer that gives nothing away.
	failedAccessRe = regexp.MustCompile(`\b(?:log-?in|sign-?in)\b|\b[45]\d\d\b`)
	// personFieldRe matches a field of a JSON answer that says something about a
	// person. The name of a product or an IP address does not.
	personFieldRe = regexp.MustCompile(`"(?:(?:user|first|last|full|owner|customer|holder)_?name|(?:[a-z]+_)?(?:e-?mail|phone|mobile|iban|ssn|birth\w*|dob)|(?:(?:home|street|billing|shipping|postal|e-?mail|customer)_?)?address|customer)"\s*:\s*"[^"]{3,}"`)
	// outsiderRe matches a report that says the data is not the caller's own.
	outsiderRe = regexp.MustCompile(`\b(?:` + otherPeople + `)|\b(?:without|no) (?:an? |any )?(?:valid )?(?:session|login|auth\w*|token|cookie|password|signing in|sign-?in)\b|\b(?:unauthenticated|anonymous\w*)\b|\bnot (?:signed|logged) in\b`)
)

// opensAccounts is demonstrates for access to accounts and pages. A login page
// or an error in place of the page is no access.
func opensAccounts(impacts ...[]*regexp.Regexp) condition {
	all := slices.Concat(impacts...)
	return func(c claim) bool {
		return matchesImpact(c.proof, all, func(before, match, after string) bool {
			return happened(before, match, after) && !failedAccessRe.MatchString(match)
		})
	}
}

// reachesOthers reports whether the proof shows access to what belongs to
// somebody else, in words or as the raw answer.
func reachesOthers(c claim) bool {
	return opensAccounts(actsAsOtherRes, adminPageRes, massDataRes, othersDataRes, criticalActionRes, stateChangedRes)(c) ||
		personFieldRe.MatchString(sentObjectRe.ReplaceAllString(c.proof, " ")) && outsiderRe.MatchString(c.everything()) ||
		changesValue(c.proof)
}

var (
	// sentObjectRe matches a JSON object that was sent, not received. The new
	// role in a request body says nothing about what the server did with it.
	sentObjectRe = regexp.MustCompile(`(?:\b(?:post|put|patch|delete)\s+(?:(?:/|https?:)\S*\s+)?(?:http/[\d.]+\r?\n(?:[\w-]+:[^\n]*\n)*\s*)?|(?:\s-d|--data(?:-\w+)?|--json|\bbody|\bpayload|\bwith|\bsen[dt]|\bsending|\bsubmitted)\s*[:=]?\s*)['"]?\{(?:[^{}]|\{[^{}]*\})*\}`)
	writeRe      = regexp.MustCompile(`\b(?:post|put|patch|delete)\b`)
	afterRe      = regexp.MustCompile(`\bafter(?:wards)?\s*:`)
	jsonFieldRe  = regexp.MustCompile(`"(\w+)"\s*:\s*"?([^",{}\s]+)`)
	anyFieldRe   = regexp.MustCompile(`["']?\b(\w+)["']?\s*[:=]\s*["']?([\w.@+-]+)`)
	// guardedFields are not for a user to set on their own account.
	guardedFields = []string{"role", "roles", "is_admin", "isadmin", "admin", "permissions", "balance", "credit", "credits",
		"plan", "tier", "price", "total", "amount", "quota", "owner", "verified"}
)

// changesValue reports whether a field that the server showed before a request
// has the new value when the server shows it again.
func changesValue(proof string) bool {
	fields, at := anyFieldRe, afterRe.FindStringIndex(proof)
	if at == nil {
		// Without "after:" in front of it, role=admin may be what was sent.
		fields, at = jsonFieldRe, writeRe.FindStringIndex(proof)
	}
	if at == nil {
		return false
	}
	values := func(text string) map[string]string {
		found := map[string]string{}
		for _, m := range fields.FindAllStringSubmatch(text, -1) {
			found[m[1]] = m[2]
		}
		return found
	}
	sent := values(strings.Join(sentObjectRe.FindAllString(proof, -1), "\n"))
	before := values(sentObjectRe.ReplaceAllString(proof[:at[0]], " "))
	for field, value := range values(sentObjectRe.ReplaceAllString(proof[at[0]:], " ")) {
		if old, shown := before[field]; shown && old != value && (sent[field] == value || slices.Contains(guardedFields, field)) {
			return true
		}
	}
	return false
}
