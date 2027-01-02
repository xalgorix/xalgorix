package reporting

import (
	"regexp"
	"slices"
	"strings"
)

// The functions here decide whether a proof supports the integrity and
// availability impact that a report claims. They look for what the proof says
// was done, in whole words: "rce" is part of "resource", and "created_at" is a
// column name.

// impactRes compiles patterns for lowercased text. "~" stands for up to three
// words in between, all on one line and in one sentence.
func impactRes(patterns ...string) []*regexp.Regexp {
	res := make([]*regexp.Regexp, len(patterns))
	for i, p := range patterns {
		res[i] = regexp.MustCompile(strings.ReplaceAll(p, "~", `[^\w.;\n]+(?:[^\s.;]+[^\S\n]+){0,3}`))
	}
	return res
}

const privileged = `(?:super[_ -]?)?admin\w*|root|superuser`

// fullControlRes match running code or getting the rights of an administrator
// or of a whole account.
var fullControlRes = impactRes(
	`(?:code|command)[ -]execution`,
	`\b(?:root|web|reverse)[ -]?shell\b`,
	`\bprivilege escalation|\bescalated~(?:`+privileged+`|privileges)|\b(?:self-)?promot\w+~(?:`+privileged+`|\w+-admin)`,
	`\btake-?over\b|\btook over\b|\btaken over\b`,
	`\b(?:gained|obtained|full|granted)~(?:`+privileged+`)~(?:access|control|rights|privileges|session|panel)\b`,
)

// actsAsOtherRes match using the application as somebody else.
var actsAsOtherRes = impactRes(
	`\b(?:logged|signed|log|sign|login|authenticated|acting|session|token|jwt|cookie)~(?:as|for)~(?:victim|another|any|arbitrary|`+privileged+`)\b`,
	`\bforged? (?:an? |the )?(?:admin\w* |valid |unsigned )?(?:jwt|token|session|cookie)\b`,
)

// highIntegrityRes match full control over data or accounts: running code,
// writing anywhere, or acting as somebody else.
var highIntegrityRes = slices.Concat(fullControlRes, actsAsOtherRes, impactRes(
	`\barbitrary~(?:writ\w+|upload\w*|overwrit\w+|delet\w+|modif\w+)`,
	`\b(?:anonymous|unauthenticated|unauthori[sz]ed)~(?:write|overwrite|put|delete|modif\w+)\b`,
	`\bpassword~(?:changed|updated|overwritten|replaced)\b|\bpassword (?:was|has been) (?:successfully )?reset\b`,
	`\bfull database write\b|\bmass modification\b|\bsystem configuration changed\b`,
))

// claimedControl holds the kinds of control whose proof is usually raw output.
// The title says what was taken over, the proof has to show that it worked.
var claimedControl = []struct{ title, proof []*regexp.Regexp }{
	{
		impactRes(`\bprivilege escalation\b`, `\bself-promot`, `\bmass[- ]assign`),
		impactRes(`\brole\b\W{1,8}(?:[a-z]+[-_ ])?(?:` + privileged + `|owner)\b`),
	},
	{
		impactRes(`\btake-?over\b`, `\bimpersonat`),
		impactRes(`\b(?:mint\w*|issu\w+)~(?:jwt|token|session|cookie)`, `\b(?:jwt|token|session|cookie)~(?:minted|issued)\b`, `\bpassword~reset\b`, `\bnew password\b`),
	},
	{
		impactRes(`\b(?:auth\w*|admin\w*)(?: \w+)? bypass`, `\bbypass\w*~(?:auth\w*|login|admin\w*)`, `\blog ?in as\b`, `\bdefault~credentials?\b`, `\bempty password\b`),
		impactRes(`\bbypass(?:ed|es)?\b`, `\bsucce(?:ss|ssful|eded)\b`, `\b(?:obtained|admin\w*) session\b`, `\bsession is~(?:`+privileged+`)\b`, `\bsession\b[^\n]{0,48}\b200\b`),
	},
	{
		impactRes(`\bforg(?:e|ed|ery|es|ing)\b`, `\bsignature~(?:never|not)\b`, `\balg\W{1,3}none\b`),
		impactRes(`\bforged\b[^\n]{0,40}\b(?:200|accepted)\b`, `\baccepted despite\b`, `\bforg(?:es|ed)~token\b`),
	},
	{
		impactRes(`\bfile write\b`, `\boverwrit`, `\bread\w* (?:&|and) (?:writ|modif|updat)`),
		impactRes(`\b(?:overwritten|rewritten|written|persisted|landed|read-?back)\b`, `\bfile~created\b`),
	},
}

var integrityRes = impactRes(
	`\b(?:deleted|modified|created|updated|overwrote|overwritten|changed|wrote|written|inserted|tampered|reset|added|removed|poisoned)\b`,
	`\bstate change`,
)

var highAvailabilityRes = impactRes(
	`(?:code|command)[ -]execution`,
	`shell\b`,
	`\bwhoami\b`,
	`\bdenial of service\b|\bservice unavailable\b|\bservice outage\b`,
	`\b(?:server|process) crashed\b|\bbecame unavailable\b`,
)

var availabilityRes = impactRes(
	`\b(?:service|performance) degraded\b`,
	`\b(?:resource|memory|cpu) exhaustion\b|\bredos\b`,
	`\btimed out for\b|\bstopped responding\b`,
)

// notDoneRe matches wording in front of an impact that says it did not happen,
// or only could. deniedRe matches a refusal or a denial right behind it.
var (
	notDoneRe = regexp.MustCompile(`\b(?:no|not|never|without|cannot|can't|couldn't|didn't|failed to|unable to|could|would|might|may|path to|leads? to|enabl\w+|allow\w*|potential\w*)\b[^.;\n]{0,48}$`)
	deniedRe  = regexp.MustCompile(`^[^.;\n]{0,24}\b(?:denied|rejected|refused|blocked|forbidden|disabled|fail(?:s|ed)?|40[135]|(?:is|was|were|did|could) not|not (?:possible|achieved|confirmed|shown))\b`)
)

// showsImpact reports whether text says that one of the impacts happened.
func showsImpact(text string, impacts []*regexp.Regexp) bool {
	return matchesImpact(text, impacts, func(before, _, after string) bool {
		return !notDoneRe.MatchString(before) && !deniedRe.MatchString(after)
	})
}

// matchesImpact reports whether one of the impacts is in text at a place that
// counts accepts, given the lowercased text before, in and after the match.
func matchesImpact(text string, impacts []*regexp.Regexp, counts func(before, match, after string) bool) bool {
	lower := strings.ToLower(text)
	for _, re := range impacts {
		for _, at := range re.FindAllStringIndex(lower, -1) {
			if counts(lower[max(0, at[0]-64):at[0]], lower[at[0]:at[1]], lower[at[1]:]) {
				return true
			}
		}
	}
	return false
}

func hasIntegrityProof(proof string) bool {
	return showsImpact(proof, integrityRes)
}

func hasHighIntegrityProof(title, proof string) bool {
	if showsImpact(proof, highIntegrityRes) || showsCodeExecution(proof) {
		return true
	}
	for _, control := range claimedControl {
		claimed := slices.ContainsFunc(control.title, func(re *regexp.Regexp) bool { return re.MatchString(strings.ToLower(title)) })
		if claimed && showsImpact(proof, control.proof) {
			return true
		}
	}
	return false
}

func hasAvailabilityProof(proof string) bool {
	return showsImpact(proof, availabilityRes)
}

func hasHighAvailabilityProof(proof string) bool {
	return showsImpact(proof, highAvailabilityRes) || showsCodeExecution(proof)
}

func showsCodeExecution(proof string) bool {
	return showsImpact(proof, []*regexp.Regexp{rceWordRe}) || containsProofWord(strings.ToLower(proof), []string{"uid="})
}
