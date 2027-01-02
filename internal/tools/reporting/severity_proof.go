package reporting

import (
	"regexp"
	"slices"
)

// The conditions here lift the severity cap of one kind of finding (see
// severityCapsByType). Each asks for the impact that the reason of the cap
// names, as something the proof says was done or shows as output. A payload
// that aims at it, such as alert(document.cookie) or a request to the cloud
// metadata address, is not enough.

var (
	provesStoredXSSImpact  = anyOf(demonstrates(fullControlRes, actsAsOtherRes, adminSessionRes), runsCode)
	provesXSSImpact        = demonstrates(sessionTheftRes, fullControlRes, actsAsOtherRes)
	provesCSRFImpact       = demonstrates(criticalActionRes, fullControlRes)
	provesDisclosureImpact = demonstrates(secretDataRes)
	provesSSRFImpact       = anyOf(demonstrates(cloudAccessRes, fullControlRes), runsCode)
	provesIDORImpact       = demonstrates(massDataRes, fullControlRes)
	provesLFIImpact        = anyOf(demonstrates(systemFileRes, fullControlRes), runsCode)
	provesAuthBypassImpact = anyOf(demonstrates(adminAccessRes, actsAsOtherRes, fullControlRes), runsCode)
	provesCORSImpact       = demonstrates(sessionTheftRes)
	provesRedirectImpact   = demonstrates(sessionTheftRes, loginCodeLeakRes)
	provesCRLFImpact       = demonstrates(responseSplittingRes, sessionTheftRes)
)

func anyOf(conditions ...condition) condition {
	return func(c claim) bool {
		return slices.ContainsFunc(conditions, func(met condition) bool { return met(c) })
	}
}

func runsCode(c claim) bool { return showsCodeExecution(c.proof) }

// noGuardRe matches a missing protection, as in "without a password we logged in
// as admin": it does not deny what follows. undoneRe matches a denial inside an
// impact, as in "the cookie was not stolen".
var (
	noGuardRe = regexp.MustCompile(`\b(?:no|without)(?: [\w-]+){0,2} (?:auth\w*|passwords?|credentials?|sessions?|tokens?|cookies?|login|limits?|checks?|validation)\b`)
	undoneRe  = regexp.MustCompile(`\b(?:no|not|never|cannot|can't|couldn't|didn't|wasn't|can|could|would|might|may)\b`)
)

// demonstrates is met when the proof shows one of the impacts.
func demonstrates(impacts ...[]*regexp.Regexp) condition {
	all := slices.Concat(impacts...)
	return func(c claim) bool { return matchesImpact(c.proof, all, happened) }
}

// happened reports whether the text around an impact leaves it standing.
func happened(before, match, after string) bool {
	return !notDoneRe.MatchString(noGuardRe.ReplaceAllString(before, "")) &&
		!undoneRe.MatchString(match) && !deniedRe.MatchString(after)
}

const (
	taken  = `(?:stole|stolen|captured|exfiltrated|extracted|intercepted|hijacked|harvested|obtained|leaked|received)`
	gotten = `(?:returned|retrieved|read|obtained|extracted|leaked|exposed|disclosed|dumped|contain\w*|recovered)`
	secret = `(?:passwords?|password hash(?:es)?|credentials?|api[ _-]?keys?|secrets?|(?:secret|private|access|signing) keys?|(?:access|refresh|session|bearer|auth) tokens?)`
	people = `(?:users|customers|accounts|records|orders|invoices|tenants|patients|employees|profiles|members|emails)`
	cloud  = `(?:cloud|instance|aws|ec2|iam|gcp|gce|azure|imds\w*)`
)

// sessionTheftRes match a login that reached the attacker.
var sessionTheftRes = impactRes(
	`\b`+taken+`~(?:session|cookies?|jwt|(?:access|refresh|session|bearer|auth|id)[ _-]?tokens?|authorization code)\b`,
	`\b(?:session|cookies?|jwt|tokens?)~`+taken+`\b`,
	`\bsession hijack\w*`,
)

// loginCodeLeakRes match a redirect that carries a login to another site.
var loginCodeLeakRes = impactRes(
	`\b(?:oauth|authorization|auth)[ _]code~(?:`+taken+`|sent|delivered|forwarded)\b`,
	`\blocation:\s*\S*[?&#](?:code|access_token|id_token)=\w`,
)

// responseSplittingRes match what a split response was used for.
var responseSplittingRes = impactRes(
	`\bpoisoned~cache\b|\bcache~poisoned\b|\bcache poisoning (?:was )?(?:confirmed|achieved|succeeded|successful)\b`,
	`\b(?:xss|script|javascript|payload|alert\(\S*\))~(?:executed|fired)\b`,
)

// criticalActionRes match a changed login, role or balance.
var criticalActionRes = impactRes(
	`\b(?:password|e-?mail(?: address)?|role|2fa|mfa)~(?:changed|updated|replaced|disabled|overwritten)\b`,
	`\b(?:changed|updated|replaced|disabled|reset)~(?:password|e-?mail|role|2fa|mfa)\b`,
	`\baccount~deleted\b|\bdeleted~account\b`,
	`\b(?:payment|transfer|withdrawal|purchase|funds)~(?:sent|made|completed|executed|processed|transferred)\b`,
	`\b(?:created|added)~(?:`+privileged+`)\b`,
)

// secretDataRes match credentials or personal data in what was read.
var secretDataRes = slices.Concat(secretValueRes, impactRes(
	`\b`+gotten+`~`+secret+`\b`,
	`\b`+secret+`~(?:returned|retrieved|obtained|extracted|leaked|exposed|disclosed|dumped|recovered)\b`,
	`\b`+gotten+`~(?:ssns?|social security|credit cards?|card numbers?|passports?|medical|health) ?(?:numbers?|records?|data)?\b`,
))

// secretValueRes match a secret itself, not only the word for it.
var secretValueRes = impactRes(
	`\b[a-z0-9]+_(?:password|passwd|secret|secret_key|api_key|access_key|private_key)\w*["']?\s*[:=]\s*["']?[^\s"'*<>]{6,}`,
	`\b(?:akia|asia)[0-9a-z]{16}\b|-----begin [a-z ]*private key-----|\$2[aby]\$\d\d\$`,
	`\b(?:postgres\w*|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^\s:/@]*:[^\s@*]{3,}@`,
)

// massDataRes match the data of everybody, not of one other person.
var massDataRes = impactRes(
	`\b(?:dumped|extracted|enumerated|downloaded|retrieved|read|accessed|exported|harvested)~(?:all|every|entire)~(?:`+people+`|user|customer|account|tenant|database)\b`,
	`\b(?:dumped|extracted|enumerated|downloaded|retrieved|read|accessed|exported|harvested) (?:a total of |over |about |more than |all )?(?:\d{4,}|\d{1,3}(?:,\d{3})+)\+?(?: \w+)? `+people+`\b`,
	`\bmass (?:data )?(?:dump|extraction|exfiltration|disclosure)\b|\bdatabase dump(?:ed)?\b`,
)

// cloudAccessRes match the answer of a cloud metadata service.
var cloudAccessRes = impactRes(
	`\b(?:accesskeyid|secretaccesskey)\b`,
	`\bami-[0-9a-f]{8,17}\b`,
	`\b`+gotten+`~`+cloud+`\b[^.;\n]{0,24}\b(?:metadata|credentials?|keys?|tokens?)\b`,
	`\b`+cloud+`~(?:metadata|credentials?|keys?|tokens?)~(?:returned|retrieved|obtained|extracted|leaked|exposed|disclosed|dumped)\b`,
)

// systemFileRes match reading the password hashes of the system, or writing
// files.
var systemFileRes = impactRes(
	`\broot:\$[0-9a-z]+\$`,
	`\b(?:`+gotten+`|contents? of)~/etc/shadow\b`,
	`\barbitrary~(?:writ\w+|upload\w*|overwrit\w+)`,
)

// adminAccessRes match an administrator's page or account in the answer.
var adminAccessRes = slices.Concat(adminPageRes, impactRes(
	`\brole\b\W{1,8}(?:[a-z]+[-_ ])?(?:`+privileged+`|owner)\b`,
))

var adminPageRes = impactRes(
	`\b(?:accessed|opened|reached|loaded|entered)~(?:`+privileged+`)~(?:panel|dashboard|console|interface|area|api|endpoint|functions?)\b`,
	`\b(?:`+privileged+`) (?:panel|dashboard|console|interface|area)~(?:accessed|loaded|returned|rendered|opened)\b`,
)

// adminSessionRes match the login of an administrator that reached the attacker.
var adminSessionRes = impactRes(
	`\b` + taken + `~(?:` + privileged + `)\W[^.;\n]{0,16}\b(?:session|cookies?|tokens?|jwt)\b`,
)
