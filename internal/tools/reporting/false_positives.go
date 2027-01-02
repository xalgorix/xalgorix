package reporting

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// claim is a report as the rules below read it. All text is lowercase, except
// rawProof.
type claim struct {
	title            string
	text             string // title and description
	proof            string
	proofDescription string // proof and description
	rawProof         string
	cwe              string
	severity         string

	// bug is the serious class that the report proves, or "", and engineProven
	// whether a check of the engine has proven it (see provenBug).
	bug          string
	engineProven bool
}

// newClaim reads a report. engineProved holds the classes that checks of the
// engine have recorded proof of for it.
func newClaim(title, description, cwe, severity, proof string, engineProved ...string) claim {
	c := claim{
		title:            strings.ToLower(title),
		text:             strings.ToLower(title + " " + description),
		proof:            strings.ToLower(proof),
		proofDescription: strings.ToLower(proof + " " + description),
		rawProof:         proof,
		cwe:              cwe,
		severity:         severity,
	}
	c.bug, c.engineProven = provenBug(c, engineProved)
	return c
}

// says reports whether the title or description contains any of words.
func (c claim) says(words ...string) bool { return anyContains(c.text, words...) }

// everything is the whole report: title, description and proof.
func (c claim) everything() string { return c.text + " " + c.proof }

// condition is one test of a claim.
type condition func(claim) bool

func says(words ...string) condition {
	return func(c claim) bool { return anyContains(c.text, words...) }
}

func proves(words ...string) condition {
	return func(c claim) bool { return anyContains(c.proof, words...) }
}

func provesOrSays(words ...string) condition {
	return func(c claim) bool { return anyContains(c.proof, words...) || anyContains(c.text, words...) }
}

func provesOrDescribes(words ...string) condition {
	return func(c claim) bool { return anyContains(c.proofDescription, words...) }
}

// falsePositiveRule rejects one known kind of false positive.
type falsePositiveRule struct {
	claims   condition // the report is of this kind
	mediumUp bool      // the rule is only for medium severity and higher
	unless   condition // evidence that makes it a real finding; nil when none can
	reason   string    // told to the agent; {severity} is the claimed severity

	// judges names the classes that the rule still judges when the report itself
	// shows a proof of one of them: this false positive is often reported as
	// that class, with a proof that looks the same. For other proven bugs, and
	// for one that a check of the engine has proven, the words are a side remark.
	judges []string
}

// checkFalsePositiveClaim returns why a report matches a known false-positive
// shape, or "" when it matches none. The CWE says what the report claims as
// much as its title does.
func checkFalsePositiveClaim(c claim) string {
	severity := c.severity
	isMediumUp := severity == "critical" || severity == "high" || severity == "medium"
	for _, rule := range falsePositiveRules {
		if c.bug != "" && (c.engineProven || !slices.Contains(rule.judges, c.bug)) {
			continue
		}
		if rule.mediumUp && !isMediumUp || !rule.claims(c) || rule.unless != nil && rule.unless(c) {
			continue
		}
		return strings.ReplaceAll(rule.reason, "{severity}", strings.ToUpper(severity))
	}
	return ""
}

// falsePositiveRules are checked in order; the first that applies is the answer.
var falsePositiveRules = []falsePositiveRule{
	// Missing security headers reported as vulnerability
	{
		claims: says("missing header", "x-frame-options", "x-content-type", "content-security-policy",
			"strict-transport", "x-xss-protection", "referrer-policy", "permissions-policy", "hsts"),
		mediumUp: true,
		reason:   "❌ REJECTED: Missing security headers are INFORMATIONAL, not {severity}. Re-report as severity 'info' if needed.",
	},
	// Version/technology disclosure
	{
		claims: says("version disclosure", "server header", "x-powered-by", "technology disclosure",
			"software version", "banner grabbing"),
		mediumUp: true,
		reason:   "❌ REJECTED: Version/technology disclosure is INFORMATIONAL unless you can exploit a specific CVE. Provide CVE + exploitation proof, or re-report as 'info'.",
	},
	// Scanner-only findings without manual verification
	{
		claims: says("nuclei detected", "nuclei found", "scanner reported", "automated scan found",
			"wpscan found", "nmap detected"),
		unless: func(c claim) bool { return c.proof != "" },
		reason: "❌ REJECTED: Scanner-only findings require MANUAL VERIFICATION. Run the scanner, then manually exploit the finding to confirm it. Paste the exploitation output as proof.",
	},
	// CORS without exploitation proof
	{
		claims:   says("cors", "access-control-allow-origin", "cross-origin resource sharing"),
		mediumUp: true,
		unless:   proves("cookie", "token", "session", "steal", "extract", "hijack", "javascript", "xmlhttprequest", "fetch("),
		reason:   "❌ REJECTED: CORS misconfiguration alone is INFORMATIONAL. To report as medium+, you must demonstrate cookie/token theft via CORS (provide PoC JavaScript that exfiltrates data). Otherwise re-report as 'info'.",
		judges:   append([]string{"csrf", "info_disclosure"}, accessClasses...),
	},
	// Open redirect without chaining
	{
		claims:   says("open redirect", "unvalidated redirect", "url redirection"),
		mediumUp: true,
		unless:   provesOrDescribes("oauth", "token", "ssrf", "phishing", "chain", "exfiltrate", "steal"),
		reason:   "❌ REJECTED: Open redirect alone is INFORMATIONAL. To report as medium+, chain it with OAuth token theft, SSRF, or demonstrate real impact. Otherwise re-report as 'info'.",
		judges:   append([]string{"info_disclosure"}, accessClasses...),
	},
	// SSL/TLS *configuration* noise (weak ciphers, old protocol versions,
	// expired/self-signed certs). Scoped to the specific noise patterns so
	// genuine TLS-related exploits — certificate-validation bypass enabling
	// MITM, mTLS auth bypass — are NOT silently dropped just because the title
	// mentions "TLS" or "certificate".
	{
		claims: says("weak cipher", "cipher suite", "rc4", "3des",
			"tls 1.0", "tls 1.1", "tlsv1.0", "tlsv1.1", "sslv3", "ssl 3", "ssl 2",
			"sweet32", "poodle", "heartbleed", "beast attack", "crime attack", "logjam", "drown",
			"expired certificate", "certificate expired", "self-signed certificate",
			"self signed certificate", "weak signature algorithm"),
		reason: "❌ REJECTED: SSL/TLS configuration issues (weak ciphers, old protocol versions, expired/self-signed certs) are OUT OF SCOPE. Do not report them. NOTE: a genuine TLS exploit (e.g. certificate-validation bypass enabling MITM) is in scope — title it by its impact, not as a TLS config issue, and include the exploitation proof.",
	},
	// DNS configuration issues (SPF, DMARC, TXT)
	{
		claims: says("spf", "dmarc", "dkim", "domain-based message authentication", "sender policy framework", "txt record", "email spoofing"),
		reason: "❌ REJECTED: DNS and email configuration issues (SPF, DMARC, TXT, DKIM) are OUT OF SCOPE. Do not report them.",
	},
	// CSV injection (almost always Informative on HackerOne)
	{
		claims:   says("csv injection", "formula injection", "spreadsheet injection", "csv formula", "dde injection", "excel injection"),
		mediumUp: true,
		reason:   "❌ REJECTED: CSV/formula injection is almost always marked INFORMATIVE on HackerOne. It requires victim action (opening file + enabling macros). Re-report as 'low' or 'info' at most.",
	},
	// Clickjacking without exploitation proof
	{
		claims:   says("clickjacking", "click jacking", "ui redressing"),
		mediumUp: true,
		reason:   "❌ REJECTED: Clickjacking is LOW severity (CVSS 2.0-3.9) per HackerOne. To report as medium+, you must demonstrate a sensitive state-changing action that can be performed via the iframe PoC (e.g., delete account, change email). Re-report as 'low'.",
	},
	// Directory listing without sensitive file access
	{
		claims:   says("directory listing", "directory index", "autoindex"),
		mediumUp: true,
		unless:   proves("password", "credential", "secret", "key", "token", "config", ".env", "database", "backup", ".sql", ".bak"),
		reason:   "❌ REJECTED: Directory listing alone is INFORMATIONAL unless sensitive files (credentials, configs, backups) are exposed AND accessed. Show the actual sensitive file contents in your proof.",
	},
	// TRACE/OPTIONS HTTP method enabled
	{
		claims: says("trace method", "trace enabled", "options method", "http method enabled", "http verb"),
		reason: "❌ REJECTED: TRACE/OPTIONS methods enabled is INFORMATIONAL. Modern browsers block cross-site TRACE (XST), making this unexploitable. Do not report.",
	},
	// HTTP request smuggling / desync claimed without a genuine desync proof.
	// The canonical automated false positive: HTTP/1.1 PIPELINING (two
	// responses on one connection) plus a redirect engine ECHOING the request
	// path into the Location header, misread as a CL.TE/TE.CL desync + cache
	// poisoning. Real proof is a DIFFERENTIAL — a timing hang vs. an instant
	// baseline, OR a paired follow-up/victim request on a SEPARATE connection
	// that gets corrupted/redirected/delayed or receives the smuggled prefix.
	// "Two responses", a canary reflected in Location, and `x-cache: HIT` on a
	// redirect are NOT proof. Fires only when the proof shows none of the
	// differential signals, so a genuine desync (which cites timing/victim
	// evidence) passes through.
	{
		claims: says("request smuggling", "http smuggling", "smuggl", "desync", "desynchron",
			"cl.te", "te.cl", "cl-te", "te-cl", "te.te", "http/1.1 desync", "http desync",
			"request queue poison", "request tunnel", "h2.cl", "h2.te"),
		mediumUp: true,
		// Specific phrases only — avoid generic tokens like "baseline" or
		// "socket" that appear in canaries/prose and would wave a FP through.
		unless: proves( // (a) timing differential — a hang vs. an instant baseline
			"time-based", "time based", "timing differential", "hang", "hung",
			"delayed", "timed out", "time out", "sleep(", "pg_sleep", "waitfor delay",
			"returned instantly", "instant baseline", "vs baseline", "vs instant",
			"response time delta", "second delay", "seconds delay",
			// (b) cross-connection / victim contamination
			"victim", "another connection", "different connection", "separate connection",
			"second connection", "cross-connection", "socket reuse", "socket-reuse",
			"another socket", "victim socket", "unrelated request", "another user",
			// (c) the follow-up request itself being corrupted by the prefix
			"poisoned the next", "poisoned the following", "next request received",
			"next request returned", "follow-up request", "corrupted the next",
			"405 on the follow", "400 on the follow", "queue poison", "prefix landed on"),
		reason: "❌ REJECTED: HTTP request smuggling / desync needs a DIFFERENTIAL proof, not a single response. Two responses on one connection is HTTP/1.1 PIPELINING, and a canary reflected in the Location header is just the redirect engine echoing the path — neither proves a desync, and `x-cache: HIT` on a redirect is normal. Prove it with EITHER (a) a time-delay probe (incomplete chunk / bad length) that hangs ~5-10s versus an instant baseline — run the baseline too — OR (b) a paired follow-up/victim request on a SEPARATE connection that gets corrupted, redirected, delayed, or receives your smuggled prefix. First run the two mandatory controls: (1) pipelining control — send the same two requests with NO Content-Length/Transfer-Encoding smuggling headers; if you STILL get two responses it is pipelining, not smuggling; (2) redirect-echo control — send a single benign GET /<canary>; if the canary appears in Location, reflection proves nothing. If neither differential holds, this is a false positive — do not report it (downgrade to 'info' only if there is a real, distinct issue).",
		judges: append([]string{"xss", "ssrf"}, accessClasses...),
	},
	// OAuth "state" CSRF claimed from the AUTHORIZATION endpoint alone. The
	// OAuth `state` parameter is generated and validated by the CLIENT
	// application (relying party), NOT by the authorization server (RFC 6749
	// §10.12). Every authorize endpoint — Microsoft, Google, Okta — accepts and
	// echoes ANY state (state=test, garbage, empty) by design and returns 200;
	// that proves nothing. A real state-CSRF requires completing the full
	// redirect callback and showing the CLIENT app accepts a state it never
	// issued (forced login / account linking with a usable session).
	{
		claims:   claimsStateCSRF,
		mediumUp: true,
		// Evidence that the CLIENT app (not just the authorize endpoint)
		// actually accepted an unissued state / that a session was forced.
		unless: provesOrDescribes("callback", "?code=", "&code=", "code= ", "authorization code",
			"obtained a token", "usable token", "access token returned", "id_token returned",
			"logged into", "logged in as", "authenticated session", "session fixated",
			"account link", "account takeover", "forced login", "victim's account",
			"my listener", "my server received", "exchanged the code",
			"relying party accepted", "app accepted", "unissued state"),
		reason: "❌ REJECTED: OAuth `state` is validated by the CLIENT application, NOT the authorization server (RFC 6749 §10.12). The authorize endpoint accepting/echoing `state=test` (or any value) and returning 200 is BY DESIGN and proves nothing — every Microsoft/Google/Okta authorize endpoint does this. To report a real state-CSRF you must complete the full redirect callback and show the CLIENT app at the redirect_uri accepts a state it never issued, yielding a forced login / account-linking with a usable session. Without that end-to-end proof this is a false positive — do not report (downgrade to 'info' only if there is a distinct, real issue).",
		judges: append([]string{"csrf"}, accessClasses...),
	},
	// Public OAuth/OIDC identifiers reported as "secret" / "disclosure". The
	// Azure AD tenant ID/UUID, the OAuth `client_id`, the
	// `/.well-known/openid-configuration` document, and tenant branding
	// (display name/logo) are PUBLIC BY DESIGN — they are sent in the clear in
	// every authorization URL and discovery document and are required for
	// federated login. They are not secrets. Only a real credential
	// (client_secret, private/signing key, refresh/access token, password)
	// makes this reportable.
	{
		claims: func(c claim) bool {
			return c.says("client_id", "client id", "tenant id", "tenant uuid", "tenant identifier",
				"azure ad tenant", "azure tenant", "openid-configuration", "openid configuration",
				".well-known/openid", "tenant branding", "oauth metadata", "oidc metadata",
				"issuer disclosure", "authorization server metadata") && c.says("disclos", "expos", "leak", "secret", "sensitive")
		},
		unless: provesOrDescribes("client_secret", "client secret", "private key", "signing key",
			"refresh_token", "refresh token", "access_token", "bearer ey",
			"password", "api_key", "api key", "-----begin"),
		reason: "❌ REJECTED: OAuth/OIDC public identifiers — the Azure AD tenant ID/UUID, the `client_id`, the `/.well-known/openid-configuration` document, tenant branding (display name/logo) — are PUBLIC BY DESIGN (RFC 6749 §2.2; the tenant ID is in every discovery document). They are sent in the clear in every authorization URL and are not secrets. This is not a vulnerability. Only a genuine credential leak — client_secret, private/signing key, a live refresh/access token, or a password — is reportable; include the actual secret value as proof. Otherwise do not report.",
		judges: []string{"info_disclosure"},
	},
	// Host-header / deployment-protection "bypass" that only reaches PUBLIC
	// content. Sending `Host: prod.example.com` to a staging alias
	// (Vercel/Netlify/etc.) commonly returns 200 — but that is because the
	// platform routes the request to the PRODUCTION alias, which is
	// intentionally public. You did not bypass anything; you asked for the
	// public site and got it. A real bypass must reach content that is NOT
	// available by hitting production directly (staging-only code/config/data,
	// a debug endpoint, an internal backend). The mandatory control is: repeat
	// the request directly against production with NO Host trick — if the
	// response is identical, it is a false positive by construction. Fires only
	// when the proof shows no such differential/control.
	{
		claims:   claimsHostBypass,
		mediumUp: true,
		// Evidence that the bypass reaches something NOT public on production.
		unless: provesOrDescribes("production directly", "prod directly", "direct to production", "directly against production",
			"without the host", "without the bypass", "without host override", "no host override",
			"control request", "baseline request", "differs from production", "differs from prod",
			"not available on production", "not public on production", "staging-only", "staging only",
			"only reachable via", "only accessible via the host", "prod returns 401", "prod returns 403",
			"prod returns 404", "production returns 401", "production returns 403", "production returns 404",
			"different content", "differs staging", "staging-specific", "debug endpoint not on prod"),
		reason: "❌ REJECTED: A Host-header / deployment-protection 'bypass' that returns 200 usually just reached PUBLIC production. Staging and production are commonly two aliases of the SAME deployment (Vercel/Netlify): sending `Host: prod-domain` routes you to the production alias, which is intentionally public — that is not a bypass. MANDATORY control: repeat the exact request DIRECTLY against production with NO Host trick. If the direct-to-production response is identical (same status/body/cookies), this is a false positive by construction — do not report. To be a real finding you must reach content that is NOT available on production directly: a staging-only endpoint/config/env, a debug route, or an internal backend the public site does not expose — show the production-direct control returning 401/403/404 alongside the bypass returning 200 with distinct content. Note: a constant anonymous guest token (e.g. a Salesforce Commerce guest EUID) and public OAuth client_id/redirect_uri are normal public-store behavior, not credentials.",
		judges: accessClasses,
	},
	// Username / account / email enumeration. On its own this is NOT a
	// vulnerability — it only matters if it discloses PII/sensitive personal
	// data or is chained into a concrete attack (e.g. account takeover).
	// Differential login/error/timing responses that merely reveal whether an
	// account exists are informational.
	{
		// The "...respons" entries are intentionally truncated so the substring
		// match catches both "response" and "responses" (and "responded").
		claims: says("username enumeration", "user enumeration", "account enumeration", "email enumeration",
			"username disclosure", "account disclosure", "user existence", "account existence",
			"valid username", "valid account", "enumerate user", "enumerate account",
			"differential auth respons", "differential authentication respons",
			"differential error respons", "observable response discrepancy", "user id enumeration"),
		mediumUp: true,
		// Deliberately covers common spellings/obfuscations so a genuine
		// PII-leaking finding isn't wrongly bounced, while avoiding over-generic
		// single words ("phone", "address", "name") that would let plain
		// enumeration through.
		//
		// This is a noise-triage heuristic, not a security boundary. It only
		// decides whether an ENUMERATION finding may claim medium+; a rejection
		// is non-destructive — the agent is told to prove PII/chained impact or
		// re-report as 'info'. The list is deliberately NOT exhaustive: a
		// borderline finding simply lands as 'info', which is the correct
		// default for bare enumeration.
		unless: provesOrDescribes( // Government / financial identifiers
			"ssn", "social security", "credit card", "creditcard", "credit-card",
			"card number", "cardholder", "cvv", "date of birth", "dob", "passport",
			"driver's license", "drivers license", "driver license", "national id",
			"tax id", "tax number",
			// Contact / location PII (qualified forms only)
			"home address", "billing address", "mailing address", "street address",
			"phone number", "mobile number", "postal code", "zip code",
			// Health / generic PII labels
			"medical record", "health record", "leaked pii", "personal data",
			"personally identifiable", "pii exposed", "full name and",
			// Secrets / auth material that make it a real compromise
			"password", "passwd", "pwd:", "credential", "api key", "api_key", "apikey",
			"access token", "session token", "session id", "bearer token", "private key",
			"account takeover", "reset another", "hijack",
			// MFA / recovery material — exposure enables account takeover.
			"mfa", "2fa", "totp", "otp code", "one-time code", "one time code",
			"security question", "secret question", "secret answer", "recovery code",
			"backup code"),
		reason: "❌ REJECTED: Username/account enumeration is NOT a vulnerability on its own — it is INFORMATIONAL. Differential login/error/timing responses that only reveal whether an account exists do not qualify as medium+. To report higher, prove actual PII/sensitive-data disclosure or a concrete chained exploit (e.g. account takeover). Otherwise re-report as 'info'.",
	},
	// Host header injection / poisoning. Reflecting the Host header (into a
	// link, redirect, or absolute URL) is NOT a vulnerability on its own — it
	// only matters with demonstrated impact: web-cache poisoning,
	// password-reset-link poisoning, routing to an attacker-controlled host, or
	// SSRF. Unlike the medium+ rules, this is enforced at low too (bare
	// Host-header reflection is INFO, not even LOW).
	{
		claims: func(c claim) bool {
			switch strings.ToLower(strings.TrimSpace(c.severity)) {
			case "", "info", "informational":
				return false
			}
			return c.says("host header injection", "host header poison", "host header attack") ||
				c.says("host header") && c.says("inject", "poison", "spoof", "override")
		},
		unless: provesOrDescribes("cache poison", "web cache", "cache key", "poisoned response",
			"password reset", "reset link", "reset token", "reset email",
			"account takeover", "ato", "ssrf", "169.254", "metadata endpoint",
			"internal host", "attacker-controlled host", "attacker controlled host",
			"received the request", "oob", "interactsh", "collaborator", "out-of-band"),
		reason: "❌ REJECTED: Host header injection with no demonstrated impact is INFORMATIONAL — reflecting/overriding the Host header is not a vulnerability by itself. To report as low+, prove concrete impact: web-cache poisoning, password-reset-link poisoning, routing to an attacker-controlled host (with an OOB callback), or SSRF — and include the evidence. Otherwise re-report as 'info'.",
		judges: accessClasses,
	},
	// Analytics API writeKey "bypass" — these are public client-side tokens by design
	{
		claims: func(c claim) bool {
			return c.says("writekey", "write_key", "write key", "analytics key", "segment key", "analytics api",
				"/v1/i", "/v1/t", "/v1/p", "/v1/batch", "/v1/identify", "/v1/track", "/v1/page", "/v1/screen", "/v1/group", "/v1/alias") &&
				c.says("analytics", "validation", "writekey", "write_key", "write key")
		},
		reason: "❌ REJECTED: Analytics API writeKey bypass is NOT a vulnerability. writeKeys are PUBLIC client-side tokens shipped in JavaScript (Segment, Amplitude, Mixpanel, etc.). They are designed to be exposed. Bug bounty programs mark this as N/A or Informational. Do not report.",
		judges: []string{"info_disclosure"},
	},
	// Rate limiting / brute force — informational EXCEPT on sensitive/auth
	// endpoints, where it is a real vuln
	{
		claims: says("rate limit", "rate-limit", "no rate limit", "brute force", "brute-force",
			"account lockout", "missing rate limit", "unlimited requests", "no lockout", "login throttling"),
		mediumUp: true,
		unless:   func(c claim) bool { return isSensitiveEndpointContext(c.text, c.proof) },
		reason:   "❌ REJECTED: Missing rate limiting / brute force is INFORMATIONAL on most endpoints. Re-report as 'info' — unless this is on a sensitive endpoint (login, password reset, OTP, 2FA, signup). If so, mention the sensitive endpoint clearly in the title/description.",
	},
	// Success response without actual impact — APIs returning success:true
	{
		claims: func(c claim) bool {
			return c.says("success") && c.says("true") && c.says("any value", "arbitrary", "without validation")
		},
		mediumUp: true,
		unless:   proves("admin access", "modified", "deleted", "created user", "escalat", "bypass", "account", "password", "database"),
		reason:   "❌ REJECTED: API returning success:true without input validation is NOT automatically a vulnerability. You must demonstrate ACTUAL IMPACT — data was modified, accounts were affected, or access was gained. A success response alone proves nothing. Re-report as 'info' with real impact proof, or move on.",
	},
	// Client-side JavaScript config disclosure — PUBLIC_ENV, Sentry DSN, etc.
	// These are intentionally public client-side configurations, not secrets.
	// Two signs of it are needed.
	{
		claims: func(c claim) bool {
			return countContains(c.text, "sentry dsn", "public_env", "publicenv", "public env",
				"client-side javascript", "client side javascript", "javascript source",
				"next_public_", "react_app_", "vite_", "nuxt_public_",
				"window.__singletons", "window.__next", "window.__nuxt",
				"bundled javascript", "js chunk", "js bundle", "webpack chunk",
				"/_next/static", "/_nuxt/", "/static/js/",
				"application version", "app version") >= 2
		},
		mediumUp: true,
		unless: proves("rce", "shell", "admin access", "account takeover", "database",
			"password", "credential", "private key", "secret key", "aws_secret", "payment", "credit card"),
		reason: "❌ REJECTED: Client-side JavaScript configuration (Sentry DSN, PUBLIC_ENV, API endpoints, app version) is NOT a vulnerability. These are PUBLIC client-side values shipped intentionally in JS bundles. Sentry DSNs are public by design. NEXT_PUBLIC_* vars are meant to be public. Bug bounty programs mark this as Informational or N/A. Do not report.",
		judges: []string{"info_disclosure"},
	},
	// Sentry DSN specifically — always public, never a vuln
	{
		claims: func(c claim) bool { return c.says("sentry") && c.says("dsn", "ingest.sentry.io") },
		reason: "❌ REJECTED: Sentry DSN is a PUBLIC client-side key designed to be embedded in JavaScript. It only allows sending error reports — no read access, no data extraction. This is NOT a vulnerability. Do not report.",
		judges: []string{"info_disclosure"},
	},
	// Source maps are route/sink discovery material. Publicly serving one is not
	// a medium-severity disclosure by itself, especially for an open-source
	// product; require an actual embedded credential/private key rather than
	// filenames, routes, comments, or field names. This explicit rule prevents a
	// rejected map-only claim from being rephrased and stored as unverified.
	{
		claims:   says("source map", "sourcemap", ".js.map"),
		mediumUp: true,
		unless:   func(c claim) bool { return sourceMapSecretValueRe.MatchString(c.rawProof) },
		reason:   "❌ REJECTED: A publicly served JavaScript source map is discovery material, not a medium+ vulnerability by itself. Routes, source filenames, comments, and client code are not secret values. Only report the distinct secret-exposure issue if the map contains an actual credential/private key/token value and include that value in the proof; otherwise keep the map in notes.",
		judges:   []string{"info_disclosure"},
	},
	// Generic "information found in JavaScript source" without real impact.
	// Rejected only if the proof is "view source" style, not actual secret
	// leakage.
	{
		claims: func(c claim) bool {
			return c.says("javascript", "js source", "source code") &&
				c.says("information disclosure", "sensitive information", "exposed in")
		},
		mediumUp: true,
		unless:   proves("password", "private key", "aws_secret", "database_url"),
		reason:   "❌ REJECTED: Finding configuration in client-side JavaScript is expected behavior — frontend apps MUST include API endpoints, service URLs, and public keys to function. This is only a vulnerability if ACTUAL SECRETS (passwords, private keys, database credentials) are exposed. Sentry DSNs, API base URLs, and app versions are NOT secrets.",
		judges:   []string{"info_disclosure"},
	},
	// XSS reported on reflection alone (no proof of execution). Reflection ≠
	// XSS. The most common XSS false positive is a payload that is merely echoed
	// back — while HTML-encoded, returned with a non-HTML content type, sitting
	// in a non-executing context, or blocked by CSP. Require evidence the script
	// actually RAN (or an out-of-band callback for blind/stored XSS).
	//
	// Encoded reflection in the proof = output encoding is working = NOT XSS.
	{
		claims: func(c claim) bool {
			return claimsXSS(c) && anyContains(c.proof, "&lt;script", "&lt;svg", "&lt;img", "&gt;", "&#x3c;", "&#60;")
		},
		mediumUp: true,
		unless:   provesExecution,
		reason:   "❌ REJECTED: The payload appears HTML-ENCODED in your proof (e.g. &lt;script&gt;), which means output encoding is working and the script does NOT execute. Encoded reflection is NOT XSS. Re-test the output context and only report if the payload is reflected RAW and actually executes.",
		judges:   []string{"xss"},
	},
	// Proof that is only the reflected payload is the classic false positive.
	{
		claims: func(c claim) bool {
			return claimsXSS(c) && anyContains(c.proof, "<script", "onerror=", "onload=", "<svg", "<img")
		},
		mediumUp: true,
		unless:   provesExecution,
		reason:   "❌ REJECTED: XSS proof shows REFLECTION only, not EXECUTION. A payload echoed in the response is not enough — it may land in a non-HTML content type, in a non-executing context, or behind a CSP, or be self-XSS only. Confirm the script actually runs (browser_action execute_js showing alert(document.domain), a screenshot of the dialog, or an out-of-band callback for blind/stored XSS), then re-report. If you cannot prove execution, report as 'info'.",
		judges:   []string{"xss"},
	},
	// S3/CloudFront subdomain takeover claimed without a claimable origin. The
	// classic false positive: a subdomain CNAMEs to a CloudFront distribution,
	// the global S3 namespace lookup (<name>.s3.amazonaws.com) returns
	// NoSuchBucket, and the agent concludes "takeover" — but the CloudFront
	// origin bucket actually EXISTS (the distribution returns NoSuchKey, not
	// NoSuchBucket). NoSuchKey anywhere in the evidence means no object at that
	// key, not a claimable bucket. Common for MTA-STS endpoints.
	{
		claims:   func(c claim) bool { return claimsTakeover(c) && strings.Contains(c.everything(), "nosuchkey") },
		mediumUp: true,
		reason:   "❌ REJECTED: The evidence contains a 'NoSuchKey' response, which means the S3 origin bucket EXISTS (it just has no object at that path). NoSuchKey is NOT NoSuchBucket — the bucket is not claimable, so this is not a subdomain takeover. This is the normal response for a CloudFront-fronted S3 origin and for MTA-STS endpoints. Mark as info / false positive.",
	},
	// CloudFront-fronted S3: a NoSuchBucket on the global S3 namespace does NOT
	// prove the CloudFront origin is claimable (origins are account-bound, often
	// via OAC/OAI). Require evidence that the resource was actually claimed and
	// content served.
	{
		claims:   func(c claim) bool { return claimsTakeover(c) && strings.Contains(c.everything(), "cloudfront") },
		mediumUp: true,
		unless: proves("claimed", "canary", "took over", "taken over", "served my",
			"poc page served", "my content is served", "content is now served",
			"created the bucket and", "registered the", "now serving"),
		reason: "❌ REJECTED: A CloudFront-fronted S3 origin cannot be taken over by creating the bucket name in your own AWS account — CloudFront origins are bound to a specific bucket/account. A 'NoSuchBucket' on the global S3 namespace (<name>.s3.amazonaws.com) is NOT the same as the CloudFront origin being claimable. Fetch the CloudFront distribution directly: if it returns NoSuchKey the origin exists and is safe. Only report if you actually claim the resource and serve a benign canary over the real subdomain. Otherwise mark as info.",
	},
	// Time-based SQLi "confirmed" by a single delayed response. A lone slow
	// request is the most common SQLi false positive — network jitter,
	// rate-limiting, or the payload never executing all look identical. Require
	// either hard confirmation (data extraction / DB error) or a DIFFERENTIAL
	// timing comparison (baseline / SLEEP(0) vs SLEEP(N)).
	{
		claims:   claimsTimedSQLi,
		mediumUp: true,
		unless:   func(c claim) bool { return provesSQLiOutcome(c) || comparesTimings(c.proof) },
		reason:   "❌ REJECTED: Time-based SQLi proven by a single delayed response is a false positive risk — network jitter and rate-limiting produce the same delay. Provide a DIFFERENTIAL, repeated timing comparison (baseline / SLEEP(0) vs SLEEP(5) vs SLEEP(10), each run 2–3 times, delay scaling with the sleep value), OR confirm via data extraction (sqlmap --dump) or a database error string. Otherwise mark as info.",
		judges:   []string{"sqli"},
	},
	// "HTTP method enforcement bypass" / broken access control inferred purely
	// from status codes. A 200 on POST/PUT/PATCH/DELETE/OPTIONS/HEAD —
	// especially with an empty body — is NOT proof of access. It is almost
	// always a CORS preflight or catch-all handler that does nothing: no state
	// changes, no data returned. OPTIONS/HEAD returning 200 is normal,
	// RFC-correct behavior.
	{
		claims:   claimsMethodBypass,
		mediumUp: true,
		// Real impact = a state change happened or protected data was returned.
		unless: proves("another user", "other user", "user a's", "user b received", "as user b",
			"was deleted", "was modified", "was created", "was updated", "record changed",
			"session created", "session was created", "token issued", "token was generated",
			"balance", "response body contained", "json body", "returned sensitive",
			"leaked", "disclosed", "extracted", "modified the", "deleted the", "created a new"),
		reason: "❌ REJECTED: A 200 status on POST/PUT/PATCH/DELETE/OPTIONS/HEAD is NOT proof of broken access control. An empty 200 (common for CORS preflight and catch-all handlers) means the request did nothing — no state changed and no data was returned, and OPTIONS/HEAD returning 200 is normal. To report this, demonstrate an ACTUAL state change (data created/modified/deleted) or sensitive data returned by the non-GET method — compare the response body and side effects against an authenticated request. Otherwise mark as info.",
	},
	// "SSRF" that is actually client-side. SSRF (CWE-918) requires the SERVER to
	// make the attacker-controlled request. If the request originates in the
	// victim's browser (client-side JS reading URL params, fetch from a bundle),
	// it is NOT SSRF — and a "token" the attacker supplies in the crafted URL
	// cannot be "stolen" (they already have it; the PoC is circular). Reject
	// unless there's server-side out-of-band / internal-resource evidence.
	{
		claims: func(c claim) bool {
			return c.says("ssrf", "server-side request forgery", "server side request forgery", "cwe-918") &&
				anyContains(c.everything(), "client-side", "client side", "browser", "window.location", "document.location",
					"urlsearchparams", "bundle.js", "javascript bundle", "in the user's browser",
					"victim's browser", "frontend javascript", "runs in the browser", "executed in the browser")
		},
		mediumUp: true,
		unless: proves("callback received", "dns query", "interact.sh", "interactsh", "oast",
			"burp collaborator", "collaborator", "169.254.169.254", "/latest/meta-data", "metadata.google",
			"out-of-band", "pingback", "server made", "server-side request", "connected to the internal",
			"internal-only", "retrieved by the target", "127.0.0.1", "localhost", "10.0.0", "192.168",
			"internal host", "internal service", "internal ip", "ssrf confirmed", "fetched http",
			"webhook.site", "requestbin", "canarytoken", "burpcollaborator"),
		reason: "❌ REJECTED: This is described as CLIENT-SIDE (browser JS reading URL params / fetch from a bundle), which is NOT SSRF. SSRF (CWE-918) requires the TARGET'S SERVER to make the attacker-controlled request — prove it with a server-side out-of-band callback (interact.sh/collaborator) or an internal-only resource retrieved BY THE TARGET (e.g. 169.254.169.254). Also note: a 'token' the attacker places in the crafted URL is attacker-supplied and cannot be 'stolen' — that PoC is circular. If a URL/redirect can be controlled client-side, classify it correctly (open redirect / client-side issue), not SSRF, and only if a real victim secret is exposed.",
		judges: []string{"ssrf"},
	},
	// OpenAPI/Swagger spec or API documentation exposure reported as information
	// disclosure. A publicly served API spec is by-design — major APIs publish
	// it to generate SDKs/Postman collections, and the same file is usually
	// served on production and linked from public docs. Exposed FIELD/PARAMETER
	// NAMES (api_key, webhook_secret) are schema labels, NOT secret values.
	{
		claims:   claimsAPIDocsExposure,
		mediumUp: true,
		// A real leak = actual secret VALUES embedded in the spec, not field names.
		unless: proves("sk_live", "sk_test", "bearer ey", "aws_secret", "akia",
			"-----begin", "secret value:", "token value:", "actual key", "ghp_", "xoxb-",
			"password:", "leaked credential", "hardcoded secret"),
		reason: "❌ REJECTED: A publicly served OpenAPI/Swagger spec or API documentation is by-design, not information disclosure (CWE-200). Major APIs publish their spec to generate SDKs and Postman collections, the same file is typically served on production, and it is often linked from public docs. Exposed FIELD/PARAMETER names (e.g. api_key, webhook_secret) are schema labels, NOT secret values — knowing a field is named 'api_key' does not leak anyone's key. Only report if actual secret VALUES are embedded in the spec, or it exposes genuinely internal/undocumented endpoints that themselves leak data without auth.",
		judges: []string{"info_disclosure"},
	},
}

// countContains returns how many of subs are in s.
func countContains(s string, subs ...string) int {
	n := 0
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

// claimsStateCSRF is specifically about the OAuth `state` parameter, so it
// REQUIRES an OAuth/authorization context. A plain CSRF on a state-CHANGING
// action is the ordinary way to describe any CSRF — and is exactly what
// verify_csrf's own proof summary says ("accepted a state-changing POST …") —
// so "csrf" + the word "state" alone must NOT trip this rule, or a genuine,
// deterministically confirmed CSRF would be dropped before it is ever reported.
func claimsStateCSRF(c claim) bool {
	return c.says("state parameter", "missing state validation", "state validation") ||
		c.says("state") &&
			c.says("oauth", "openid", "/authorize", "authorize endpoint", "authorization server", "/oauth2/", "single sign-on", "sso") &&
			c.says("csrf", "cross-site request forgery", "login forgery", "forced login")
}

func claimsHostBypass(c claim) bool {
	return c.says("host header") && c.says("bypass") ||
		c.says("deployment protection") ||
		c.says("vercel") && c.says("bypass", "protection") ||
		c.says("staging", "password protection", "password-protected") && c.says("bypass") ||
		c.says("401") && c.says("200") && c.says("host") && c.bug == ""
}

func claimsXSS(c claim) bool {
	return c.says("xss", "cross-site script", "cross site script")
}

// provesExecution reports evidence that an XSS payload actually executed or
// fired out-of-band.
var provesExecution = proves("execute_js", "executed", "alert fired", "alert(document", "document.domain",
	"document.cookie", "popup", "dialog box", "screenshot", "rendered as html",
	"callback", "xss hunter", "xsshunter", "interact.sh", "interactsh", "oast",
	"collaborator", "dns query", "out-of-band", "out of band", "fired in", "fires in",
	"popped", "script ran", "js ran", "javascript ran", "confirmed execution",
	"executed in the browser", "stole the cookie", "cookie was stolen", "cookie exfiltrated",
	"session hijack", "ran in the victim",
	// Tokens emitted ONLY by the browser XSS verifier (verify_xss /
	// finalizeXSSVerdict) on a real nonce match — i.e. concrete
	// browser-confirmed execution. Without these, the verifier's own
	// confirmation string ("Browser-confirmed XSS: a dialog:alert dialog
	// carrying the nonce … fired while loading …") matched none of the
	// phrases above and, because the pasted payload contains <script>/
	// onerror=, was wrongly dropped here as reflection-only. A spoofed
	// token still faces the independent verifier (Gate 4.5) downstream.
	"browser-confirmed xss", "carrying the nonce", "fired while loading",
	"dialog:alert", "dialog:confirm", "dialog:prompt", "dialog:beforeunload",
	"console:", "dom:marker")

// claimsTakeover reports a subdomain takeover that involves S3.
func claimsTakeover(c claim) bool {
	return (c.says("subdomain takeover", "dangling") || c.says("takeover") && c.says("subdomain", "cname")) &&
		anyContains(c.everything(), "s3", "cloudfront", "nosuchbucket", "nosuchkey")
}

// claimsTimedSQLi reports a SQL injection whose proof is about a delay.
func claimsTimedSQLi(c claim) bool {
	if claimsSQLi(c.title, c.cwe) {
		return sqlDelayRe.MatchString(c.proof) ||
			anyContains(c.proof, "sleep(", "sleep%28", "time-based", "time based",
				"response time", "delay of", "took ", "seconds")
	}
	// The words above are about a delay only when the report claims SQL
	// injection. Reports of other bugs name SQL injection as well, and "the token
	// expired 131 seconds ago" is not a slow answer.
	return (c.says("sql injection", "sql-injection", "blind sql") || standaloneSQLiRe.MatchString(c.text)) &&
		sqlDelayRe.MatchString(c.proof)
}

// provesSQLiOutcome reports hard confirmation: the bug produced data or a DB
// error, not just a delay.
func provesSQLiOutcome(c claim) bool {
	return LooksLikeSQLError(c.proof) || anyContains(c.proof, "union select", "information_schema", "@@version", "dumped",
		"extracted", "sqlmap", "sqlstate", "sql syntax", "syntax error",
		"you have an error in your sql", "ora-0", "group_concat", "current_user", "database()")
}

// comparesTimings reports a real differential test, one that compares MULTIPLE
// timings. A single-shot SLEEP(N) is not one: there must be >=2 distinct sleep
// magnitudes (e.g. SLEEP(0) vs SLEEP(5) vs SLEEP(10)) OR an explicit
// baseline/control/repeat phrase.
func comparesTimings(proof string) bool {
	magnitudes := map[string]bool{}
	// WAITFOR DELAY '0:0:5' is read as its seconds; read as a sleep it would
	// give 0 for every value.
	for _, m := range waitforDelayRe.FindAllStringSubmatch(proof, -1) {
		h, _ := strconv.Atoi(m[1])
		mi, _ := strconv.Atoi(m[2])
		s, _ := strconv.Atoi(m[3])
		magnitudes[strconv.Itoa(h*3600+mi*60+s)] = true
	}
	for _, m := range sleepMagnitudeRe.FindAllStringSubmatch(waitforDelayRe.ReplaceAllString(proof, " "), -1) {
		magnitudes[m[1]] = true
	}
	return len(magnitudes) >= 2 || anyContains(proof, "baseline", "differential", "vs sleep", "without payload",
		"control request", "control vs", "repeated", "averaged", "scales with",
		"scaled with", "consistent delay", "each run", "multiple trials", "proportional")
}

func claimsMethodBypass(c claim) bool {
	all := c.everything()
	return c.says("method") && c.says("bypass", "enforcement") ||
		c.says("access control") && countContains(all, " post ", " put ", " patch ", " delete ", "options", "head request", "non-get") >= 2 ||
		c.says("broken access control") && strings.Contains(all, "200")
}

// claimsAPIDocsExposure matches on the title only, because the finding's CLASS
// lives there. A passing mention of the spec inside the DESCRIPTION of an
// exploitation finding — e.g. an RCE or SQLi whose write-up notes "the parameter
// is documented in the OpenAPI spec" — must not be reclassified as a by-design
// spec exposure and silently dropped. As a second guard, it never matches an
// active-exploitation class even when the title itself names the spec.
//
// Acronyms that also occur inside ordinary words (rce, sqli, lfi, rfi, ssti) are
// matched as whole words by exploitationAcronymRe: as plain substrings they fire
// inside "resources", "source", "force", "SQLite", "surfing" and would exempt a
// plain spec exposure. "xss", "xxe" and "ssrf" never occur inside English words,
// so they stay substrings here and keep matching "storedxss", "xssi", "xsses".
func claimsAPIDocsExposure(c claim) bool {
	return anyContains(c.title, "openapi", "swagger", "api documentation", "api specification",
		"api spec", "redoc", "api-docs", "wadl") &&
		!exploitationAcronymRe.MatchString(c.title) &&
		!anyContains(c.title, "xss", "xxe", "ssrf",
			"remote code execution", "code execution", "command execution",
			"command injection", "os command", "sql injection", "xml external entity",
			"server-side request forgery", "server side request forgery",
			"template injection", "deserial", "path traversal", "directory traversal",
			"file inclusion", "cross-site scripting", "cross site scripting",
			"injection", "authentication bypass", "auth bypass")
}

// sleepMagnitudeRe extracts the numeric argument of SLEEP/pg_sleep/WAITFOR-style
// delays from timing-SQLi proof, so we can tell a single-shot test (one
// magnitude) from a real differential test (two or more distinct magnitudes).
var sleepMagnitudeRe = regexp.MustCompile(`(?:sleep|pg_sleep|delay)\s*(?:%28|[('"\[:\s])\s*0*(\d+)`)

// waitforDelayRe reads the hours, minutes and seconds of a SQL Server
// WAITFOR DELAY 'h:m:s', also URL-encoded.
var waitforDelayRe = regexp.MustCompile(`waitfor(?:\s|%20|\+)+delay(?:\s|%20|\+)*(?:'|"|%27|%22)?\s*(\d{1,6}):(\d{1,6}):(\d{1,6})`)

// exploitationAcronymRe matches the short exploitation-class acronyms that also
// occur inside ordinary English words, in lowercased text: "rce" in "resources"/
// "source"/"force", "sqli" in "sqlite", "lfi" in "golfing", "rfi" in "surfing",
// "ssti" in "classtime". Only letters count as part of a word, so digit-joined
// pentest shorthand still matches ("lfi2rce", "ssti2rce", "rce1"), and an
// optional plural "s" is allowed ("rces").
var exploitationAcronymRe = regexp.MustCompile(`(?:^|[^a-z])(?:rce|sqli|lfi|rfi|ssti)s?(?:$|[^a-z])`)

var sourceMapSecretValueRe = regexp.MustCompile(`(?i)(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?:ghp|github_pat|xox[baprs]|sk_live)_[A-Za-z0-9_-]{12,}|(?:password|passwd|client_secret|api[_-]?key|secret[_-]?key|database_url)\s*[:=]\s*["'][^"'\r\n]{12,}["'])`)

// sqlDelayRe matches SQL's own ways to wait, also URL-encoded as in
// id=1%20AND%20SLEEP%285%29. A script that waits, as in time.sleep(90), is not
// one of them; Oracle's dbms_lock.sleep is.
var sqlDelayRe = regexp.MustCompile(`(?:^|[^.\w]|%[0-9a-f]{2})sleep\s*(?:\(|%28)|dbms_(?:lock|session)\.sleep|pg_sleep|waitfor(?:\s|%20|\+)+delay|\bbenchmark\s*(?:\(|%28)`)

// claimsSQLi reports whether a report claims SQL injection itself, by its title
// or its CWE. A report of another bug that only mentions the SQL injection next
// to it does not, CWE or not, and neither does one about data kept in SQLite.
func claimsSQLi(title, cwe string) bool {
	lowerTitle := strings.ToLower(title)
	return anyContains(lowerTitle, "sql injection", "sql-injection", "sql inject", "blind sql") ||
		standaloneSQLiRe.MatchString(lowerTitle) || hasCWE(cwe, "89")
}
