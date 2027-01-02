package reporting

import "slices"

// severityRank maps severity strings to numeric levels for comparison.
var severityRank = map[string]int{
	"none": 0, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}

// severityFromCVSS returns the HackerOne-standard severity label for a CVSS 3.1 score.
// Critical: 9.0-10.0, High: 7.0-8.9, Medium: 4.0-6.9, Low: 0.1-3.9, None/Info: 0.0
func severityFromCVSS(cvss float64) string {
	switch {
	case cvss >= 9.0:
		return "critical"
	case cvss >= 7.0:
		return "high"
	case cvss >= 4.0:
		return "medium"
	case cvss > 0:
		return "low"
	default:
		return "info"
	}
}

// severityCap limits the severity of one kind of finding.
type severityCap struct {
	claims condition // the report is of this kind
	max    string
	unless condition // evidence that allows a higher severity; nil when none can
	proven string    // the cap with that evidence; empty for none
	reason string

	// judges names the classes this cap also holds for when the report proves
	// one of them (see provenBug): it is about that class, or about something
	// the same proof shows. For other proven bugs the words are a side remark.
	judges []string
}

// capSeverity enforces maximum severity caps based on vulnerability type.
// Returns the (possibly capped) severity and a reason if it was changed.
func capSeverity(c claim) (string, string) {
	severity, rank := c.severity, severityRank[c.severity]
	if rank <= severityRank["low"] {
		return severity, "" // info/low/unknown — no need to cap further
	}
	for _, limit := range severityCaps {
		if c.bug != "" && !slices.Contains(limit.judges, c.bug) {
			continue
		}
		if rank > severityRank[limit.max] && limit.claims(c) && (limit.unless == nil || !limit.unless(c)) {
			return limit.max, limit.reason
		}
	}

	// If the keyword-based caps above didn't fire (e.g., the LLM titled the
	// finding "Contact Injection" instead of "Stored XSS"), apply caps based on
	// the canonical vuln type extracted from title + description. This ensures
	// consistent classification regardless of LLM title framing.
	vulnType := c.bug
	if vulnType == "" {
		vulnType = extractVulnType(c.title, c.text)
	}
	if vulnType == "xss" && c.says("stored", "persistent", "stores", "persist", "permanent", "saved in") {
		vulnType = "stored_xss"
	}
	limit, ok := severityCapsByType[vulnType]
	if !ok {
		return severity, ""
	}
	highest := limit.max
	if limit.unless != nil && limit.unless(c) {
		highest = limit.proven
	}
	if highest != "" && rank > severityRank[highest] {
		return highest, limit.reason
	}
	return severity, "" // no cap needed
}

// severityCaps follow the HackerOne standard. They are checked in order, the
// lowest caps first.
//
// They match a word anywhere in the report, so they also meet reports that only
// mention a kind of finding in passing. A report that proves another bug is left
// alone (see judges). The words in their exceptions are broad for the others; a
// report that is of the kind still has to pass severityCapsByType.
var severityCaps = []severityCap{
	// ── Informational only ──
	{
		claims: says("missing header", "security header", "x-frame-options missing", "csp missing",
			"hsts missing", "x-content-type missing", "referrer-policy missing",
			"permissions-policy missing", "x-xss-protection missing"),
		max:    "info",
		reason: "Missing security headers are informational — not directly exploitable",
	},
	{
		claims: says("version disclosure", "server version", "software version", "banner grabbing",
			"x-powered-by", "server header disclosure", "technology detected"),
		max:    "info",
		reason: "Version/technology disclosure is informational unless tied to a specific exploited CVE",
	},
	{
		claims: says("directory listing", "directory index", "index of /"),
		max:    "info",
		reason: "Directory listing is informational unless sensitive files are exposed and accessed",
	},
	{
		claims: says("self-xss", "self xss"),
		max:    "info",
		reason: "Self-XSS only affects the user's own session — not exploitable against others",
		judges: []string{"xss"},
	},
	{
		claims: says("debug mode", "debug enabled", "stack trace exposed", "verbose error"),
		max:    "info",
		reason: "Debug/error disclosure is informational unless it leaks credentials or enables further exploitation",
	},
	{
		claims: says("robots.txt", "sitemap.xml", "crossdomain.xml"),
		max:    "info",
		reason: "Configuration file disclosure is informational",
	},
	{
		claims: says("ssl weak", "tls weak", "weak cipher", "tls 1.0", "tls 1.1", "ssl certificate"),
		max:    "info",
		reason: "SSL/TLS configuration issues are informational — not directly exploitable in practice",
	},
	{
		claims: says("email disclosure", "email address found", "email harvesting"),
		max:    "info",
		reason: "Email disclosure is informational",
		judges: append([]string{"info_disclosure"}, accessClasses...),
	},
	{
		claims: says("dns zone transfer", "zone transfer"),
		max:    "info",
		reason: "DNS zone transfer is informational in most contexts",
	},
	{
		claims: says("writekey", "write_key", "write key", "analytics key", "segment key", "analytics api key"),
		max:    "info",
		reason: "Analytics writeKeys are public client-side tokens — not a security vulnerability",
		judges: []string{"info_disclosure"},
	},
	{
		claims: says("sentry dsn", "ingest.sentry.io", "sentry.io/api"),
		max:    "info",
		reason: "Sentry DSN is a public client-side key — not a vulnerability",
		judges: []string{"info_disclosure"},
	},
	{
		claims: says("public_env", "next_public_", "react_app_", "window.__singletons"),
		max:    "info",
		reason: "Client-side environment variables (PUBLIC_ENV, NEXT_PUBLIC_*) are public by design",
		judges: []string{"info_disclosure"},
	},

	// ── Low at most ──
	{
		claims: says("cors", "cross-origin resource sharing", "access-control-allow-origin"),
		max:    "low",
		unless: anyOf(proves("cookie", "token", "steal", "exfiltrate", "xmlhttprequest", "fetch(", "document.cookie"), provesCORSImpact),
		reason: "CORS alone is low severity (CVSS 2.0-3.9) — needs proven cookie/token theft for higher",
	},
	{
		claims: says("clickjacking", "click jacking", "ui redressing"),
		max:    "low",
		reason: "Clickjacking is low severity (CVSS 2.0-3.9) per HackerOne — limited real-world impact",
	},
	{
		claims: says("cookie without httponly", "cookie missing httponly", "cookie flag", "cookie attribute", "missing secure flag"),
		max:    "low",
		reason: "Missing cookie flags alone are low severity (CVSS 2.0-3.9)",
	},
	{
		claims: says("path disclosure", "full path", "internal path"),
		max:    "low",
		reason: "Internal path disclosure is low severity (CVSS 2.0-3.9)",
	},
	{
		claims: says("open redirect", "url redirect", "unvalidated redirect"),
		max:    "low",
		unless: anyOf(provesOrSays("oauth", "token", "ssrf", "chain", "steal", "authorization_code", "code="), provesRedirectImpact),
		reason: "Open redirect is low severity (CVSS 2.0-3.9) per HackerOne — needs OAuth/token chain for higher",
	},
	{
		claims: says("crlf injection", "http response splitting"),
		max:    "low",
		unless: anyOf(provesOrSays("cache poison", "xss", "session fixation", "header injection"), provesCRLFImpact),
		reason: "CRLF injection is low severity (CVSS 2.0-3.9) per HackerOne — needs cache poisoning or XSS chain for higher",
	},
	{
		claims: says("host header injection", "host header"),
		max:    "low",
		unless: proves("cache poison", "password reset", "email", "inject", "redirect"),
		reason: "Host header injection is low severity (CVSS 2.0-3.9) per HackerOne — needs password reset poisoning or cache poisoning chain for higher",
	},
	{
		claims: says("rate limit", "rate-limit", "no rate limit", "brute force", "brute-force",
			"account lockout", "missing rate limit", "unlimited requests", "no lockout"),
		max:    "low",
		unless: func(c claim) bool { return isSensitiveEndpointContext(c.text, c.proof) },
		reason: "Missing rate limiting is low severity (CVSS 2.0-3.9) on non-sensitive endpoints — on login/password-reset/OTP/2FA endpoints it can be higher",
	},

	// ── Medium at most ──
	{
		claims: says("reflected xss"),
		max:    "medium",
		unless: anyOf(proves("account takeover", "session hijack", "cookie stolen", "admin access", "document.cookie"), provesXSSImpact),
		reason: "Reflected XSS is medium (CVSS 4.0-6.9) per HackerOne — needs proven session hijack for high",
		judges: []string{"xss"},
	},
	{
		claims: says("dom xss", "dom-based xss"),
		max:    "medium",
		unless: anyOf(proves("account takeover", "session hijack", "cookie stolen", "admin access"), provesXSSImpact),
		reason: "DOM XSS is medium (CVSS 4.0-6.9) per HackerOne — needs proven session hijack for high",
		judges: []string{"xss"},
	},
	{
		claims: says("csrf", "cross-site request forgery"),
		max:    "medium",
		unless: anyOf(provesOrSays("password", "admin", "delete account", "transfer", "payment", "email change", "role change"), provesCSRFImpact),
		reason: "CSRF is medium (CVSS 4.0-6.9) per HackerOne — needs critical action impact (password change, payment) for high",
		judges: []string{"csrf"},
	},
	{
		claims: says("information disclosure", "info disclosure", "sensitive data exposure"),
		max:    "medium",
		unless: anyOf(proves("password", "credential", "api key", "secret", "token", "pii", "ssn", "credit card"), provesDisclosureImpact),
		reason: "Information disclosure is medium (CVSS 4.0-6.9) per HackerOne — needs PII/credential exposure for high",
		judges: []string{"info_disclosure"},
	},

	// ── High at most ──
	{
		claims: says("stored xss", "persistent xss"),
		max:    "high",
		unless: anyOf(proves("admin", "rce", "mass", "worm", "all users", "account takeover"), provesStoredXSSImpact),
		reason: "Stored XSS is high (CVSS 7.0-8.9) per HackerOne — needs admin access/mass ATO/RCE chain for critical",
		judges: []string{"xss"},
	},
	{
		claims: says("ssrf", "server-side request forgery", "server side request forgery"),
		max:    "high",
		unless: anyOf(proves("aws", "metadata", "169.254", "cloud", "credentials", "rce", "internal network", "full access"), provesSSRFImpact),
		reason: "SSRF is high (CVSS 7.0-8.9) per HackerOne — needs cloud metadata/credential exposure or RCE for critical",
		judges: []string{"ssrf"},
	},
	{
		claims: says("idor", "insecure direct object"),
		max:    "high",
		unless: anyOf(proves("all users", "mass", "database dump", "admin access", "full", "account takeover"), provesIDORImpact),
		reason: "IDOR is high (CVSS 7.0-8.9) per HackerOne — needs mass data dump or admin access for critical",
		judges: []string{"idor", accountControl},
	},
	{
		claims: says("file inclusion", "lfi", "local file inclusion", "path traversal", "directory traversal"),
		max:    "high",
		unless: anyOf(proves("rce", "remote code", "shell", "/etc/shadow", "proc/self", "command execution"), provesLFIImpact),
		reason: "File inclusion is high (CVSS 7.0-8.9) per HackerOne — needs RCE or shadow file access for critical",
		judges: []string{"lfi"},
	},
	{
		claims: says("authentication bypass", "auth bypass", "login bypass"),
		max:    "high",
		unless: anyOf(proves("admin", "root", "superuser", "full access", "all accounts"), provesAuthBypassImpact),
		reason: "Auth bypass is high (CVSS 7.0-8.9) per HackerOne — needs admin/root access for critical",
		judges: []string{"auth_bypass", accountControl},
	},
}

// severityCapsByType are the caps per canonical vulnerability type (see
// extractVulnType).
var severityCapsByType = map[string]severityCap{
	"stored_xss": {max: "high", unless: provesStoredXSSImpact,
		reason: "Stored XSS is high (CVSS 7.0-8.9) per HackerOne — needs admin access/mass ATO/RCE chain for critical"},
	"xss": {max: "medium", unless: provesXSSImpact, proven: "high",
		reason: "Reflected/DOM XSS is medium (CVSS 4.0-6.9) per HackerOne — needs session hijack proof for high"},
	"csrf": {max: "medium", unless: provesCSRFImpact, proven: "high",
		reason: "CSRF is medium (CVSS 4.0-6.9) per HackerOne — needs critical state change for high"},
	"info_disclosure": {max: "medium", unless: provesDisclosureImpact, proven: "high",
		reason: "Information disclosure is medium (CVSS 4.0-6.9) per HackerOne — needs PII/credential exposure for high"},
	"ssrf": {max: "high", unless: provesSSRFImpact,
		reason: "SSRF is high (CVSS 7.0-8.9) per HackerOne — needs cloud metadata/RCE for critical"},
	"idor": {max: "high", unless: provesIDORImpact,
		reason: "IDOR is high (CVSS 7.0-8.9) per HackerOne — needs mass data dump for critical"},
	"lfi": {max: "high", unless: provesLFIImpact,
		reason: "File inclusion is high (CVSS 7.0-8.9) per HackerOne — needs RCE for critical"},
	"auth_bypass": {max: "high", unless: provesAuthBypassImpact,
		reason: "Auth bypass is high (CVSS 7.0-8.9) per HackerOne — needs admin/root access for critical"},
	"cors": {max: "low", unless: provesCORSImpact, proven: "high",
		reason: "CORS alone is low severity (CVSS 2.0-3.9) — needs proven cookie/token theft for higher"},
	"open_redirect": {max: "low", unless: provesRedirectImpact, proven: "high",
		reason: "Open redirect is low severity (CVSS 2.0-3.9) per HackerOne — needs OAuth/token chain for higher"},
	"clickjacking": {max: "low", reason: "Clickjacking is low severity (CVSS 2.0-3.9) per HackerOne"},
	"crlf": {max: "low", unless: provesCRLFImpact, proven: "high",
		reason: "CRLF injection is low severity (CVSS 2.0-3.9) per HackerOne — needs cache poisoning or XSS chain for higher"},
	"missing_header":     {max: "info", reason: "Missing headers/version disclosure are informational"},
	"version_disclosure": {max: "info", reason: "Missing headers/version disclosure are informational"},
}
