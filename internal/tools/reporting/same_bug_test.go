package reporting

import (
	"strings"
	"testing"
)

// findDuplicateVulnerability checks one report, given by its parts, against
// the stored findings.
func findDuplicateVulnerability(existing []Vulnerability, title, description, cve, cwe, target, endpoint string) (Vulnerability, string, bool) {
	return findDuplicateFinding(existing, Vulnerability{
		Title: title, Description: description, CVE: cve, CWE: cwe, Target: target, Endpoint: endpoint,
	}, false)
}

const sameBugTarget = "https://app.example.com"

var (
	pathSQLi = Vulnerability{
		ID: "XALG-1", Title: "SQL injection in /user/{user} path parameter", CWE: "CWE-89",
		Description: "UNION SELECT returns every account.", Target: sameBugTarget, Endpoint: "/user/{user}", Method: "GET",
	}
	headerSQLi = Vulnerability{
		ID: "XALG-1", Title: "SQL injection in the X-Auth-Token header", CWE: "CWE-89",
		Description: "The token lookup is concatenated into SQL.", Target: sameBugTarget, Endpoint: "/user", Method: "POST",
	}
)

func TestDifferentBugsAtOneAddressAreAllKept(t *testing.T) {
	cases := map[string]struct {
		existing, incoming Vulnerability
	}{
		"tokens never expire, SQL injection only mentioned": {pathSQLi, Vulnerability{
			Title: "Session tokens never expire", CWE: "CWE-613", Endpoint: "/user/{user}", Method: "GET",
			Description: "An expired token still works. Together with the SQL injection on the login this gives lasting access.",
		}},
		"predictable tokens, SQL injection only mentioned": {
			Vulnerability{Title: "SQL-injection authentication bypass on login", CWE: "CWE-89", Target: sameBugTarget, Endpoint: "/tokens"},
			Vulnerability{
				Title: "Predictable session tokens allow auth bypass", CWE: "CWE-330", Endpoint: "/tokens",
				Description: "The token is a hash of its expiry. The SQL injection found earlier shows the stored values.",
			},
		},
		"slow regex, SQL injection only mentioned": {
			Vulnerability{Title: "SQL injection in name", CWE: "CWE-89", Target: sameBugTarget, Endpoint: "/widget"},
			Vulnerability{
				Title: "Catastrophic backtracking in the name check", CWE: "CWE-1333", Endpoint: "/widget",
				Description: "Not related to the SQL injection on the same route.",
			},
		},
		"class unknown, SQL injection only mentioned": {pathSQLi, Vulnerability{
			Title: "No limit on password guesses", CWE: "CWE-307", Endpoint: "/user/{user}",
			Description: "Faster than the SQL injection for a single account.",
		}},
		"header instead of path": {pathSQLi, Vulnerability{
			Title: "SQL injection via X-Auth-Token header on GET /user/{user}", CWE: "CWE-89", Endpoint: "/user/{user}", Method: "GET",
		}},
		"field instead of header": {headerSQLi, Vulnerability{
			Title: "Blind SQL injection in the username parameter", CWE: "CWE-89", Endpoint: "/user", Method: "POST",
		}},
		"another parameter": {
			Vulnerability{Title: "SQL Injection in POST /tokens username parameter — bypass", CWE: "CWE-89", Target: sameBugTarget, Endpoint: "/tokens", Method: "POST"},
			Vulnerability{Title: "SQL Injection in POST /tokens password parameter — table dump", CWE: "CWE-89", Endpoint: "/tokens", Method: "POST"},
		},
		"another parameter, both kinds in brackets": {
			Vulnerability{Title: "XSS in q (query parameter)", CWE: "CWE-79", Target: sameBugTarget, Endpoint: "/search", Method: "GET"},
			Vulnerability{Title: "XSS in id (query parameter)", CWE: "CWE-79", Endpoint: "/search", Method: "GET"},
		},
		"another parameter whose name is a kind word": {
			Vulnerability{Title: "SQL injection in the `id` parameter", CWE: "CWE-89", Target: sameBugTarget, Endpoint: "/search", Method: "GET"},
			Vulnerability{Title: "SQL injection in the `query` parameter", CWE: "CWE-89", Endpoint: "/search", Method: "GET"},
		},
		"another parameter whose name is a common word": {
			Vulnerability{Title: "SQL injection in the `id` parameter", CWE: "CWE-89", Target: sameBugTarget, Endpoint: "/search", Method: "GET"},
			Vulnerability{Title: "SQL injection in the `extra` parameter", CWE: "CWE-89", Endpoint: "/search", Method: "GET"},
		},
		"another header": {headerSQLi, Vulnerability{
			Title: "SQL injection in the User-Agent header", CWE: "CWE-89", Endpoint: "/user", Method: "POST",
		}},
		"delete instead of read": {
			Vulnerability{Title: "IDOR on orders", CWE: "CWE-639", Target: sameBugTarget, Endpoint: "GET /orders/{id}"},
			Vulnerability{Title: "IDOR deletes other people's orders", CWE: "CWE-639", Endpoint: "DELETE /orders/{id}"},
		},
		"one title for a read and a delete": {
			Vulnerability{Title: "IDOR on order endpoint", CWE: "CWE-639", Target: sameBugTarget, Endpoint: "GET /api/orders/{id}"},
			Vulnerability{Title: "IDOR on order endpoint", CWE: "CWE-639", Endpoint: "DELETE /api/orders/{id}"},
		},
		"one title on two addresses": {
			Vulnerability{Title: "IDOR on order endpoint", CWE: "CWE-639", Target: sameBugTarget, Endpoint: "/api/orders/{id}"},
			Vulnerability{Title: "IDOR on order endpoint", CWE: "CWE-639", Endpoint: "/api/invoices/{id}"},
		},
		"another operation of one API address": {
			Vulnerability{Title: "IDOR in profile query", CWE: "CWE-639", Target: sameBugTarget, Endpoint: "/graphql (query profile)"},
			Vulnerability{Title: "IDOR in delete mutation", CWE: "CWE-639", Endpoint: "/graphql (mutation deleteUser)"},
		},
		"session survives logout": {
			Vulnerability{Title: "Session tokens never expire", CWE: "CWE-613", Target: sameBugTarget, Endpoint: "/account"},
			Vulnerability{Title: "Session still valid after logout", CWE: "CWE-613", Endpoint: "/account"},
		},
		"code execution only mentioned": {
			Vulnerability{
				Title: "SQL injection in q parameter", CWE: "CWE-89", Target: sameBugTarget, Endpoint: "/search",
				Description: "Could lead to remote code execution through file writes.",
			},
			Vulnerability{
				Title: "Stored XSS in saved searches", CWE: "CWE-79", Endpoint: "/search",
				Description: "Separate from the command injection on the status page.",
			},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			c.incoming.Target = sameBugTarget
			if _, msg, dup := findDuplicateFinding([]Vulnerability{c.existing}, c.incoming, false); dup {
				t.Fatalf("a different bug was dropped: %s", msg)
			}
			c.incoming.Verified = true
			if i := findUpgradeableVulnerabilityIndex([]Vulnerability{c.existing}, c.incoming); i >= 0 {
				t.Fatal("a proven bug replaced a different one that was still unproven")
			}
		})
	}
}

func TestOneBugWrittenDifferentlyIsOneFinding(t *testing.T) {
	stored := func(title, cwe, target, endpoint, method string) Vulnerability {
		return Vulnerability{ID: "XALG-1", Title: title, CWE: cwe, Target: target, Endpoint: endpoint, Method: method}
	}
	cases := map[string]struct {
		existing, incoming Vulnerability
	}{
		"method in the address": {
			stored("SQL injection in login", "CWE-89", sameBugTarget, "/tokens", "POST"),
			stored("SQL injection bypasses the login", "CWE-89", sameBugTarget, "POST /tokens", ""),
		},
		"another name for the path value": {
			stored("Command injection in /uptime", "CWE-78", sameBugTarget, "/uptime/{flag}", "GET"),
			stored("OS command injection", "CWE-78", sameBugTarget, "GET /uptime/<cmd>", "GET"),
		},
		"a real value in the path": {
			stored("SQL injection in user lookup", "CWE-89", sameBugTarget, "/user/{user}", ""),
			stored("SQL injection reads any account", "CWE-89", sameBugTarget, "/user/12", ""),
		},
		"where the input goes in, after the address": {
			stored("SQL injection in user lookup", "CWE-89", sameBugTarget, "/user/{user}", "GET"),
			stored("SQL injection reads any account", "CWE-89", sameBugTarget, "/user/{user} (path parameter)", ""),
		},
		"target only in the address": {
			stored("Command injection", "CWE-78", "", sameBugTarget+"/uptime/{flag}", "GET"),
			stored("Command injection as root", "CWE-78", sameBugTarget, "/uptime/{flag}", "GET"),
		},
		"XXE titled by what it reaches": {
			stored("XXE in search: SSRF confirmed", "CWE-611", sameBugTarget, "/search", "POST"),
			stored("Blind XXE in the XML parser", "CWE-611", sameBugTarget, "/search", "POST"),
		},
		"the same header": {
			headerSQLi,
			stored("SQL injection in X-Auth-Token bypasses the admin check", "CWE-89", sameBugTarget, "/user", "POST"),
		},
		"a parameter named in one report only": {
			stored("SQL injection in the id parameter", "CWE-89", sameBugTarget, "/orders", "GET"),
			stored("SQL injection in a query parameter", "CWE-89", sameBugTarget, "/orders", "GET"),
		},
		"the kind of parameter in brackets": {
			stored("SQL injection in the id parameter", "CWE-89", sameBugTarget, "/orders", "GET"),
			stored("SQL injection in id (query parameter)", "CWE-89", sameBugTarget, "/orders", "GET"),
		},
		"a word about the parameter instead of its name": {
			stored("SQL injection in the id parameter", "CWE-89", sameBugTarget, "/orders", "GET"),
			stored("SQL injection via a crafted parameter", "CWE-89", sameBugTarget, "/orders", "GET"),
		},
		"a cookie the bug only reaches": {
			stored("Reflected XSS in the q parameter", "CWE-79", sameBugTarget, "/search", "GET"),
			stored("Reflected XSS on /search steals the session cookie", "CWE-79", sameBugTarget, "/search", "GET"),
		},
		"a response header the bug gets past": {
			stored("Reflected XSS in the q parameter", "CWE-79", sameBugTarget, "/search", "GET"),
			stored("Reflected XSS on /search bypasses X-XSS-Protection", "CWE-79", sameBugTarget, "/search", "GET"),
		},
		"a CWE with a leading zero": {
			stored("Reflected XSS in search", "CWE-79", sameBugTarget, "/search", "GET"),
			stored("Script runs from the search box", "CWE-079", sameBugTarget, "/search", "GET"),
		},
		"a CWE after an OWASP category": {
			stored("IDOR on invoices", "CWE-639", sameBugTarget, "/invoices/{id}", "GET"),
			stored("Other customers' invoices readable", "A01:2021 / CWE-639", sameBugTarget, "/invoices/{id}", "GET"),
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, _, dup := findDuplicateFinding([]Vulnerability{c.existing}, c.incoming, false)
			if !dup || got.ID != "XALG-1" {
				t.Fatal("the same bug was stored a second time")
			}
			c.incoming.Verified = true
			if findUpgradeableVulnerabilityIndex([]Vulnerability{c.existing}, c.incoming) != 0 {
				t.Fatal("proof for the same bug did not replace the unproven report")
			}
		})
	}
}

// A repeated report that names no entry point still counts as the same bug, and
// the answer says how to tell two apart.
func TestDuplicateAnswerSaysHowToTellBugsApart(t *testing.T) {
	_, msg, dup := findDuplicateFinding([]Vulnerability{headerSQLi}, Vulnerability{
		Title: "SQL injection in POST /user", CWE: "CWE-89", Target: sameBugTarget, Endpoint: "/user",
	}, false)
	if !dup || !strings.Contains(msg, "name the parameter or header") {
		t.Fatalf("duplicate=%v, message %q", dup, msg)
	}
}

func TestInjectionEntry(t *testing.T) {
	for text, want := range map[string]string{
		"SQL injection in X-Auth-Token header":                         "x-auth-token",
		"SQL injection in X-Auth-Token bypasses the admin check":       "x-auth-token",
		"SQL injection in the User-Agent request header":               "user-agent",
		"XSS through a cookie":                                         "cookie",
		"SQL injection in the id parameter":                            "input:id",
		"SQL injection in the path segment":                            "input",
		"SQL injection in X-Auth-Token header and path parameter":      "",
		"SQL injection in login":                                       "",
		"SQL injection in an x-www-form-urlencoded body, id parameter": "input:id",
		"SQL Injection in POST /tokens password parameter — data read": "input:password",
		"XSS in the `q` query parameter":                               "input:q",
		"XSS in the ?q= parameter":                                     "input:q",
		"XSS in parameter 'q'":                                         "input:q",
		"XSS in q (query parameter)":                                   "input:q",
		"SQLi in id (GET parameter)":                                   "input:id",
		"SQLi in the id (\"query\" parameter)":                         "input:id",
		"SQL injection via the crafted parameter":                      "input",
		"SQL injection in the affected parameter":                      "input",
		"XSS in an improperly validated parameter":                     "input",
		"SQL injection in an undocumented parameter":                   "input",
		"SQL injection in an attacker-supplied parameter":              "input",
		"SQL injection in the `query` parameter":                       "input:query",
		"SQL injection in the 'input' parameter":                       "input:input",
		"SQL injection in the `extra` parameter":                       "input:extra",
		"SQL injection in the user.name JSON field":                    "input:user.name",
		"SQL injection in GET /user/{user} path parameter":             "input",
		"SQL injection in a POST body parameter":                       "input",
		"SSRF in url parameter":                                        "input",
		"SQL injection in the username and password parameters":        "input",
		"SQL injection in the username and password parameter":         "input",
		"SQL injection in username/password parameter":                 "input",
		"SQL injection in the id parameter and the name parameter":     "input",
		"SQL injection in the TrackingId cookie":                       "cookie",
		"SQL injection in the cookie value":                            "cookie",
		"SQL injection in the TrackingId tracking cookie":              "cookie",
		"Cookie-based SQL injection":                                   "cookie",
		"Time-based SQLi (cookie: TrackingId)":                         "cookie",
		"XSS exfiltrates cookie values":                                "",
		"Reflected XSS in search steals cookies":                       "",
		"Stored XSS in bio leaks cookie":                               "",
		"Stored XSS on /comments (cookie theft)":                       "",
		"XSS leads to cookie-based session hijack":                     "",
		"XSS through a cookie steals the session":                      "cookie",
		"Blind SQLi leaking via cookie":                                "cookie",
		"Reflected XSS on /search steals the session cookie":           "",
		"Reflected XSS bypasses X-XSS-Protection":                      "",
		"XSS past X-XSS-Protection via the X-Forwarded-Host header":    "x-forwarded-host",
	} {
		if got := injectionEntry(text); got != want {
			t.Errorf("injectionEntry(%q) = %q, want %q", text, got, want)
		}
	}
}

// A finding saved without naming its input takes the one from the first repeated
// report that does. Otherwise it would absorb every other input at that address,
// and a proven bug would overwrite it.
func TestRepeatedReportSettlesTheInputOfAFinding(t *testing.T) {
	const ctxID = "duplicate-input"
	report := func(title, entry string) Vulnerability {
		return Vulnerability{Title: title, CWE: "CWE-89", Target: sameBugTarget, Endpoint: "/user/{user}", Method: "GET", InputEntry: entry}
	}
	store := getStoreByID(ctxID)
	t.Cleanup(func() { ResetVulnerabilitiesForContext(ctxID) })
	first := report("SQL injection in GET /user/{user} bypasses the owner check", "")
	first.ID = "XALG-1"
	store.vulns = []Vulnerability{first}

	path := report("SQL injection in GET /user/{user} path parameter", "")
	header := report("SQL injection in the X-Auth-Token header", "")
	header.Verified = true
	if findUpgradeableVulnerabilityIndex(store.vulns, header) != 0 {
		t.Fatal("a proven report must still replace an unproven one that names no input")
	}

	existing, _, dup := findDuplicateFinding(store.vulns, path, false)
	if !dup {
		t.Fatal("the path report repeats the first one")
	}
	recordDuplicateInput(ctxID, existing.ID, path)
	if findUpgradeableVulnerabilityIndex(store.vulns, header) != -1 {
		t.Fatal("the header bug replaced the path bug")
	}
	if _, msg, dup := findDuplicateFinding(store.vulns, header, false); dup {
		t.Fatalf("the header bug was dropped: %s", msg)
	}
	if _, _, dup := findDuplicateFinding(store.vulns, report("SQL injection reads any account", ""), false); !dup {
		t.Fatal("a repeated report was stored a second time")
	}

	// A report that belongs elsewhere says nothing about this finding.
	other := report("SQL injection in the id parameter", "")
	other.Endpoint = "/orders"
	recordDuplicateInput(ctxID, existing.ID, other)
	if got := store.vulns[0].InputEntry; got != "input" {
		t.Fatalf("input = %q, want the one of the path report", got)
	}
}
