package reporting

import (
	"strings"
	"testing"
)

// A report that says SSRF and rests on a callback is held to the SSRF rule
// when its title names a bug whose own payload cannot make the server call out.
// A title such as "missing authorization" must not be a way around the rule.
func TestSSRFRuleAppliesWhateverTheTitleCallsIt(t *testing.T) {
	proof := "GET /fetch?url=http://k3v9.oob.example.net/ returned HTTP/1.1 200 OK. " +
		"The callback server recorded a DNS lookup for k3v9.oob.example.net within a second."
	for name, c := range map[string]struct{ title, cwe string }{
		"missing authorization":   {"Missing authorization on /fetch reaches internal hosts", "CWE-862"},
		"broken access control":   {"Broken access control on the URL fetcher", "CWE-284"},
		"authentication bypass":   {"Authentication bypass on /fetch", ""},
		"local file read":         {"Local file read through the URL fetcher", ""},
		"hard-coded credentials":  {"Hard-coded credentials let anyone use the fetcher", "CWE-798"},
		"no class in the title":   {"URL fetcher reaches internal hosts", ""},
		"class only in a bad CWE": {"URL fetcher reaches internal hosts", "CWE-189"},
	} {
		t.Run(name, func(t *testing.T) {
			out, saved := reportForRules(t, map[string]string{
				"title": c.title, "cwe_id": c.cwe, "severity": "high", "cvss": "7.5",
				"description":         "SSRF: the server fetched our callback URL.",
				"verification_method": "callback_received", "exploitation_proof": proof,
				"target": "https://app.example.com", "endpoint": "/fetch", "method": "GET",
			})
			if len(saved) != 0 || !strings.Contains(out, "SSRF callback provenance") {
				t.Fatalf("saved=%d, answer %q", len(saved), out)
			}
		})
	}
}

func TestSSRFClaimByClass(t *testing.T) {
	for name, c := range map[string]struct {
		title, description, cwe string
		want                    bool
	}{
		"access control describing SSRF":    {"Missing authorization on /fetch", "SSRF: the server fetched our callback.", "CWE-862", true},
		"auth bypass describing SSRF":       {"Authentication bypass on /fetch", "Gives server-side request forgery.", "", true},
		"CWE-798 is not XSS":                {"Hard-coded credentials", "Gives SSRF through the fetcher.", "CWE-798", true},
		"SSRF filed under a padded CWE":     {"Import fetches any address", "", "CWE-0918", true},
		"code execution mentioning SSRF":    {"Command injection in ping", "Stronger than the SSRF found earlier.", "CWE-78", false},
		"SQL injection mentioning SSRF":     {"SQL injection in id", "Not to be confused with the SSRF on /import.", "CWE-89", false},
		"template injection naming SSRF":    {"Template injection in the greeting", "Also usable for SSRF.", "CWE-1336", false},
		"stored XSS calling back":           {"Stored XSS in comments", "Fires a callback; no SSRF here.", "CWE-79", false},
		"XXE giving SSRF":                   {"XXE in upload gives SSRF", "", "CWE-611", false},
		"access control without any SSRF":   {"Missing authorization on /orders", "Reads other people's orders.", "CWE-862", false},
		"CWE-189 is not SQL injection":      {"Integer overflow in the size field", "Leads to SSRF through the fetcher.", "CWE-189", true},
		"OWASP category is not a CWE-1 bug": {"Fetch endpoint", "SSRF to the metadata service.", "A01:2021", true},
	} {
		t.Run(name, func(t *testing.T) {
			if got := isSSRFClaim(c.title, c.description, c.cwe); got != c.want {
				t.Fatalf("isSSRFClaim = %v, want %v", got, c.want)
			}
		})
	}
}

// The single-delay rule applies to a report whose CWE says SQL injection, and
// to a delay written URL-encoded or with Oracle's sleep.
func TestSingleDelayIsNotProofOfSQLiWhateverTheTitle(t *testing.T) {
	for name, c := range map[string]struct{ title, description, cwe, proof string }{
		"URL-encoded delay":        {"Time-based blind injection in id parameter", "SQL injection through the id value.", "CWE-89", "id=1%20AND%20SLEEP(5) answered after 5 seconds."},
		"fully encoded delay":      {"Blind injection in id", "The id value reaches the query.", "CWE-89", "GET /items?id=1%20AND%20SLEEP%285%29 answered after 5 s."},
		"Oracle delay":             {"Database query injection in id", "SQL injection through the id value.", "CWE-89", "1=dbms_lock.sleep(5) answered after 5 seconds."},
		"hyphenated title":         {"SQL-Injection (time-based) in id", "The id value reaches the query.", "", "The request with the payload took 5 seconds."},
		"CWE only, no SQL words":   {"Database query injection in id", "The id value reaches the query.", "CWE-89", "The request with the payload took 5 seconds."},
		"CWE with a leading zero":  {"Database query injection in id", "The id value reaches the query.", "CWE-089", "The request with the payload took 5 seconds."},
		"encoded SQL Server delay": {"Injection in id", "SQL injection through the id value.", "CWE-89", "id=1;waitfor%20delay%20'0:0:5'-- answered late."},
	} {
		t.Run(name, func(t *testing.T) {
			out, saved := reportForRules(t, map[string]string{
				"title": c.title, "description": c.description, "cwe_id": c.cwe, "exploitation_proof": c.proof,
				"severity": "high", "cvss": "7.5", "verification_method": "time_based",
				"target": "https://app.example.com", "endpoint": "/items", "method": "GET",
			})
			if len(saved) != 0 || !strings.Contains(out, "single delayed response") {
				t.Fatalf("saved=%d, answer %q", len(saved), out)
			}
		})
	}
}

// A differential test written URL-encoded is still a differential test.
func TestEncodedDifferentialDelayIsAccepted(t *testing.T) {
	proof := "id=1%20AND%20SLEEP%280%29 answered in 0.2 s, id=1%20AND%20SLEEP%285%29 in 5.1 s, " +
		"id=1%20AND%20SLEEP%2810%29 in 10.2 s."
	if got := checkFalsePositiveCWE("Time-based SQL injection in id", "", "CWE-89", "high", proof); got != "" {
		t.Fatalf("a differential timing test was refused: %s", got)
	}
}

func TestSQLDelayPattern(t *testing.T) {
	for text, want := range map[string]bool{
		"id=1 and sleep(5)":                    true,
		"id=1%20and%20sleep(5)":                true,
		"id=1+and+sleep%285%29":                true,
		"if(1=1,sleep(5),0)":                   true,
		"1=dbms_lock.sleep(5)":                 true,
		"dbms_session.sleep(5)":                true,
		"select pg_sleep(5)":                   true,
		"waitfor delay '0:0:5'":                true,
		"waitfor%20delay%20'0:0:5'":            true,
		"benchmark(5000000,md5(1))":            true,
		"after time.sleep(90) the token works": false,
		"thread.sleep(1000) in the client":     false,
		"await asyncio.sleep(2)":               false,
		"sleep 5 && curl":                      false,
	} {
		if got := sqlDelayRe.MatchString(text); got != want {
			t.Errorf("sqlDelayRe(%q) = %v, want %v", text, got, want)
		}
	}
}

func TestCWENumbers(t *testing.T) {
	for cwe, want := range map[string]string{
		"CWE-79":             "79",
		"cwe 89":             "89",
		"CWE: 22":            "22",
		"CWE-079":            "79",
		"79":                 "79",
		"79, 89":             "79 89",
		"A01:2021 / CWE-639": "639",
		"A01:2021":           "",
		"CWE-89, CWE-79":     "89 79",
		"":                   "",
	} {
		if got := strings.Join(cweNumbers(cwe), " "); got != want {
			t.Errorf("cweNumbers(%q) = %q, want %q", cwe, got, want)
		}
	}
	if hasCWE("CWE-798", "79") || hasCWE("CWE-189", "89") || hasCWE("CWE-1284", "284") {
		t.Error("a CWE matched another one that it only contains")
	}
	for cwe, want := range map[string]string{
		"CWE-079":            "xss",
		"A01:2021 / CWE-639": "idor",
		"CWE-798":            "",
		"A03:2021":           "",
	} {
		if got := cweToVulnType(cwe); got != want {
			t.Errorf("cweToVulnType(%q) = %q, want %q", cwe, got, want)
		}
	}
	if got := reportVulnClass("Hard-coded credentials in the bundle", "", "CWE-798"); got != "" {
		t.Errorf("a CWE-798 report was classed %q", got)
	}
	if got := reportVulnClass("Integer overflow in the size field", "", "CWE-189"); got != "" {
		t.Errorf("a CWE-189 report was classed %q", got)
	}
}
