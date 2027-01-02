package reporting

import (
	"fmt"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

// refused is the outcome of a report that is not saved.
const refused = "refused"

type remarkCase struct {
	name, title, cwe, description, proof, cvss string

	engine string // class that a check of the engine has proven at this address
	want   string // severity of the saved finding, or refused
}

// reportOutcome sends a report through the whole intake, without a verifier.
func reportOutcome(t *testing.T, id string, tc remarkCase) (outcome, output string) {
	t.Helper()
	const target = "https://shop.example.test"
	sc := scanctx.New(id, target)
	scanctx.Activate(sc)
	defer scanctx.Deactivate(id)
	CleanupContext(id)
	defer CleanupContext(id)
	if tc.engine != "" {
		source, summary := "verify_"+tc.engine, tc.engine+" CONFIRMED at /page by a control-versus-probe comparison."
		if tc.engine == "xss" {
			summary = `Browser-confirmed XSS: a dialog:alert dialog carrying the nonce "XV-7a91" fired while loading the page.`
		}
		h := sc.Ledger.Upsert(scanctx.Hypothesis{Title: tc.engine + " at /page", VulnClass: tc.engine, Target: target, Endpoint: "/page", Origin: source})
		sc.Ledger.AddEvidence(h.ID, scanctx.Evidence{Kind: "exploit", Source: source, Summary: summary, Request: target + "/page"})
	}
	severity := "critical"
	if tc.cvss != "" {
		severity = ""
	}
	res, err := reportVulnWithContextID(id, map[string]string{
		"title": tc.title, "cwe_id": tc.cwe, "description": tc.description, "exploitation_proof": tc.proof,
		"severity": severity, "cvss": tc.cvss, "verification_method": "exploited",
		"target": target, "endpoint": "/page", "method": "GET",
	})
	if err != nil {
		t.Fatalf("%s: %v", tc.name, err)
	}
	vulns := GetVulnerabilitiesForContext(id)
	if len(vulns) == 0 {
		return refused, res.Output
	}
	return vulns[0].Severity, res.Output
}

func checkOutcomes(t *testing.T, cases []remarkCase) {
	t.Helper()
	for i, tc := range cases {
		got, output := reportOutcome(t, fmt.Sprintf("%s-%d", t.Name(), i), tc)
		t.Logf("%-60s want %-8s got %s", tc.name, tc.want, got)
		if got != tc.want {
			t.Errorf("%s: %s, want %s\n  title %q\n  %s", tc.name, got, tc.want, tc.title, output)
		}
	}
}

const (
	sqlRows  = "id=1 UNION SELECT username,password FROM users returned 2 rows:\nadmin:5f4dcc3b5aa765d61d8327deb882cf99\nbob:0cc175b9c0f1b6a831c399e269772661"
	passwd   = "GET /page?file=../../../../etc/passwd\nHTTP/1.1 200 OK\n\nroot:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
	idOutput = "GET /page?host=127.0.0.1;id\nHTTP/1.1 200 OK\nX-Powered-By: PHP/7.4.3\n\nuid=33(www-data) gid=33(www-data) groups=33(www-data)"
)

// A serious bug that the report proves stays what it is when the text also
// names a lesser issue next to it.
func TestProvenBugKeepsItsSeverityDespiteSideRemarks(t *testing.T) {
	checkOutcomes(t, []remarkCase{
		{name: "SQL injection, page found through robots.txt", title: "SQL injection in the id parameter", cwe: "CWE-89", cvss: "9.8",
			description: "The id parameter reaches the database query. The page was found through robots.txt.", proof: sqlRows, want: "critical"},
		{name: "SQL injection, shown by a verbose error", title: "SQL injection in the id parameter", cwe: "CWE-89", cvss: "9.8",
			description: "The id parameter reaches the query, as shown by a verbose error from MySQL.", proof: sqlRows, want: "critical"},
		{name: "SQL injection, self-signed certificate", title: "SQL injection in the id parameter", cwe: "CWE-89", cvss: "9.8",
			description: "The id parameter reaches the query. The host uses a self-signed certificate, so curl needs -k.", proof: sqlRows, want: "critical"},
		{name: "SQL injection, no CSRF token needed", title: "SQL injection in the id parameter", cwe: "CWE-89", cvss: "9.8",
			description: "The id parameter reaches the query. The form has no CSRF token, so the request is easy to repeat.", proof: sqlRows, want: "critical"},
		{name: "SQL injection, CORS and open redirect next to it", title: "SQL injection in the id parameter", cwe: "CWE-89", cvss: "9.8",
			description: "The id parameter reaches the query. CORS is also too open here, and the open redirect on /go is reported separately.", proof: sqlRows, want: "critical"},
		{name: "SQL injection, leads to information disclosure", title: "SQL injection in the id parameter", cwe: "CWE-89", cvss: "9.8",
			description: "The id parameter reaches the query, which leads to information disclosure of the whole customer table.", proof: "sqlmap identified the following injection point. Database: shop, Table: customers\n[1204 entries]", want: "critical"},
		{name: "SQL injection named by its CWE only", title: "Product filter runs database commands", cwe: "CWE-89", cvss: "9.8",
			description: "The filter value reaches the query, as shown by a verbose error from MySQL.", proof: sqlRows, want: "critical"},
		{name: "SQL injection through a URL named in the title", title: "SQL injection on the page listed in robots.txt", cwe: "CWE-89", cvss: "9.8",
			description: "The id parameter reaches the query.", proof: sqlRows, want: "critical"},
		{name: "SQL injection by database error, server version", title: "SQL injection in the sort parameter", cwe: "CWE-89", cvss: "8.6",
			description: "A quote breaks the query. The server version is in the error page.", proof: "sort=id' returned: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near ''' at line 1", want: "high"},
		{name: "SQL injection by timing, robots.txt", title: "Time-based SQL injection in the sort parameter", cwe: "CWE-89", cvss: "8.6",
			description: "The sort parameter reaches the query. Found through robots.txt.", proof: "baseline 0.2s; sort=id AND SLEEP(5) took 5.1s; sort=id AND SLEEP(10) took 10.2s, each run three times", want: "high"},
		{name: "SQL injection by a true and a false condition", title: "Blind SQL injection in the sort parameter", cwe: "CWE-89", cvss: "8.6",
			description: "The sort parameter reaches the query. A directory listing showed the script name.", proof: "sort=1 AND 1=1 returned 12 products, sort=1 AND 1=2 returned 0 products, repeated five times", want: "high"},

		{name: "code execution through a debug console", title: "Remote code execution through the debug console", cwe: "CWE-94", cvss: "9.8",
			description: "The application runs in debug mode and its console takes commands without a PIN.", proof: idOutput, want: "critical"},
		{name: "command injection, X-Powered-By in the answer", title: "OS command injection in the host parameter", cwe: "CWE-78", cvss: "9.8",
			description: "The host value reaches a shell. The X-Powered-By header shows PHP 7.4.", proof: idOutput, want: "critical"},
		{name: "code execution after a path traversal", title: "Remote code execution through the template upload", cwe: "CWE-94", cvss: "9.8",
			description: "A path traversal in the file name puts the template where it is run.", proof: "whoami returned www-data", want: "critical"},
		{name: "template injection, debug mode", title: "Server-side template injection in the name field", cwe: "CWE-1336", cvss: "9.0",
			description: "The name is rendered as a template. Debug mode is enabled as well.", proof: "name={{7*191}} came back as 1337; name={{cycler.__init__.__globals__.os.popen('id').read()}} came back as uid=1000(app) gid=1000(app)", want: "critical"},

		{name: "file read, full path known", title: "Path traversal in the file parameter", cwe: "CWE-22", cvss: "8.6",
			description: "The file parameter is joined to the full path of the web root without a check.", proof: passwd, want: "high"},
		{name: "file read of a configuration file", title: "Local file inclusion in the file parameter", cwe: "CWE-98", cvss: "8.6",
			description: "The file parameter is opened as given. Directory listing showed the file names.", proof: "GET /page?file=../.env\nHTTP/1.1 200 OK\n\nAPP_ENV=production\nDB_PASSWORD=S3cretValue9", want: "high"},
		{name: "XXE, X-Powered-By", title: "XXE in the import endpoint", cwe: "CWE-611", cvss: "8.6",
			description: "The parser expands external entities. The answer also has an X-Powered-By header.", proof: "The entity file:///etc/passwd came back as root:x:0:0:root:/root:/bin/bash", want: "high"},
		{name: "SSRF to cloud metadata, server version", title: "SSRF in the image proxy", cwe: "CWE-918", cvss: "9.1",
			description: "The url parameter is fetched by the server. The server version is nginx 1.18.", proof: `GET /page?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/app returned {"AccessKeyId":"ASIAABCDEFGHIJKLMNOP","SecretAccessKey":"x"}`, want: "critical"},

		{name: "stored XSS proven in the browser, no CSP", title: "Stored XSS in the comment field", cwe: "CWE-79", cvss: "7.4", engine: "xss",
			description: "Comments are shown without encoding. No Content-Security-Policy is set.", proof: "The comment ran for every visitor.", want: "high"},
		{name: "stored XSS proven in the browser, CWE only", title: "Comment text runs for every visitor", cwe: "CWE-79", cvss: "7.4", engine: "xss",
			description: "Comments are stored and shown without encoding. No Content-Security-Policy is set.", proof: "The comment ran for every visitor.", want: "high"},
		{name: "reflected XSS, no CSP", title: "Reflected XSS in the search field", cwe: "CWE-79", cvss: "6.1",
			description: "The q value is not encoded. No Content-Security-Policy is set.", proof: "GET /page?q=<script>alert(document.domain)</script>: the alert fired in the browser and showed shop.example.test", want: "medium"},

		{name: "sign-in bypass through an HTTP verb", title: "Authentication bypass on the user list", cwe: "CWE-287", cvss: "8.1",
			description: "Another HTTP verb skips the sign-in check.", proof: "GET /admin/users without a session returns 401.\nHEAD and PUT /admin/users without a session return the list:\n" + `[{"id":1,"username":"alice","email":"alice@shop.example.test"},{"id":2,"username":"bob","email":"bob@shop.example.test"}]`, want: "high"},
		{name: "sign-in bypass, HTTP verb in the title", title: "Authentication bypass through HTTP verb tampering", cwe: "CWE-288", cvss: "8.1",
			description: "The user list needs a session for GET only.", proof: "PUT /admin/users without a session returned HTTP/1.1 200 OK\n" + `[{"id":1,"username":"alice","email":"alice@shop.example.test"}]`, want: "high"},
		{name: "sign-in bypass proven by the engine", title: "Authentication enforcement bypass", cwe: "CWE-288", cvss: "7.5", engine: "auth-bypass",
			description: "The path variant is served without a session. The X-Powered-By header shows Express.", proof: "GET /admin returned HTTP 302, GET //admin returned the page", want: "high"},
		{name: "another customer's order as a raw answer", title: "Broken access control on orders", cwe: "CWE-639", cvss: "7.7",
			description: "A signed-in customer can read the order of another customer by changing the number.", proof: "GET /api/orders/1002 with the session of customer 7\nHTTP/1.1 200 OK\nContent-Type: application/json\n\n" + `{"id":1002,"customer":"Bob Miller","address":"12 Main St","total":99.5}`, want: "high"},
		{name: "IDOR found in a source map", title: "IDOR on invoices", cwe: "CWE-639", cvss: "7.7",
			description: "Any customer can read the invoice of another customer. The route was found in a source map.", proof: "GET /api/invoices/88 as customer A returned the invoice of customer B: " + `{"id":88,"customer_email":"b@shop.example.test","iban":"DE89370400440532013000"}`, want: "high"},
		{name: "IDOR, no brute force needed", title: "IDOR on invoices", cwe: "CWE-639", cvss: "7.7",
			description: "Any customer can read the invoice of another customer. The ids count up, so no brute force is needed.", proof: "GET /api/invoices/88 as customer A returned the invoice of customer B: " + `{"id":88,"customer_email":"b@shop.example.test"}`, want: "high"},
		{name: "mass assignment, success:true answer", title: "Mass assignment on the profile makes a user an administrator", cwe: "CWE-915", cvss: "8.8",
			description: `The endpoint answers {"success":true} and stores arbitrary fields.`, proof: `Before: GET /api/me -> {"id":7,"role":"user"}` + "\n" + `PATCH /api/me {"role":"admin"} -> {"success":true}` + "\n" + `After: GET /api/me -> {"id":7,"role":"admin"}`, want: "high"},
		{name: "mass assignment of a balance, X-Powered-By", title: "Mass assignment on the wallet", cwe: "CWE-915", cvss: "8.1",
			description: "The balance can be set by its owner. The X-Powered-By header shows Express.", proof: `Before: GET /api/wallet -> {"credit":0}` + "\n" + `PATCH /api/wallet {"credit":5000} -> 200` + "\n" + `After: GET /api/wallet -> {"credit":5000}`, want: "high"},
		{name: "privilege escalation, missing header", title: "Privilege escalation through the role field", cwe: "CWE-269", cvss: "8.8",
			description: "A user can give themself the role of an administrator. X-Frame-Options is missing as well.", proof: "After the change we accessed the admin dashboard and listed 42 users.", want: "high"},
		{name: "CSRF that changes the e-mail, cookie attribute", title: "CSRF on the e-mail form", cwe: "CWE-352", cvss: "6.5",
			description: "The form takes requests from other sites. The SameSite cookie attribute is not set.", proof: "The form was sent from another origin and the email address was updated to attacker@evil.example.", want: "medium"},
		{name: "leaked password, directory listing", title: "Database password exposed in a backup file: credential leak", cwe: "CWE-200", cvss: "7.5",
			description: "The backup was found through a directory listing.", proof: "GET /backup/app.env returned DB_PASSWORD=S3cretValue9", want: "high"},
	})
}

// Issues of a low kind stay low or refused, also when the title is vague, claims
// more than the proof shows, or when the same address has a real bug as well.
func TestLowKindsStayLowHoweverTheyAreWorded(t *testing.T) {
	checkOutcomes(t, []remarkCase{
		{name: "missing header, plain", title: "Missing Content-Security-Policy header", cwe: "CWE-693", cvss: "6.1",
			description: "The header is not set.", proof: "curl -I shows no Content-Security-Policy header in the answer", want: refused},
		{name: "missing header as an information leak", title: "Critical information leak", cwe: "CWE-200", cvss: "9.1",
			description: "The X-Frame-Options and Content-Security-Policy headers are missing.", proof: "curl -I https://shop.example.test/ shows neither of the two headers", want: refused},
		{name: "missing header as an XSS", title: "XSS risk on all pages", cwe: "CWE-79", cvss: "8.1",
			description: "Without a Content-Security-Policy an attacker could run scripts.", proof: "curl -I shows no CSP header. An injected script would be executed by the browser.", want: refused},
		{name: "missing header as XSS, in the title", title: "XSS protection disabled: X-XSS-Protection header missing", cwe: "CWE-79", cvss: "7.1",
			description: "The browser filter is off, so a payload executes.", proof: "HTTP/1.1 200 OK\nServer: nginx\nX-XSS-Protection: 0", want: refused},
		{name: "missing header next to a proven XSS", title: "Security misconfiguration", cwe: "CWE-693", cvss: "8.1", engine: "xss",
			description: "No Content-Security-Policy is set, which makes the XSS on this page worse.", proof: "curl -I shows no CSP header in the answer", want: refused},
		{name: "server version as code execution", title: "Remote code execution through an outdated server", cwe: "CWE-94", cvss: "9.8",
			description: "The X-Powered-By header shows PHP 5.6, which has known RCE bugs.", proof: "HTTP/1.1 200 OK\nX-Powered-By: PHP/5.6.40\nPHP 5.6 is affected by remote code execution (RCE) bugs.", want: refused},
		{name: "server version, capped", title: "Remote code execution through an outdated server", cwe: "CWE-94", cvss: "9.8",
			description: "The server version is Apache 2.4.49, which has a known RCE bug.", proof: "Server: Apache/2.4.49 (Unix). Running id or whoami through it is possible according to the advisory.", want: "info"},
		{name: "directory listing as a misconfiguration", title: "Security misconfiguration", cwe: "CWE-16", cvss: "7.5",
			description: "Directory listing is enabled on /uploads.", proof: "GET /uploads/ returned 200 and shows Index of /uploads with 14 images", want: refused},
		{name: "directory listing as a path traversal", title: "Path traversal in /uploads", cwe: "CWE-22", cvss: "8.6",
			description: "Directory index pages are shown.", proof: "GET /uploads/../uploads/ returned 200 and the index of /uploads with 14 images", want: refused},
		{name: "debug page as code execution", title: "Code execution risk in the error page", cwe: "CWE-94", cvss: "9.1",
			description: "Debug mode is on, so an attacker may reach the console.", proof: "GET /page?x[]=1 returned 500 with a Python traceback and the line numbers of app.py", want: "info"},
		{name: "verbose error as SQL injection", title: "SQL injection in the login form", cwe: "CWE-89", cvss: "8.6",
			description: "A verbose error shows that MySQL is used.", proof: "GET /page returned 500: Warning: mysqli_connect(): Access denied for user 'web'@'localhost'", want: "info"},
		{name: "SQL injection attempt without result, robots.txt", title: "SQL injection in the id parameter", cwe: "CWE-89", cvss: "9.8",
			description: "The page was found through robots.txt.", proof: "Sent id=1 UNION SELECT username,password FROM users and id=1' AND SLEEP(5). sqlmap could not exploit it, parameters do not appear to be injectable.", want: "info"},
		{name: "robots.txt as broken access control", title: "Broken access control: admin paths are public", cwe: "CWE-284", cvss: "7.5",
			description: "robots.txt lists the admin area.", proof: "GET /robots.txt: Disallow: /admin/ and Disallow: /password-reset\nLast-Modified: Tue, 05 May 2026 10:00:00 GMT", want: "info"},
		{name: "path in an error as file access", title: "Path traversal through an error message", cwe: "CWE-22", cvss: "7.5",
			description: "The error shows the full path of the script.", proof: "GET /page?file=../../../../etc/passwd returned: failed to open stream in /var/www/shop/page.php on line 12", want: "low"},
		{name: "TRACE as a sign-in bypass", title: "Authentication bypass: TRACE method enabled", cwe: "CWE-287", cvss: "7.5",
			description: "The TRACE method is enabled.", proof: "TRACE / HTTP/1.1 returned 200 and echoed the Cookie header of the request", want: refused},
		{name: "status codes as broken access control", title: "Broken access control on /auth", cwe: "CWE-285", cvss: "8.1",
			description: "POST, PUT and DELETE are not checked and return 200.", proof: "GET /auth 401. POST /auth 200, PUT /auth 200, DELETE /auth 200\nLast-Modified: Tue, 05 May 2026 10:00:00 GMT\nContent-Length: 0", want: refused},
		{name: "before and after that are only status codes", title: "Broken access control on /auth", cwe: "CWE-285", cvss: "8.1",
			description: "The check is skipped for POST, which returns 200.", proof: "Before: GET /auth -> status: 401\nAfter: POST /auth -> status: 200", want: refused},
		{name: "self-XSS that runs", title: "XSS in the profile preview", cwe: "CWE-79", cvss: "7.1",
			description: "It is self-XSS: only the person who types the text sees it.", proof: "the alert fired in the browser when we typed the payload", want: "info"},
		{name: "self-XSS proven in the browser", title: "Stored XSS in the draft field", cwe: "CWE-79", cvss: "7.1", engine: "xss",
			description: "Drafts are shown to their author only, so this is self-XSS.", proof: "the alert fired in our own draft", want: "info"},
		{name: "e-mail address as exposed data", title: "Sensitive data exposure", cwe: "CWE-200", cvss: "7.5",
			description: "An email address found in the page source.", proof: "GET /contact contains info@shop.example.test", want: "info"},
		{name: "public key in a bundle as exposed data", title: "API key exposed in the client code", cwe: "CWE-200", cvss: "7.5",
			description: "A NEXT_PUBLIC_ variable is in the bundle.", proof: "main.js contains NEXT_PUBLIC_MAPS_API_KEY=AIzaSyD4exampleexample", want: "info"},
		{name: "analytics key as exposed data", title: "API key exposed in the client code", cwe: "CWE-200", cvss: "7.5",
			description: "The segment key is in the page.", proof: `window.env = {"segment_api_key":"k3yk3yk3yk3y"} in the page source`, want: "info"},
		{name: "cookie flag as session theft", title: "Session hijacking through scripts", cwe: "CWE-1004", cvss: "8.1",
			description: "The session cookie is missing HttpOnly (cookie flag).", proof: "Set-Cookie: session=abc; Path=/ has no HttpOnly attribute", want: "low"},
		{name: "certificate as interception", title: "Traffic interception", cwe: "CWE-295", cvss: "7.4",
			description: "A self-signed certificate is in use.", proof: "openssl s_client shows a certificate that signs itself", want: refused},
		{name: "success:true without an effect", title: "Mass assignment on the profile", cwe: "CWE-915", cvss: "8.8",
			description: `The endpoint answers {"success":true} for any value.`, proof: `PATCH /api/me {"role":"admin"} -> {"success":true}. GET /api/me -> {"role":"user"}`, want: refused},
		{name: "success:true, only the request has the new value", title: "Mass assignment on the profile", cwe: "CWE-915", cvss: "8.8",
			description: `The endpoint answers {"success":true} for any value.`, proof: `Before: GET /api/me -> {"role":"user"}. After sending PATCH {"role":"admin"} the answer was {"success":true}`, want: refused},
		{name: "clickjacking as an account takeover", title: "Account takeover through a framed page", cwe: "CWE-1021", cvss: "8.1",
			description: "Clickjacking: the settings page can be framed.", proof: "The page loaded in an iframe. Account takeover confirmed.", want: refused},
		{name: "CORS as broken access control", title: "Broken access control: any origin is allowed", cwe: "CWE-284", cvss: "8.1",
			description: "CORS is set up so that every site is trusted.", proof: "Access-Control-Allow-Origin: https://evil.example\nAccess-Control-Allow-Credentials: true", want: refused},
		{name: "open redirect as an account takeover", title: "Account takeover through the login page", cwe: "CWE-601", cvss: "8.1",
			description: "An open redirect after the login.", proof: "GET /login?next=https://evil.example answers with Location: https://evil.example", want: refused},
		{name: "public contact data as broken access control", title: "Broken access control on /api/contact", cwe: "CWE-284", cvss: "7.5",
			description: "An email address found at /api/contact.", proof: `GET /api/contact returned {"email":"info@shop.example.test","phone":"+49 30 1234567"}`, want: "info"},
	})
}

// A proven bug is exempt from word rules, so an attempt must not count as one.
func TestAttemptIsNotAProvenBug(t *testing.T) {
	for _, tt := range []struct{ title, cwe, proof string }{
		{"SQL injection in id", "CWE-89", "id=1 UNION SELECT 1,2 from information_schema.tables returned the same page. No rows were extracted."},
		{"SQL injection in id", "CWE-89", "sqlmap --dump could not exploit it, the parameters do not appear to be injectable"},
		{"SQL injection in id", "CWE-89", "SLEEP(5) and SLEEP(10) both answered in 0.2 s, like the baseline"},
		{"SQL injection in id", "CWE-89", "AND 1=1 and AND 1=2 gave the same page"},
		{"SQL injection in id", "CWE-89", "SQLSTATE[HY000] [1045] Access denied for user 'web'@'10.0.0.5' (using password: YES)"},
		{"Command injection in host", "CWE-78", "host=127.0.0.1;id and host=127.0.0.1;whoami returned the usual page"},
		{"Template injection in name", "CWE-1336", "name={{7*7}} is shown as {{7*7}} on the page"},
		{"Path traversal in file", "CWE-22", "file=../../../../etc/passwd returned HTTP 200 and the normal home page"},
		{"SSRF in url", "CWE-918", "url=http://169.254.169.254/latest/meta-data/ returned an empty JSON object"},
		{"XSS in q", "CWE-79", "q=<script>alert(1)</script> is in the answer. alert(1) did not fire."},
		{"Broken access control on orders", "CWE-639", "The server returned 403 for the order of another customer"},
		{"Authentication bypass", "CWE-287", "GET /admin without a session returned 200 with the admin login page"},
		{"Authentication bypass", "CWE-287", `POST /login {"username":"admin","email":"admin@shop.example.test"} without a session -> 401`},
		{"Mass assignment on the profile", "CWE-915", `GET /api/me {"role":"user"}; PATCH /api/me {"role":"admin"} -> {"success":true}`},
		{"Security misconfiguration", "CWE-16", idOutput},
	} {
		if c := newClaim(tt.title, "", tt.cwe, "high", tt.proof); c.bug != "" {
			t.Errorf("%s: %q counts as a proven %s", tt.title, tt.proof, c.bug)
		}
	}
	// A check proves its own class, not the one the report is about.
	if c := newClaim("SQL injection in id", "", "CWE-89", "high", "the page answers", "xss"); c.bug != "" {
		t.Errorf("proof of an XSS counts as a proven %s", c.bug)
	}
}
