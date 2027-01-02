package reporting

import "testing"

// Every cap names the impact that lifts it. The proof has to show that impact;
// a payload that aims at it, or a sentence about what could follow, does not.
func TestProvenImpactLiftsTheSeverityCap(t *testing.T) {
	const jwt = "eyJhbGciOiJIUzI1NiJ9.e30.c2ln"
	for _, tc := range []struct {
		title    string
		capped   string // severity without the proof
		lifted   string // severity with it, claimed as critical
		proven   []string
		unproven []string
	}{
		{"Stored XSS in the comment field", "high", "critical",
			[]string{
				"The payload ran when the admin opened the page. We captured the admin's session cookie and logged in as admin.",
				"Account takeover confirmed: the victim's e-mail was replaced and the login worked.",
				"The injected template ran on the server: uid=33(www-data) gid=33(www-data)",
			},
			[]string{
				"alert(document.cookie) fired in the admin panel",
				"This could lead to account takeover of an admin.",
				"The script was loaded from a third-party source and executed for every resource.",
				"No account takeover was achieved.",
			}},
		{"Reflected XSS in search", "medium", "high",
			[]string{
				"The victim's browser sent the request and we captured the session cookie: sid=9f2c",
				"Session hijacking confirmed: the stolen cookie returned the victim's profile.",
			},
			[]string{
				"<script>alert(document.cookie)</script> executed",
				"An attacker could steal the session cookie.",
				"The session cookie has the HttpOnly flag, so the cookie was not stolen.",
				"Set-Cookie: session=abc; HttpOnly",
			}},
		{"DOM XSS via the location hash", "medium", "high",
			[]string{"Access token exfiltrated to our listener: GET /?t=" + jwt},
			[]string{"alert(1) fired", "localStorage holds an access token that may be exfiltrated."}},
		{"CSRF on the profile form", "medium", "high",
			[]string{
				"The forged form was submitted from another origin and the password was changed; the old one no longer works.",
				"After the victim opened the page the email address was updated to attacker@example.com.",
				"The cross-site request created a new admin user.",
			},
			[]string{
				"The form has a password field and no token.",
				"The display name was updated from another origin.",
				"The password was not changed because the current one is required.",
			}},
		{"Information disclosure in /config.js", "medium", "high",
			[]string{
				"GET /config.js returned the production database credentials",
				"DB_PASSWORD=Sup3rS3cretValue",
				`{"stripe_secret_key": "sk_test_abcdefgh12345678"}`,
				"AKIAIOSFODNN7EXAMPLE is in the response",
				"DATABASE_URL: postgres://app:hunter22@db.internal/app",
			},
			[]string{
				"The page shows the framework's version and a csrf_token=abcdef123456",
				"The form asks for a password and an API key.",
				"The class name of the element is classname-password",
				"No credentials were exposed.",
				"DB_PASSWORD=****************",
			}},
		{"SSRF in the image proxy", "high", "critical",
			[]string{
				`The proxy answered with {"AccessKeyId": "ASIA...", "SecretAccessKey": "..."}`,
				"We retrieved the temporary IAM credentials of the instance role.",
				"The request reached an internal admin service and gave remote code execution.",
			},
			[]string{
				"GET /proxy?url=http://169.254.169.254/latest/meta-data/ timed out",
				"The site is behind Cloudflare. The callback was received from the server.",
				"The cloud metadata address is not reachable, so no credentials were retrieved.",
				"The resource was fetched from the source we gave.",
			}},
		{"IDOR on /api/orders/{id}", "high", "critical",
			[]string{
				"By counting up the id we downloaded 12,431 customer records.",
				"The endpoint has no limit: we extracted the data of all users.",
				"With the changed user id we obtained full admin access.",
			},
			[]string{
				"Account A read the order of account B, including the full address.",
				"GET /api/orders/10452 returned 200 for another user's account.",
				"The token of user A was accepted for another user's order.",
				"All users could be affected.",
			}},
		{"Path traversal in the download endpoint", "high", "critical",
			[]string{
				"contents of /etc/shadow:\nroot:$6$abc$def:19000:0:99999:7:::",
				"The included log file gave command execution: uid=33(www-data)",
				"The same parameter gives an arbitrary file write.",
			},
			[]string{
				"../../../../etc/passwd returned root:x:0:0:root:/root:/bin/bash",
				"/etc/shadow: permission denied",
				"/proc/self/environ was returned",
			}},
		{"Authentication bypass in the login form", "high", "critical",
			[]string{
				`The answer is {"user": "root@example.com", "role": "admin"}`,
				"Without a password we logged in as an administrator.",
				"With no valid session token we obtained full admin access.",
				"We accessed the admin dashboard without a session.",
			},
			[]string{
				"The request without a password returned 200 and a normal user's profile.",
				"The admin dashboard is not reachable this way.",
				"The root path of the API answered.",
				"No admin session and no account takeover.",
			}},
		{"CORS reflects any origin with credentials", "low", "high",
			[]string{
				"Our page on another origin read the response and captured the victim's API session token.",
				"The access token was exfiltrated from https://evil.example to our listener.",
			},
			[]string{
				"fetch('https://api.example.com/me', {credentials: 'include'}).then(r => r.text())",
				"Access-Control-Allow-Credentials: true. Cookies are sent with the request.",
				"This allows an attacker to steal the session token.",
			}},
		{"Open redirect in the login flow", "low", "high",
			[]string{
				"HTTP/1.1 302 Found\nLocation: https://evil.example/cb?code=4f9a1c",
				"The OAuth authorization code was delivered to our server.",
			},
			[]string{
				"Location: https://evil.example/",
				"It can be chained with OAuth to steal a token.",
				"GET /login?next=https://evil.example&token=1 redirects",
			}},
		{"CRLF injection in the lang parameter", "low", "high",
			[]string{
				"The poisoned response was stored in the cache and served to a second client: cache was poisoned.",
				"The injected body contained a script and the script executed in the browser.",
			},
			[]string{
				"%0d%0aSet-Cookie:%20a=b adds a header (header injection)",
				"It could be used for XSS or cache poisoning.",
			}},
	} {
		check := func(proof, want string) {
			t.Helper()
			if got, _ := classifySeverity(tc.title, "", "critical", proof); got != want {
				t.Errorf("%s\n  proof %q\n  severity = %s, want %s", tc.title, proof, got, want)
			}
		}
		for _, proof := range tc.proven {
			check(proof, tc.lifted)
		}
		for _, proof := range append(tc.unproven, "", "some proof") {
			check(proof, tc.capped)
		}
	}
}

// The proof lifts the cap of the kind it belongs to, nothing else.
func TestProvenImpactKeepsTheClaimedSeverity(t *testing.T) {
	if got, _ := classifySeverity("SSRF in the image proxy", "", "medium", "We retrieved the temporary IAM credentials."); got != "medium" {
		t.Errorf("severity = %s, want the claimed medium", got)
	}
	if got, _ := classifySeverity("Clickjacking on the login page", "", "critical", "Account takeover confirmed."); got != "low" {
		t.Errorf("clickjacking = %s, want low", got)
	}
}
