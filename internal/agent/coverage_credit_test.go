package agent

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// trackCall does what the agent loop does for one tool call: the call is
// tracked first, its checks are credited from the result.
func trackCall(state *ScanState, args map[string]string) {
	hookWorkTracker(state, args)
	hookCoverageCredit(state, args)
}

func shellCall(command, output string) map[string]string {
	return map[string]string{"tool_name": "terminal_execute", "command": command, "output": output}
}

const cloudflareBlock = "HTTP/2 403 \nserver: cloudflare\n\n<!DOCTYPE html><title>Attention Required! | Cloudflare</title><h1>Sorry, you have been blocked</h1>"

// A command that was ended before it printed anything tested nothing.
func TestEndedCommandWithoutOutputIsNoTest(t *testing.T) {
	ended := "[TIMEOUT] Command killed after 30m0s. Use more targeted scans.\nPartial stdout:\n%s\nPartial stderr:\n"
	for output, want := range map[string]testOutcome{
		fmt.Sprintf(ended, ""):                       testNotRun,
		fmt.Sprintf(ended, "HTTP/1.1 200 OK\nfound"): testAnswered,
	} {
		args := map[string]string{"tool_name": "terminal_execute", "command": "sqlmap -u https://app.test/?id=1", "output": output}
		if got := outcomeOfTest(args); got != want {
			t.Errorf("%q: outcome %v, want %v", output, got, want)
		}
	}
}

func TestOutcomeOfTest(t *testing.T) {
	xss := `curl -si 'https://app.test/s?q=<script>alert(1)</script>'`
	native := func(output, failure string) map[string]string {
		return map[string]string{"tool_name": "http_request", "url": "https://app.test/s", "output": output, "error": failure}
	}
	python := func(output string) map[string]string {
		return map[string]string{"tool_name": "python_action", "code": "requests.get('https://app.test/s')", "output": output}
	}
	for name, tc := range map[string]struct {
		args map[string]string
		want testOutcome
	}{
		"page":                       {shellCall(xss, "HTTP/2 200 \n\n<html>"), testAnswered},
		"body only":                  {shellCall(xss, `{"error":"bad input"}`), testAnswered},
		"no output":                  {shellCall(xss, ""), testAnswered},
		"application says 403":       {shellCall(xss, "HTTP/2 403 \n\n{\"error\":\"forbidden\"}"), testAnswered},
		"status list":                {shellCall("for p in a b; do curl -so /dev/null -w '%{http_code}\\n' https://app.test/$p; done", "403\n403"), testAnswered},
		"server error":               {shellCall(xss, "HTTP/1.1 500 Internal Server Error"), testAnswered},
		"ssrf result":                {shellCall("curl -s 'https://app.test/f?url=http://127.0.0.1:22'", "connect: connection refused"), testAnswered},
		"missing file in the page":   {shellCall("curl -s 'https://app.test/f?p=../x'", "failed to open stream: No such file or directory"), testAnswered},
		"firewall page":              {shellCall(xss, cloudflareBlock), testRefused},
		"comparison, then firewall":  {shellCall("curl -si https://app.test/; "+xss, "HTTP/2 200 \n\nhome\n"+cloudflareBlock), testRefused},
		"most payloads got through":  {shellCall(xss, "HTTP/2 200 \nHTTP/2 200 \n"+cloudflareBlock), testAnswered},
		"firewall page with 200":     {shellCall(xss, "HTTP/2 200 \n\nRequest unsuccessful. Incapsula incident ID: 1"), testRefused},
		"gateway":                    {shellCall(xss, "HTTP/1.1 503 Service Unavailable"), testRefused},
		"no connection":              {shellCall(xss, "curl: (7) Failed to connect to app.test port 443: Connection refused"), testUnanswered},
		"one of two hosts down":      {shellCall(xss, "HTTP/1.1 200 OK\ncurl: (6) Could not resolve host: b.test"), testAnswered},
		"own limit, delay payload":   {shellCall("curl -m 5 'https://app.test/i?id=1+AND+SLEEP(10)'", "curl: (28) Operation timed out after 5001 milliseconds"), testAnswered},
		"own limit, no delay":        {shellCall("curl -m 5 'https://app.test/i?q=<script>'", "curl: (28) Operation timed out after 5001 milliseconds"), testUnanswered},
		"tool is missing":            {shellCall("dalfox url https://app.test/s", "zsh:1: command not found: dalfox"), testNotRun},
		"kept from the network":      {shellCall(xss, "[BLOCKED] Command not started: a proxy is required, and this machine cannot keep commands behind it, so the command could connect to the target directly. Nothing was sent."), testNotRun},
		"bad url":                    {shellCall(xss, "curl: (3) URL rejected: Malformed input to a URL function"), testNotRun},
		"scanner without connection": {shellCall("sqlmap -u 'https://app.test/i?id=1' --batch", "[CRITICAL] unable to connect to the target URL"), testUnanswered},
		"scanner after a retry":      {shellCall("sqlmap -u 'https://app.test/i?id=1' --batch", "[CRITICAL] connection timed out to the target URL\nall tested parameters do not appear to be injectable"), testAnswered},
		"native":                     {native("HTTP/1.1 200 OK\n\nbody", ""), testAnswered},
		"native, no connection":      {native("", "request failed: dial tcp: connect: connection refused"), testUnanswered},
		"native, bad arguments":      {native("", "invalid HTTP method: FOO"), testNotRun},
		"native, firewall":           {native(cloudflareBlock, ""), testRefused},
		"script":                     {python("200 1532"), testAnswered},
		"script, no connection":      {python("Traceback\nrequests.exceptions.ConnectionError: Max retries exceeded"), testUnanswered},
		"script, syntax error":       {python("  File \"x.py\", line 1\nSyntaxError: invalid syntax"), testNotRun},
	} {
		if got := outcomeOfTest(tc.args); got != tc.want {
			t.Errorf("%s: outcome %d, want %d", name, got, tc.want)
		}
	}
}

func TestOnlyAnAnsweredTestCounts(t *testing.T) {
	command := `curl -si 'https://app.test/s?q=<script>alert(1)</script>'`
	s := NewScanState()
	hookWorkTracker(s, map[string]string{"tool_name": "terminal_execute", "command": command})
	if endpointTestedForClass(s, "app.test/s", "xss") {
		t.Fatal("counted before the request was sent")
	}
	for _, output := range []string{"curl: (7) Failed to connect to app.test port 443", "zsh:1: command not found: curl", cloudflareBlock} {
		trackCall(s, shellCall(command, output))
		if endpointTestedForClass(s, "app.test/s", "xss") || s.VulnClassesTested["xss"] {
			t.Fatalf("counted although the application never saw it: %q", output)
		}
	}
	trackCall(s, shellCall(command, "HTTP/2 200 \n\n<html>"))
	if !endpointTestedForClass(s, "app.test/s", "xss") {
		t.Fatal("an answered test must count")
	}
}

// The model hears once per class that a firewall took the test, and the class
// may then be closed as refused.
func TestFirewallRefusalIsReportedOnce(t *testing.T) {
	s := NewScanState()
	s.UnreachableClaims = map[string]bool{"test-xss": true}
	a := &Agent{state: s}
	task := &Task{ID: "test-xss", Origin: "auto", VulnClass: "xss"}
	if a.unreachableClaimRejection(task, DispositionBlockedPolicy, "refused") == "" {
		t.Fatal("a class nobody tested cannot be closed as refused")
	}
	call := shellCall(`curl -si 'https://app.test/s?q=<script>'`, cloudflareBlock)
	first := hookCoverageCredit(s, call)
	if len(first.Directives) != 1 || !strings.Contains(first.Directives[0].Content, "this xss request") {
		t.Fatalf("the model was not told: %+v", first)
	}
	if again := hookCoverageCredit(s, call); len(again.Directives) != 0 {
		t.Error("told twice")
	}
	if got := a.unreachableClaimRejection(task, DispositionBlockedPolicy, "refused"); got != "" {
		t.Errorf("refused after a try, still rejected: %s", got)
	}
}

func TestReadingIsNotTesting(t *testing.T) {
	for command, want := range map[string][]string{
		`curl -s https://app.test/a | grep -i '<script'`:                                                   nil,
		`curl -s https://app.test/a -o /tmp/ssti.html; cat /tmp/ssti.html`:                                 nil,
		`curl -s https://app.test/a > '/tmp/xxe test.txt'`:                                                 nil,
		`curl -s https://app.test/a; id`:                                                                   nil,
		`curl -s https://app.test/a -b 's=1; id=5'`:                                                        nil,
		`echo "next: <script>"; curl -s https://app.test/a`:                                                nil,
		"# try <script> later\ncurl -s https://app.test/a":                                                 nil,
		`curl -s 'https://app.test/a?h=x;id'`:                                                              {"cmdi"},
		`curl -s 'https://app.test/a?h=x;grep root /etc/passwd'`:                                           {"path_traversal"},
		`curl -s 'https://app.test/a?q=<script>alert(1)</script>' -o /tmp/out.html`:                        {"xss"},
		`echo "<script>alert(1)</script>" > p.txt; ffuf -w p.txt -u 'https://app.test/a?q=FUZZ'`:           {"dirbusting", "xss"},
		`printf '%s' "' or 1=1--" | curl -s --data @- https://app.test/a`:                                  {"sqli"},
		`echo '{{7*7}}' | while read p; do curl -sG --data-urlencode "q=$p" https://app.test/a; done`:      {"ssti"},
		`curl -s 'https://app.test/post/1%20UNION%20SELECT%201,2--'`:                                       {"sqli"},
		`curl -s 'https://app.test/a?id=1+AND+1%3D1'`:                                                      {"sqli"},
		`curl -s 'https://app.test/a?q=%7B%7B9*9%7D%7D'`:                                                   {"ssti"},
		`curl -s 'https://app.test/a?h=x%3Bid'`:                                                            {"cmdi"},
		`curl -s 'https://app.test/a?u=http://x1.oast.live/'`:                                              {"ssrf"},
		`curl -s https://app.test/a -d '{"u":"http://127.0.0.1:22/"}'`:                                     {"ssrf"},
		`curl -s https://app.test/a -d '<!DOCTYPE r [<!ENTITY x SYSTEM "http://10.0.0.5/">]><r>&x;</r>'`:   {"ssrf", "xxe"},
		`curl -s https://app.test/a -d '<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>'`: {"xxe"},
		`cd ../recon && curl -s https://app.test/a`:                                                        nil,
		`curl -sI https://app.test/a | grep -i httponly`:                                                   {"cookie-security"},
		"python3 - <<'EOF'\nr('https://app.test/a', '<script>alert(1)</script>')\n# ' or 1=1\nEOF":         {"xss"},
	} {
		s := NewScanState()
		trackCall(s, shellCall(command, "HTTP/2 200 \n\nok"))
		var got []string
		for class := range s.VulnClassesTested {
			got = append(got, class)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s\n got %v, want %v", command, got, want)
		}
	}
}

// The answer is in the same map as the request. It is not part of it.
func TestTheAnswerIsNoTest(t *testing.T) {
	s := NewScanState()
	trackCall(s, map[string]string{"tool_name": "http_request", "url": "https://app.test/a", "output": "HTTP/1.1 200 OK\nSet-Cookie: a=b; HttpOnly\n\n<script>alert(1)</script>"})
	if len(s.VulnClassesTested) != 0 {
		t.Errorf("a plain request counts as %v", s.VulnClassesTested)
	}
}

// A payload in the path counts for the route it was aimed at.
func TestPathPayloadCountsForItsRoute(t *testing.T) {
	s := NewScanState()
	trackCall(s, shellCall(`curl -s "https://app.test/post/1%20UNION%20SELECT%201,2--"`, "HTTP/2 200 "))
	if !endpointTestedForClass(s, "app.test/post/1", "sqli") || endpointTestedForClass(s, "app.test/post/2", "sqli") {
		t.Errorf("coverage: %v", s.EndpointClassCoverage)
	}
	for endpoint, want := range map[string]string{"app.test/user/{id}": "app.test/user/{id}", "app.test/a/;id": "app.test/a", "/a/b": "/a/b", "app.test": "app.test", "app.test/%27": "app.test/"} {
		if got := payloadFreeRoute(endpoint); got != want {
			t.Errorf("%s: %s, want %s", endpoint, got, want)
		}
	}
}

func TestObjectAccessNeedsASecondObject(t *testing.T) {
	get := func(rest string) map[string]string {
		return shellCall("curl -s "+rest, "HTTP/2 200 \n\n{}")
	}
	for name, tc := range map[string]struct {
		calls []map[string]string
		want  bool
	}{
		"one object":           {[]map[string]string{get("https://app.test/orders/1")}, false},
		"the same object":      {[]map[string]string{get("https://app.test/orders/1"), get("https://app.test/orders/1")}, false},
		"OPTIONS":              {[]map[string]string{get("-X OPTIONS https://app.test/orders/1")}, false},
		"payload on one id":    {[]map[string]string{get("'https://app.test/item?id=1'"), get("'https://app.test/item?id=1%27'")}, false},
		"login in between":     {[]map[string]string{get("https://app.test/orders/1"), get("-b 'sid=abcdef1' https://app.test/orders/1")}, false},
		"other routes":         {[]map[string]string{get("https://app.test/orders/1"), get("https://app.test/users/2")}, false},
		"second object":        {[]map[string]string{get("https://app.test/orders/1"), get("https://app.test/orders/2")}, true},
		"second id in query":   {[]map[string]string{get("'https://app.test/orders?id=1'"), get("'https://app.test/orders?id=7'")}, true},
		"second id in body":    {[]map[string]string{get(`-d '{"user_id":5}' https://app.test/orders`), get(`-d '{"user_id":6}' https://app.test/orders`)}, true},
		"both in one command":  {[]map[string]string{get("https://app.test/orders/1 https://app.test/orders/2")}, true},
		"loop over numbers":    {[]map[string]string{shellCall("for i in $(seq 1 9); do curl -s https://app.test/orders/$i; done", "{}")}, true},
		"loop over page names": {[]map[string]string{shellCall("for i in a b; do curl -s https://app.test/orders/$i; done", "{}")}, false},
		"objects with names":   {[]map[string]string{get("https://app.test/users/alice"), get("https://app.test/users/bob")}, true},
		"an action, no object": {[]map[string]string{get("https://app.test/users/alice"), get("https://app.test/users/login")}, false},
		"another account":      {[]map[string]string{get("-b 'sid=aaaaaa1' https://app.test/orders/1"), get("-b 'sid=bbbbbb2' https://app.test/orders/1")}, true},
	} {
		s := NewScanState()
		for _, call := range tc.calls {
			trackCall(s, call)
		}
		if got := s.VulnClassesTested["idor"]; got != tc.want {
			t.Errorf("%s: idor tested = %v, want %v", name, got, tc.want)
		}
	}
}

// A command that was not started is no finished reconnaissance step either.
func TestCommandThatWasNotStartedIsAFailedReconStep(t *testing.T) {
	const output = "[BLOCKED] Command not started: a proxy is required, and this machine cannot keep commands behind it"
	for _, curl := range []bool{true, false} {
		if !reconRunFailed(output, curl) {
			t.Errorf("curl %v: counted as done", curl)
		}
	}
}
