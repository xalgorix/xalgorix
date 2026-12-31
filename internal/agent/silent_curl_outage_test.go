package agent

import (
	"net"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/tools/terminal"
)

// runShell runs a command with bash in dir and returns stdout and stderr
// together, like terminal_execute shows them.
func runShell(t *testing.T, dir, command string) string {
	t.Helper()
	cmd := exec.Command("bash", "-c", command)
	cmd.Dir = dir
	out, _ := cmd.CombinedOutput()
	return string(out)
}

// silentListener accepts connections and never answers, so curl runs into
// its time limit and exits 28, as against the filtered target of issue #1065.
func silentListener(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var held []net.Conn
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
		for _, c := range held {
			_ = c.Close()
		}
	})
	return ln.Addr().(*net.TCPAddr).Port
}

func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// TestSilentCurlTimeoutsBuildTheOutageStreak replays the loop of issue #1065:
// two silent curl commands against a target that never answers, alternated.
// As the model wrote them they print only "exit=28" and a head error, which
// the outage detector cannot read, so the streak never grew past one and the
// 10-minute target_unresponsive stop never armed. As the terminal runs them
// (with --show-error added) every call extends the streak.
func TestSilentCurlTimeoutsBuildTheOutageStreak(t *testing.T) {
	for _, bin := range []string{"curl", "bash", "head"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not available", bin)
		}
	}
	dir := t.TempDir()
	port := strconv.Itoa(silentListener(t))
	// -m 1 keeps the test fast; the scan's calls hit the injected
	// --connect-timeout instead, with the same exit code 28.
	commands := []string{
		`curl -sk -m 1 --max-redirs 5 -D h443.txt -o body443.html http://127.0.0.1:` + port + `/a ; echo "exit=$?"; head -c 2000 body443.html`,
		`curl -sk -m 1 --max-redirs 5 -D h80.txt -o body80.html http://127.0.0.1:` + port + `/b ; echo "exit=$?"; head -c 2000 body80.html`,
	}

	asWritten := NewScanState()
	asRun := NewScanState()
	for i := 0; i < 4; i++ {
		command := commands[i%2]
		raw := runShell(t, dir, command)
		if !strings.Contains(raw, "exit=28") || strings.Contains(raw, "curl: (") {
			t.Fatalf("precondition: silent curl printed %q, want exit=28 and no curl error line", raw)
		}
		hookTargetHealthDetector(asWritten, map[string]string{
			"tool_name": "terminal_execute", "command": command, "output": raw,
		})

		rewritten := runShell(t, dir, terminal.CapHTTPRequestTimeout(command))
		if !strings.Contains(rewritten, "curl: (28)") {
			t.Fatalf("rewritten command printed %q, want curl's timeout line", rewritten)
		}
		hookTargetHealthDetector(asRun, map[string]string{
			"tool_name": "terminal_execute", "command": command, "output": rewritten,
		})
	}
	if asWritten.ConsecutiveTargetErrors != 0 {
		t.Fatalf("precondition: the silent output counted as %d failures; the bug is that it counts as none", asWritten.ConsecutiveTargetErrors)
	}
	if asRun.ConsecutiveTargetErrors != 4 {
		t.Fatalf("ConsecutiveTargetErrors = %d after 4 timed-out calls, want 4", asRun.ConsecutiveTargetErrors)
	}
	if asRun.TargetUnresponsiveSince.IsZero() {
		t.Fatal("the first timeout must stamp TargetUnresponsiveSince")
	}
}

// Every curl timeout is exit code 28; some of its messages contain neither
// "connection timed out" nor "operation timed out".
func TestHookTargetHealthDetectorCountsEveryCurlTimeout(t *testing.T) {
	for _, line := range []string{
		"curl: (28) Resolving timed out after 10000 milliseconds",
		"curl: (28) SSL connection timeout",
		"curl: (28) Connection timed out after 10001 milliseconds",
		"curl: (28) Failed to connect to t port 443 after 10002 ms: Timeout was reached",
	} {
		state := NewScanState()
		hookTargetHealthDetector(state, map[string]string{
			"tool_name": "terminal_execute",
			"command":   "curl -sk https://t/ -o body.html",
			"output":    "exit=28\n" + line + "\nhead: cannot open 'body.html' for reading: No such file or directory\n[exit code: 1]",
		})
		if state.ConsecutiveTargetErrors != 1 {
			t.Errorf("%q: ConsecutiveTargetErrors = %d, want 1", line, state.ConsecutiveTargetErrors)
		}
	}
}

// A verbose curl piped into head hides curl's exit code, and -s hides its
// error line. The "* ..." lines of a request that never connected must not
// count as a completed HTTP probe (issue #1065).
func TestReconHTTPProbeIgnoresVerboseConnectFailures(t *testing.T) {
	for _, bin := range []string{"curl", "bash", "head"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not available", bin)
		}
	}
	dir := t.TempDir()
	cases := []struct {
		name    string
		command string
	}{
		{"refused", "curl -skv http://127.0.0.1:" + strconv.Itoa(closedPort(t)) + "/ 2>&1 | head -60"},
		{"timed out", "curl -skv -m 1 http://127.0.0.1:" + strconv.Itoa(silentListener(t)) + "/ 2>&1 | head -60"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The raw command, as in the issue; --show-error would add a
			// "curl: (N)" line, which the older marker already caught.
			out := runShell(t, dir, tc.command)
			if !strings.Contains(out, "* ") || strings.Contains(out, "curl: (") {
				t.Fatalf("precondition: verbose output %q, want * lines and no curl error line", out)
			}
			state := NewScanState()
			hookReconResultTracker(state, map[string]string{
				"tool_name": "terminal_execute", "command": tc.command, "output": out,
			})
			if state.ReconCoverage.HTTPProbed {
				t.Fatalf("a request that never connected completed the HTTP probe; output:\n%s", out)
			}
			if state.ReconCoverage.FailedAttempts[reconDimHTTP] != 1 {
				t.Fatalf("FailedAttempts[%s] = %d, want 1", reconDimHTTP, state.ReconCoverage.FailedAttempts[reconDimHTTP])
			}
		})
	}

	// A verbose probe that got an answer still completes the dimension.
	state := NewScanState()
	hookReconResultTracker(state, map[string]string{
		"tool_name": "terminal_execute",
		"command":   "curl -skv https://t.example/ 2>&1 | head -60",
		"output":    "*   Trying 192.0.2.1:443...\n* Connected to t.example (192.0.2.1) port 443\n> GET / HTTP/2\n< HTTP/2 200\n< content-type: text/html\n<html></html>",
	})
	if !state.ReconCoverage.HTTPProbed {
		t.Fatal("a verbose probe with an HTTP answer must complete the HTTP probe")
	}
}

// Skill documents and searches describe technologies; they are no sign of
// what the target runs. "java" must also not match "javascript".
func TestHookTechDetectorReadsOnlyTargetOutput(t *testing.T) {
	skill := "Encode output with the OWASP Java Encoder. In JavaScript contexts use JSON.stringify. Spring and Django apps ..."
	for _, tool := range []string{"read_skill", "search_skills", "web_search", "add_note", "report_vulnerability"} {
		state := NewScanState()
		hookTechDetector(state, map[string]string{"tool_name": tool, "output": skill})
		if len(state.DetectedTechs) != 0 {
			t.Errorf("%s output detected %v", tool, state.DetectedTechs)
		}
	}

	state := NewScanState()
	hookTechDetector(state, map[string]string{
		"tool_name": "terminal_execute",
		"output":    `HTTP/2 200` + "\n" + `<script type="text/javascript" src="/app.js"></script>`,
	})
	if state.DetectedTechs["java"] {
		t.Fatal(`"javascript" in a page must not detect java`)
	}

	for _, out := range []string{
		"java.lang.NullPointerException\n\tat com.example.Api.get(Api.java:42)",
		"Server: Apache-Coyote/1.1\nX-Powered-By: Servlet/3.1",
		"Set-Cookie: JSESSIONID=abc; Path=/",
		"Content-Type: application/java-archive",
	} {
		state := NewScanState()
		hookTechDetector(state, map[string]string{"tool_name": "terminal_execute", "output": out})
		if !state.DetectedTechs["java"] {
			t.Errorf("%q: java not detected", out)
		}
	}

	// Target data saved earlier is still read.
	state = NewScanState()
	hookTechDetector(state, map[string]string{"tool_name": "read_tool_output", "output": "Set-Cookie: JSESSIONID=abc"})
	if !state.DetectedTechs["java"] {
		t.Fatal("read_tool_output carries target responses and must still be read")
	}
}

// "; cat" and "| cat" chain the agent's own shell commands. They count as
// command injection only inside a value the command sends.
func TestCommandInjectionCoverageIgnoresShellChaining(t *testing.T) {
	notPayload := []string{
		`curl -sk -D tmp/h443.txt -o tmp/body443.html https://t/ ; echo "exit=$?"; cat tmp/h443.txt; head -c 2000 tmp/body443.html`,
		`curl -s https://t/ -o out.html; cat out.html`,
		`curl -s -o out.html https://t/x; cat out.html`,
		`curl -s https://t/x|cat -v`,
		`curl -s -H "Accept: */*" https://t/ | cat`,
		`curl -s "https://t/?a=1" | cat -A`,
		`curl -s https://t/?a=1 | cat -A`,
		`x=$(curl -s https://t/); cat <<< "$x"`,
		`curl -s --data "a=b" https://t/ > r.txt; cat r.txt`,
		`for u in a b; do curl -s https://t/$u -o o; cat o; done`,
		`echo exit=$?; cat h.txt`,
	}
	for _, command := range notPayload {
		if hasStr(detectedCommandVulnClasses(command), "cmdi") {
			t.Errorf("shell chaining counted as command injection: %s", command)
		}
	}

	payload := []string{
		`curl -s -d "host=127.0.0.1; cat /etc/passwd" https://t/ping`,
		`curl -s "https://t/ping?host=x|cat /etc/passwd"`,
		`curl -s --data-urlencode 'cmd=;cat /etc/passwd' https://t/run`,
		`curl -s -H 'Content-Type: application/json' -d '{"host":"1.1.1.1; cat /etc/passwd"}' https://t/ping`,
		`curl -s -H "X-Forwarded-For: 1.1.1.1; cat /etc/passwd" https://t/`,
		`curl -s "https://t/ping?ip=1;cat%20/flag"`,
		`curl -s "https://t/ping?ip=1;cat${IFS}/flag"`,
	}
	for _, command := range payload {
		if !hasStr(detectedCommandVulnClasses(command), "cmdi") {
			t.Errorf("command injection payload not counted: %s", command)
		}
	}

	// Requests sent by tools keep the plain markers: the whole text is the
	// request.
	if !hasStr(detectedVulnClasses(`POST /ping host=127.0.0.1 ; cat /etc/passwd`), "cmdi") {
		t.Fatal("a request carrying ; cat must still count as command injection")
	}

	// End to end through the result hook: the command from issue #1065.
	state := NewScanState()
	hookWorkTracker(state, map[string]string{
		"tool_name": "terminal_execute",
		"command":   notPayload[0],
	})
	if state.VulnClassesTested["cmdi"] {
		t.Fatal("the issue #1065 probe recorded command injection coverage")
	}
}
