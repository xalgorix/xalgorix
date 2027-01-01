package terminal

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

func TestAppendCommandArgPlacement(t *testing.T) {
	const x = "--flag 1"
	cases := []struct {
		name, in, want string
	}{
		{"plain command", "curl -s http://t/", "curl -s http://t/ --flag 1"},
		{"whole command in a subshell", "(curl -s http://t/)", "(curl -s http://t/ --flag 1)"},
		{"subshell with a trailing space", "(curl -s http://t/) ", "(curl -s http://t/ --flag 1) "},
		{"subshell with redirections", "(curl -s http://t/) 2>&1", "(curl -s http://t/ --flag 1) 2>&1"},
		{"subshell redirected to a quoted file", `(curl -s http://t/) > "out file.txt" 2>/dev/null`, `(curl -s http://t/ --flag 1) > "out file.txt" 2>/dev/null`},
		{"subshell with inner spaces", "( curl -s http://t/ )", "( curl -s http://t/ --flag 1 )"},
		{"nested subshells", "( (curl -s http://t/) )", "( (curl -s http://t/ --flag 1) )"},
		{"timed subshell", "time (curl -s http://t/)", "time (curl -s http://t/ --flag 1)"},
		{"time -p subshell", "time -p (curl -s http://t/)", "time -p (curl -s http://t/ --flag 1)"},
		{"negated subshell", "! (curl -s http://t/)", "! (curl -s http://t/ --flag 1)"},
		{"subshell as a loop body", " do (curl -s http://t/$u) ", " do (curl -s http://t/$u --flag 1) "},
		{"subshell as a condition", "if (curl -s http://t/) >/dev/null", "if (curl -s http://t/ --flag 1) >/dev/null"},
		{"subshell in a group", "{ (curl -s http://t/)", "{ (curl -s http://t/ --flag 1)"},
		{"other words before the paren", "echo (curl -s http://t/)", "echo (curl -s http://t/) --flag 1"},
		{"quoted paren inside the subshell", `(curl -s "http://t/a)b")`, `(curl -s "http://t/a)b" --flag 1)`},
		{"command substitution inside the subshell", "(curl -s $(cat url.txt))", "(curl -s $(cat url.txt) --flag 1)"},
		{"subshell before a comment", "(curl -s http://t/) # check", "(curl -s http://t/ --flag 1) # check"},
		{"closing paren of an enclosing subshell", " curl -s http://t/)", " curl -s http://t/ --flag 1)"},
		{"quoted parens are not a subshell", "curl -s -d '(x)' http://t/", "curl -s -d '(x)' http://t/ --flag 1"},
		{"end of options", "curl -s -- http://t/", "curl -s --flag 1 -- http://t/"},
		{"end of options in a subshell", "(curl -s -- http://t/) 2>&1", "(curl -s --flag 1 -- http://t/) 2>&1"},
		{"wrapper's end of options", "sudo -- curl -s http://t/", "sudo -- curl -s http://t/ --flag 1"},
		{"wrapper's and command's end of options", "sudo -- curl -s -- http://t/", "sudo -- curl -s --flag 1 -- http://t/"},
		{"timeout wrapper", "timeout 30 curl -s -- http://t/", "timeout 30 curl -s --flag 1 -- http://t/"},
		{"quoted double dash is data", `curl -s -d 'a -- b' http://t/`, `curl -s -d 'a -- b' http://t/ --flag 1`},
		{"double dash in a URL is data", "curl -s http://t/?q=--", "curl -s http://t/?q=-- --flag 1"},
		{"long option is not end of options", "curl -s --compressed http://t/", "curl -s --compressed http://t/ --flag 1"},
		{"double dash in a comment", "curl -s http://t/ # -- note", "curl -s http://t/ --flag 1 # -- note"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := appendCommandArg(tc.in, x); got != tc.want {
				t.Errorf("appendCommandArg(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestCapRewritesPlaceFlagsInsideSubshells(t *testing.T) {
	cases := []struct {
		name string
		got  string
		want string
	}{
		{"curl in a subshell piped on", CapHTTPRequestTimeout("(curl -s http://t/) | head -5"),
			"(curl -s http://t/ --connect-timeout 10 --max-time 180 --show-error) | head -5"},
		{"curl in a subshell with end of options", CapHTTPRequestTimeout("(curl -sk -- https://t/) 2>&1 | head"),
			"(curl -sk --connect-timeout 10 --max-time 180 --show-error -- https://t/) 2>&1 | head"},
		{"ffuf in a subshell", CapDirbusterRuntime("(ffuf -u http://t/FUZZ -w w.txt) 2>&1 | tail -5"),
			"(ffuf -u http://t/FUZZ -w w.txt -maxtime 180 -noninteractive) 2>&1 | tail -5"},
		{"multi-command subshell keeps working", CapHTTPRequestTimeout("(cd d && curl -s http://t/)"),
			"(cd d && curl -s http://t/ --connect-timeout 10 --max-time 180 --show-error)"},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s\n got: %q\nwant: %q", tc.name, tc.got, tc.want)
		}
	}
}

// Every rewritten command must still parse. A flag appended after the ")" of
// "(curl ...)" made bash refuse the whole command with a syntax error.
func TestCapHTTPRequestTimeoutKeepsShellSyntax(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not available")
	}
	for _, command := range []string{
		"(curl -s http://t/)",
		"(curl -s http://t/) | head -5",
		"(curl -s http://t/) 2>&1 | head",
		`(curl -s http://t/) > "out file.txt"`,
		"time (curl -s http://t/)",
		"! (curl -s http://t/) && echo down",
		"( (curl -s http://t/) )",
		"(curl -s -- http://t/) 2>&1",
		"(cd /tmp && curl -s http://t/; curl -s http://t/b) | sort",
		"for u in a b; do (curl -s http://t/$u) & done; wait",
	} {
		if err := exec.Command("bash", "-n", "-c", command).Run(); err != nil {
			t.Fatalf("precondition: %q does not parse: %v", command, err)
		}
		rewritten := CapHTTPRequestTimeout(command)
		if out, err := exec.Command("bash", "-n", "-c", rewritten).CombinedOutput(); err != nil {
			t.Errorf("%q became %q, which does not parse: %v\n%s", command, rewritten, err, out)
		}
	}
}

// The real runner against a real curl: a subshell-wrapped request still runs,
// and a request with "--" goes out once, to the URL given. With the flags after
// "--", curl also requested "--connect-timeout", "10", "--max-time", "180" and
// "--show-error" as URLs.
func TestRunShellCurlInSubshellAndAfterEndOfOptions(t *testing.T) {
	for _, bin := range []string{"curl", "bash", "head"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not available", bin)
		}
	}
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "PONG-BODY")
	}))
	defer srv.Close()

	sc := scanctx.New("term-curl-subshell", t.TempDir())
	sc.Terminal.SetWorkDir(sc.ScanDir)
	scanctx.Activate(sc)
	defer func() {
		CleanupContext(sc.ID)
		scanctx.Deactivate(sc.ID)
	}()

	for _, command := range []string{
		"(curl -s " + srv.URL + "/) | head -c 100",
		"(curl -s " + srv.URL + "/) 2>&1",
		"curl -s -- " + srv.URL + "/",
		"(curl -s -- " + srv.URL + "/) 2>&1 | head -5",
	} {
		hits.Store(0)
		out, _ := runShellInternal(sc.ID, command)
		if !strings.Contains(out, "PONG-BODY") {
			t.Errorf("%s: body missing from output:\n%s", command, out)
		}
		if strings.Contains(out, "syntax error") || strings.Contains(out, "curl: (") {
			t.Errorf("%s: the rewritten command failed:\n%s", command, out)
		}
		if n := hits.Load(); n != 1 {
			t.Errorf("%s: the server got %d requests, want 1", command, n)
		}
	}
}
