package terminal

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
		// A "--" of a command the tool's arguments run is not the tool's.
		{"double dash in a command substitution", "nuclei -u http://t/ -H Cookie:$(cat -- c.txt)", "nuclei -u http://t/ -H Cookie:$(cat -- c.txt) --flag 1"},
		{"double dash in a process substitution", "ffuf -w <(grep -v -- '^#' w.txt) -u http://t/FUZZ", "ffuf -w <(grep -v -- '^#' w.txt) -u http://t/FUZZ --flag 1"},
		{"double dash in backticks", "curl -s -H X-Tok:`cat -- tok` http://t/", "curl -s -H X-Tok:`cat -- tok` http://t/ --flag 1"},
		{"double dash in a substitution that is the URL", "curl -s $(printf -- 'http://t/')", "curl -s $(printf -- 'http://t/') --flag 1"},
		{"double dash after a substitution", "curl -s -b $(cat -- c.txt) -- http://t/", "curl -s -b $(cat -- c.txt) --flag 1 -- http://t/"},
		{"escaped blank before double dash", `curl -s -G -d q=a\ -- http://t/`, `curl -s -G -d q=a\ -- http://t/ --flag 1`},
		{"here-string double dash", "curl -s http://t/ <<< --", "curl -s http://t/ <<< -- --flag 1"},
		{"ANSI-C quoted text", `curl -s -H $'X: \'' -d ' -- ' http://t/`, `curl -s -H $'X: \'' -d ' -- ' http://t/ --flag 1`},
		{"double dash after a line continuation", "curl -s \\\n-- http://t/", "curl -s \\\n--flag 1 -- http://t/"},
		// The end of a subshell that opened in an earlier simple command.
		{"enclosing paren with redirections", " curl -s http://t/) 2>&1", " curl -s http://t/ --flag 1) 2>&1"},
		{"enclosing parens with redirections between", " curl -s http://t/) 2>&1 )", " curl -s http://t/ --flag 1) 2>&1 )"},
		{"case pattern is not an enclosing paren", "  curl) curl -s http://t/", "  curl) curl -s http://t/ --flag 1"},
		{"parenthesised case pattern is not a subshell", "  (curl) curl -s http://t/", "  (curl) curl -s http://t/ --flag 1"},
		{"subshell inside one that closes later", "( (curl -s http://t/) ", "( (curl -s http://t/ --flag 1) "},
		{"ANSI-C quote inside a subshell", `(curl -s $'it\'s' http://t/) 2>&1`, `(curl -s $'it\'s' http://t/ --flag 1) 2>&1`},
		// The command runs inside an assigned substitution.
		{"assigned command substitution", "x=$( curl -s http://t/ )", "x=$( curl -s http://t/ --flag 1 )"},
		{"assigned backticks", "x=` curl -s http://t/ `", "x=` curl -s http://t/ --flag 1 `"},
		{"assignments before it", "a=1 x=$( curl -s http://t/ ) 2>/dev/null", "a=1 x=$( curl -s http://t/ --flag 1 ) 2>/dev/null"},
		{"quoted assigned substitution", `x="$( curl -s http://t/ )"`, `x="$( curl -s http://t/ --flag 1 )"`},
		{"variable in an earlier assignment", "a=$HOME b=${HOME}x x=$( curl -s http://t/ )", "a=$HOME b=${HOME}x x=$( curl -s http://t/ --flag 1 )"},
		{"command after the assignment", "x=$( curl -s http://t/a ) curl -s http://t/b", "x=$( curl -s http://t/a ) curl -s http://t/b --flag 1"},
		// Quoted text nests: quotes inside "$(...)" do not end the string.
		{"double dash in nested quotes", `curl -s -d "$(printf '{"q":"%s"}' "1 -- x")" http://t/`, `curl -s -d "$(printf '{"q":"%s"}' "1 -- x")" http://t/ --flag 1`},
		{"double dash in a quoted substitution", `curl -s -H "X: $(echo " -- ")" http://t/`, `curl -s -H "X: $(echo " -- ")" http://t/ --flag 1`},
		{"escaped quote in double quotes", `curl -s -d "a\" -- b" http://t/`, `curl -s -d "a\" -- b" http://t/ --flag 1`},
		{"paren in nested quotes inside a subshell", `(curl -s -d "$(printf '%s' ")")" http://t/) 2>&1`, `(curl -s -d "$(printf '%s' ")")" http://t/ --flag 1) 2>&1`},
		{"double dash in a parameter default", "curl -s ${U:- -- } http://t/", "curl -s ${U:- -- } http://t/ --flag 1"},
		// A ")" inside ${...} closes nothing.
		{"paren in a suffix pattern", "curl -s http://t/${p%)}", "curl -s http://t/${p%)} --flag 1"},
		{"paren in a prefix pattern", "curl -s http://t/${p#)} -o out", "curl -s http://t/${p#)} -o out --flag 1"},
		{"paren in a replacement pattern", "curl -s http://t/${p//)/%29} -o out", "curl -s http://t/${p//)/%29} -o out --flag 1"},
		{"nested quotes in a quoted default", `curl -s "${U:-"a -- b"}" http://t/`, `curl -s "${U:-"a -- b"}" http://t/ --flag 1`},
		{"single quotes pair in a quoted default", `curl -s "${U:-'a b'}" -- http://t/`, `curl -s "${U:-'a b'}" --flag 1 -- http://t/`},
		{"double quote inside single quotes in a quoted default", `curl -s "${U:-'x"y'}" -- http://t/`, `curl -s "${U:-'x"y'}" --flag 1 -- http://t/`},
		{"subshell in a brace group", "{ (curl -s http://t/) }", "{ (curl -s http://t/ --flag 1) }"},
		{"quoted case pattern with a blank", `  "curl x") curl -s http://t/`, `  "curl x") curl -s http://t/ --flag 1`},
		// A ")" closing a substitution opened earlier, with the outer command going on.
		{"process substitution closed before another", " curl -s http://t/a) <(curl -s http://t/b)", " curl -s http://t/a --flag 1) <(curl -s http://t/b)"},
		{"command substitution closed before more words", " curl -s http://t/a) more", " curl -s http://t/a --flag 1) more"},
		{"enclosing paren before a brace", " curl -s http://t/) }", " curl -s http://t/ --flag 1) }"},
		{"enclosing paren before a brace, no arguments", " curl) }", " curl --flag 1) }"},
		{"double dash in backticks in double quotes", "curl -s -H \"X: `echo \" -- \"`\" http://t/", "curl -s -H \"X: `echo \" -- \"`\" http://t/ --flag 1"},
		// A keyword may follow a subshell condition or body.
		{"subshell condition before then", "if (curl -s http://t/) then echo up", "if (curl -s http://t/ --flag 1) then echo up"},
		{"subshell condition before do", "while (curl -s http://t/) do break", "while (curl -s http://t/ --flag 1) do break"},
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
		{"multi-command subshell with redirections", CapHTTPRequestTimeout("(cd d && curl -s http://t/) 2>&1 | head"),
			"(cd d && curl -s http://t/ --connect-timeout 10 --max-time 180 --show-error) 2>&1 | head"},
		{"two requests in a subshell with redirections", CapHTTPRequestTimeout("(curl -s http://t/a; curl -s http://t/b) 2>&1"),
			"(curl -s http://t/a --connect-timeout 10 --max-time 180 --show-error; curl -s http://t/b --connect-timeout 10 --max-time 180 --show-error) 2>&1"},
		{"subshell inside a multi-command subshell", CapHTTPRequestTimeout("( (curl -s http://t/) && echo ok )"),
			"( (curl -s http://t/ --connect-timeout 10 --max-time 180 --show-error) && echo ok )"},
		{"ffuf wordlist from a process substitution", CapDirbusterRuntime("ffuf -w <(grep -v -- '^#' w.txt) -u http://t/FUZZ"),
			"ffuf -w <(grep -v -- '^#' w.txt) -u http://t/FUZZ -maxtime 180 -noninteractive"},
		{"curl cookie from a command substitution", CapHTTPRequestTimeout("curl -s -b $(cat -- c.txt) http://t/"),
			"curl -s -b $(cat -- c.txt) http://t/ --connect-timeout 10 --max-time 180 --show-error"},
		{"curl in an assigned substitution", CapHTTPRequestTimeout("x=$( curl -s http://t/ ); echo \"$x\""),
			"x=$( curl -s http://t/ --connect-timeout 10 --max-time 180 --show-error ); echo \"$x\""},
		{"parenthesised case pattern", CapHTTPRequestTimeout("case x in\n  (curl) curl -s http://t/ ;;\nesac"),
			"case x in\n  (curl) curl -s http://t/ --connect-timeout 10 --max-time 180 --show-error ;;\nesac"},
		{"case pattern", CapHTTPRequestTimeout("case x in\n  curl) curl -s http://t/ ;;\nesac"),
			"case x in\n  curl) curl -s http://t/ --connect-timeout 10 --max-time 180 --show-error ;;\nesac"},
		{"two process substitutions", CapHTTPRequestTimeout("diff <(cd . && curl -s http://t/a) <(curl -s http://t/b)"),
			"diff <(cd . && curl -s http://t/a --connect-timeout 10 --max-time 180 --show-error) <(curl -s http://t/b)"},
		{"JSON body with a SQL comment", CapHTTPRequestTimeout(`curl -s -d "$(printf '{"q":"%s"}' "1 OR 1=1 -- ")" http://t/`),
			`curl -s -d "$(printf '{"q":"%s"}' "1 OR 1=1 -- ")" http://t/ --connect-timeout 10 --max-time 180 --show-error`},
		{"quoted assigned substitution", CapHTTPRequestTimeout(`x="$( curl -s http://t/ )"; echo "$x"`),
			`x="$( curl -s http://t/ --connect-timeout 10 --max-time 180 --show-error )"; echo "$x"`},
		{"URL trimmed of a paren in a loop", CapHTTPRequestTimeout("for u in $(cat urls.txt); do curl -s ${u%)}; done"),
			"for u in $(cat urls.txt); do curl -s ${u%)} --connect-timeout 10 --max-time 180 --show-error; done"},
		{"paren pattern inside a multi-command subshell", CapHTTPRequestTimeout("(cd . && curl -s http://t/${p//)/%29}) 2>&1"),
			"(cd . && curl -s http://t/${p//)/%29} --connect-timeout 10 --max-time 180 --show-error) 2>&1"},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s\n got: %q\nwant: %q", tc.name, tc.got, tc.want)
		}
	}
}

// Deeply nested or unclosed subshells, which only a pathological command has,
// must not make the rewrite slow: every level looked into rescans the command.
func TestAppendCommandArgPathologicalNestingIsFast(t *testing.T) {
	unclosed := strings.Repeat("( ", 16*1024) + "curl -s http://t/"
	balanced := strings.Repeat("( ", 8*1024) + "curl -s http://t/" + strings.Repeat(" )", 8*1024)
	start := time.Now()
	for _, command := range []string{unclosed, balanced} {
		if got := appendCommandArg(command, "--flag 1"); !strings.Contains(got, "--flag 1") {
			t.Fatalf("flag dropped from a %d-byte command", len(command))
		}
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("rewriting took %s", elapsed)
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
		"(cd /tmp && curl -s http://t/) 2>&1 | head",
		"(curl -s http://t/a; curl -s http://t/b) 2>&1",
		"( (curl -s http://t/) && echo ok )",
		"case x in\n  (curl) curl -s http://t/ ;;\nesac",
		`(curl -s $'it\'s' http://t/) 2>&1`,
		"diff <(cd /tmp && curl -s http://t/a) <(curl -s http://t/b)",
		"{ (cd /tmp && curl -s http://t/) }",
		"if (curl -s http://t/) then echo up; fi",
		"while (curl -s http://t/) do break; done",
		"for u in a; do (curl -s http://t/$u) done",
		"{ (curl -s http://t/) }",
		"case x in\n  \"curl x\") curl -s http://t/ ;;\nesac",
		"(cd /tmp && curl -s http://t/${p//)/%29}) 2>&1",
		`curl -s "${U:-'a b'}" -- http://t/`,
		`curl -s "${U:-'x"y'}" -- http://t/`,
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
		"(cd . && curl -s " + srv.URL + "/) 2>&1 | head -5",
		"x=$( curl -s " + srv.URL + "/ ); echo \"got:$x\"",
		"x=\"$( curl -s " + srv.URL + "/ )\"; echo \"got:$x\"",
	} {
		// Check the rewrite before running it: with the flags after "--",
		// curl tries "10" and "180" as hosts without a connect timeout and
		// the command hangs for minutes instead of failing.
		rewritten := CapHTTPRequestTimeout(command)
		if i := strings.LastIndex(rewritten, " -- "); i >= 0 && strings.Contains(rewritten[i:], "--connect-timeout") {
			t.Errorf("%s: flags placed after --: %s", command, rewritten)
			continue
		}
		hits.Store(0)
		out, _ := runShellWithContext(sc.ID, command)
		if !strings.Contains(out, "PONG-BODY") {
			t.Errorf("%s: body missing from output:\n%s", command, out)
		}
		if strings.Contains(out, "syntax error") || strings.Contains(out, "curl: (") || strings.Contains(out, "command not found") {
			t.Errorf("%s: the rewritten command failed:\n%s", command, out)
		}
		if n := hits.Load(); n != 1 {
			t.Errorf("%s: the server got %d requests, want 1", command, n)
		}
	}
}
