package terminal

import (
	"net"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestCapHTTPRequestTimeoutShowsSilentCurlFailures runs the rewritten command
// with a real curl. A silent curl (-s) used to print nothing when the target
// refused or timed out, so the agent saw no network error at all (issue
// #1065). After the rewrite curl prints its error line.
func TestCapHTTPRequestTimeoutShowsSilentCurlFailures(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not available")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not available")
	}

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()

	// A listener that accepts and never answers: curl hits its -m limit and
	// exits 28, the exit code of the scan in issue #1065.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var held []net.Conn
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
		}
	}()
	t.Cleanup(func() {
		_ = silent.Close()
		<-done
		for _, c := range held {
			_ = c.Close()
		}
	})
	silentPort := silent.Addr().(*net.TCPAddr).Port

	run := func(command string) string {
		t.Helper()
		out, _ := exec.Command("bash", "-c", command).CombinedOutput()
		return string(out)
	}
	cases := []struct {
		name    string
		command string
		want    string
	}{
		{"refused", "curl -s http://127.0.0.1:" + strconv.Itoa(closedPort) + "/", "curl: (7)"},
		{"timed out", "curl -sk -m 1 -o /dev/null http://127.0.0.1:" + strconv.Itoa(silentPort) + "/", "curl: (28)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := run(tc.command); strings.TrimSpace(got) != "" {
				t.Fatalf("precondition: silent curl printed %q; the test assumes it prints nothing", got)
			}
			start := time.Now()
			got := run(CapHTTPRequestTimeout(tc.command))
			if !strings.Contains(got, tc.want) {
				t.Fatalf("rewritten command printed %q, want it to contain %q", got, tc.want)
			}
			if time.Since(start) > 30*time.Second {
				t.Fatalf("rewritten command took %s", time.Since(start))
			}
		})
	}
}

func TestCapHTTPRequestTimeout(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "bare curl gets connect-timeout, max-time and show-error",
			in:   "curl -s http://t/",
			want: "curl -s http://t/ --connect-timeout 10 --max-time 180 --show-error",
		},
		{
			name: "explicit --connect-timeout is preserved, only max-time added",
			in:   "curl --connect-timeout 3 http://t/",
			want: "curl --connect-timeout 3 http://t/ --max-time 180 --show-error",
		},
		{
			name: "explicit --max-time is preserved, only connect added",
			in:   "curl --max-time 60 http://t/",
			want: "curl --max-time 60 http://t/ --connect-timeout 10 --show-error",
		},
		{
			name: "short -m max-time is preserved",
			in:   "curl -m 90 http://t/",
			want: "curl -m 90 http://t/ --connect-timeout 10 --show-error",
		},
		{
			name: "both timeouts already set only adds show-error",
			in:   "curl --connect-timeout 5 --max-time 45 http://t/",
			want: "curl --connect-timeout 5 --max-time 45 http://t/ --show-error",
		},
		{
			name: "non-curl command is untouched",
			in:   "wget http://t/ -O out",
			want: "wget http://t/ -O out",
		},
		{
			name: "curl stage in a pipe gets flags, downstream stage untouched",
			in:   "curl -s http://t/ | grep token",
			want: "curl -s http://t/ --connect-timeout 10 --max-time 180 --show-error | grep token",
		},
		{
			name: "curl inside a shell loop body is bounded",
			in:   "for u in a b c; do curl -s http://t/$u; done",
			want: "for u in a b c; do curl -s http://t/$u --connect-timeout 10 --max-time 180 --show-error; done",
		},
		{
			name: "a --max-time query param in the URL is not mistaken for the flag",
			in:   "curl -s 'http://t/?x=--max-time'",
			want: "curl -s 'http://t/?x=--max-time' --connect-timeout 10 --max-time 180 --show-error",
		},
		{
			name: "-sS already shows errors",
			in:   "curl -sS http://t/",
			want: "curl -sS http://t/ --connect-timeout 10 --max-time 180",
		},
		{
			name: "-S on its own already shows errors",
			in:   "curl -s -S -k http://t/",
			want: "curl -s -S -k http://t/ --connect-timeout 10 --max-time 180",
		},
		{
			name: "explicit --show-error is not repeated",
			in:   "curl -s --show-error http://t/",
			want: "curl -s --show-error http://t/ --connect-timeout 10 --max-time 180",
		},
		{
			name: "explicit --no-show-error is kept",
			in:   "curl -s --no-show-error http://t/",
			want: "curl -s --no-show-error http://t/ --connect-timeout 10 --max-time 180",
		},
		{
			// The command from issue #1065: -sk with output to a file. Without
			// --show-error a timeout printed nothing but the later head error.
			name: "issue 1065 command keeps its later stages",
			in:   `curl -sk --max-redirs 5 -D tmp/h443.txt -o tmp/body443.html https://t/ ; echo "exit=$?"; head -c 2000 tmp/body443.html`,
			want: `curl -sk --max-redirs 5 -D tmp/h443.txt -o tmp/body443.html https://t/ --connect-timeout 10 --max-time 180 --show-error ; echo "exit=$?"; head -c 2000 tmp/body443.html`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CapHTTPRequestTimeout(tc.in); got != tc.want {
				t.Errorf("CapHTTPRequestTimeout(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
		})
	}
}

// A time-based injection payload delays the RESPONSE, not the connection. The
// injected --connect-timeout must never shorten such a request, so coverage of
// time-based classes is preserved; only the loose --max-time backstop is added,
// and it sits far above any realistic payload delay.
func TestCapHTTPRequestTimeout_PreservesTimeBasedPayloads(t *testing.T) {
	in := "curl -s 'http://t/?id=1%27%20OR%20SLEEP(25)--'"
	got := CapHTTPRequestTimeout(in)
	if got != in+" --connect-timeout 10 --max-time 180 --show-error" {
		t.Fatalf("unexpected rewrite: %q", got)
	}
	if httpRequestMaxTimeSeconds <= 25 {
		t.Errorf("max-time backstop %d would truncate a 25s time-based payload", httpRequestMaxTimeSeconds)
	}
}
