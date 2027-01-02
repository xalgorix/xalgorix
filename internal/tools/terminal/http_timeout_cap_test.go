package terminal

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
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
			name: "a short option that only contains an S is not -S",
			in:   "curl -s -XSEARCH http://t/",
			want: "curl -s -XSEARCH http://t/ --connect-timeout 10 --max-time 180 --show-error",
		},
		{
			name: "lower-case -s alone is not -S",
			in:   "curl -s -k http://t/",
			want: "curl -s -k http://t/ --connect-timeout 10 --max-time 180 --show-error",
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

// The real runner: a refused request now shows curl's error, while a request
// that worked and was piped to head shows no "curl: (23)" line. With
// --show-error, curl reports head closing the pipe early as a write failure;
// that line read as a failed request to the model and to the recon checks.
func TestRunShellShowsCurlFailuresButNotClosedReaders(t *testing.T) {
	for _, bin := range []string{"curl", "bash", "head"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not available", bin)
		}
	}
	body := strings.Repeat("A", 400*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()

	sc := scanctx.New("term-curl-errors", t.TempDir())
	sc.Terminal.SetWorkDir(sc.ScanDir)
	scanctx.Activate(sc)
	defer func() {
		CleanupContext(sc.ID)
		scanctx.Deactivate(sc.ID)
	}()

	for _, command := range []string{
		"curl -s " + srv.URL + "/ | head -c 100",
		"curl -s " + srv.URL + "/ | head -5",
		"curl -s " + srv.URL + "/ | grep -m1 -o AAAA",
	} {
		out, _ := runShellWithContext(sc.ID, command)
		if strings.Contains(out, "curl: (") {
			t.Errorf("%s: a request that worked shows a curl error:\n%s", command, out)
		}
		if !strings.Contains(out, "AAAA") {
			t.Errorf("%s: body missing from output:\n%s", command, out)
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := "http://" + ln.Addr().String() + "/"
	_ = ln.Close()
	out, _ := runShellWithContext(sc.ID, "curl -s "+refused)
	if !strings.Contains(out, "curl: (7)") {
		t.Fatalf("a refused silent request shows no curl error:\n%s", out)
	}
}

func TestDropCurlReaderClosedLines(t *testing.T) {
	in := "<html>\ncurl: (23) Failure writing output to destination, passed 16384 returned 4096\n" +
		"curl: (23) Failed writing body (0 != 16384)\ncurl: (7) Failed to connect to t port 1 after 0 ms: Couldn't connect to server\n"
	want := "<html>\ncurl: (7) Failed to connect to t port 1 after 0 ms: Couldn't connect to server\n"
	if got := dropCurlReaderClosedLines(in); got != want {
		t.Fatalf("dropCurlReaderClosedLines:\n got %q\nwant %q", got, want)
	}
	// A failed write to a file keeps its warning, which says what went wrong.
	file := "Warning: Failed to open the file x/y.html: No such file or directory\ncurl: (23) Failure writing output to destination\n"
	if got := dropCurlReaderClosedLines(file); !strings.Contains(got, "Failed to open the file") {
		t.Fatalf("the file warning was dropped: %q", got)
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
