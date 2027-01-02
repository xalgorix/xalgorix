package portcheck

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	egressproxy "github.com/xalgord/xalgorix/v4/internal/proxy"
)

// fakeProxy answers CONNECT requests. serve handles the connection to an open
// port; refuse gives the Proxy-Status error for the others ("" = no answer).
func fakeProxy(t *testing.T, serve map[string]func(net.Conn), refuse func(target string) string) (string, *atomic.Int64) {
	t.Helper()
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodConnect || r.Header.Get(egressproxy.PortCheckHeader) == "" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		handle := serve[r.Host]
		if handle == nil {
			handle = serve["*"]
		}
		if handle == nil {
			reason := refuse(r.Host)
			if reason == "" {
				<-r.Context().Done()
				return
			}
			w.Header().Set("Proxy-Status", "local; error="+reason)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		fmt.Fprint(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		handle(conn)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &requests
}

func closed(string) string { return egressproxy.ConnectRefused }

func web(conn net.Conn) {
	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err == nil && req.UserAgent() == "scan-agent" {
		fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n")
	}
}

func ssh(conn net.Conn) { fmt.Fprint(conn, "SSH-2.0-OpenSSH\x1b_9.6\r\n") }

func silent(conn net.Conn) { _, _ = conn.Read(make([]byte, 1)); time.Sleep(time.Second) }

func run(t *testing.T, proxyURL, program string, args ...string) (string, int) {
	t.Helper()
	oldConnect, oldBanner := connectTimeout, bannerTimeout
	connectTimeout, bannerTimeout = 300*time.Millisecond, 150*time.Millisecond
	t.Cleanup(func() { connectTimeout, bannerTimeout = oldConnect, oldBanner })
	env := map[string]string{"HTTPS_PROXY": proxyURL, UserAgentEnv: "scan-agent", "XALGORIX_RATE_DELAY_MS": "1"}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), program, args, func(k string) string { return env[k] }, strings.NewReader("host.test\n"), &out, &errOut)
	return out.String() + errOut.String(), code
}

func TestNmapCommandFindsOpenPortsThroughTheProxy(t *testing.T) {
	proxyURL, _ := fakeProxy(t, map[string]func(net.Conn){"host.test:80": web, "host.test:22": ssh}, func(target string) string {
		if target == "host.test:25" {
			return egressproxy.ConnectTimedOut
		}
		return egressproxy.ConnectRefused
	})
	file := filepath.Join(t.TempDir(), "scan")
	out, code := run(t, proxyURL, "nmap", "-sV", "-sC", "-T2", "--max-rate", "500", "--scan-delay", "1ms", "-p", "80,22,25,81", "--open", "-oA", file, "host.test")
	if code != 0 {
		t.Fatalf("exit code %d:\n%s", code, out)
	}
	for _, want := range []string{
		"Scan report for host.test", "22/tcp    open          ssh             SSH-2.0-OpenSSH _9.6\n", "80/tcp    open          http            HTTP nginx\n",
		"Not open: 1 ports without a connection, 1 without an answer", "cannot carry it: scripts", "1 of 1 hosts checked",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "81/tcp") || strings.Contains(out, "25/tcp") {
		t.Errorf("a port that is not open is listed:\n%s", out)
	}
	for suffix, want := range map[string]string{".nmap": "80/tcp", ".gnmap": "80/open/tcp//http//HTTP nginx", ".xml": `portid="22"`} {
		data, err := os.ReadFile(file + suffix)
		if err != nil || !strings.Contains(string(data), want) {
			t.Errorf("%s lacks %q (%v):\n%s", suffix, want, err, data)
		}
	}
}

// Some proxies confirm every connection before they have made it.
func TestProxyThatAcceptsEveryPortProvesNothing(t *testing.T) {
	proxyURL, _ := fakeProxy(t, map[string]func(net.Conn){"host.test:80": web, "host.test:22": ssh, "host.test:8080": silent, "*": func(net.Conn) {}}, closed)
	out, _ := run(t, proxyURL, "nmap", "-p22,80,3306,8080", "host.test")
	for _, want := range []string{"22/tcp    open          ssh", "80/tcp    open          http", "3306/tcp  open|filtered", "8080/tcp  open|filtered", "Every port accepts connections here"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	out, _ = run(t, proxyURL, "naabu", "-host", "host.test", "-p", "22,80,3306,8080", "-silent")
	if out != "host.test:22\nhost.test:80\n" {
		t.Errorf("naabu lists ports that proved nothing: %q", out)
	}
}

func TestNoResultIsNotReportedAsClosedPorts(t *testing.T) {
	for name, c := range map[string]struct{ reason, want string }{
		"ports not allowed": {egressproxy.ConnectDenied, "does not allow connections"},
		"proxy broken":      {egressproxy.ConnectNoProxy, "could not be used"},
	} {
		t.Run(name, func(t *testing.T) {
			proxyURL, _ := fakeProxy(t, nil, func(string) string { return c.reason })
			out, code := run(t, proxyURL, "nmap", "-p", "80,443", "host.test")
			if code == 0 || !strings.Contains(out, c.want) || strings.Contains(out, "Scan report") {
				t.Errorf("exit code %d:\n%s", code, out)
			}
		})
	}
	out, code := run(t, "http://127.0.0.1:1", "nmap", "-p", "80", "host.test")
	if code == 0 || !strings.Contains(out, "could not be used") {
		t.Errorf("no proxy at all: exit code %d:\n%s", code, out)
	}
}

func TestSilentPortsDoNotAddUp(t *testing.T) {
	proxyURL, requests := fakeProxy(t, nil, func(string) string { return "" })
	started := time.Now()
	out, code := run(t, proxyURL, "nmap", "-p", "2-61", "--max-rate", "1000", "host.test")
	if took := time.Since(started); took > 3*time.Second { // one after another: 18 s
		t.Errorf("60 silent ports took %s", took)
	}
	if code != 0 || !strings.Contains(out, "60 without an answer") || requests.Load() != 62 {
		t.Errorf("exit code %d, %d requests:\n%s", code, requests.Load(), out)
	}
}

func TestTimeLimitReportsWhatWasNotChecked(t *testing.T) {
	proxyURL, _ := fakeProxy(t, map[string]func(net.Conn){"host.test:443": silent}, closed)
	out, _ := run(t, proxyURL, "nmap", "-p", "400-500", "--host-timeout", "0.5", "--max-rate", "20", "host.test")
	if !strings.Contains(out, "443/tcp") || !strings.Contains(out, "Stopped at the time limit: ") || !strings.Contains(out, " of 101 ports were not checked") {
		t.Errorf("the likeliest port is missing, or the gap is not reported:\n%s", out)
	}
}

func TestScanLimitHoldsAgainstTheCommand(t *testing.T) {
	proxyURL, _ := fakeProxy(t, nil, closed)
	var out bytes.Buffer
	env := map[string]string{"HTTPS_PROXY": proxyURL, "XALGORIX_RATE_DELAY_MS": "40"}
	started := time.Now()
	Run(context.Background(), "naabu", []string{"-host", "host.test", "-p", "80-87", "-rate", "1000"}, func(k string) string { return env[k] }, strings.NewReader(""), &out, &out)
	if took := time.Since(started); took < 400*time.Millisecond { // 10 connections
		t.Errorf("10 connections 40 ms apart took only %s", took)
	}
}

func TestStoppedCheckPrintsWhatItHas(t *testing.T) {
	proxyURL, _ := fakeProxy(t, map[string]func(net.Conn){"host.test:80": silent}, func(string) string { return "" })
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	var out bytes.Buffer
	env := map[string]string{"HTTPS_PROXY": proxyURL}
	started := time.Now()
	Run(ctx, "nmap", []string{"-p", "80,1000-2000", "host.test"}, func(k string) string { return env[k] }, strings.NewReader(""), &out, &out)
	if took := time.Since(started); took > 3*time.Second || !strings.Contains(out.String(), "80/tcp") {
		t.Errorf("after %s:\n%s", took, out.String())
	}
}

func TestArguments(t *testing.T) {
	list := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(list, []byte("a.test\nhttps://b.test:8443/x # note\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		command string
		targets string
		ports   string // the first few
		count   int
	}{
		{"nmap -Pn -T4 --script http-title,ssl-cert --script-args a=b -p- host.test", "host.test", "", 65535},
		{"nmap --top-ports=5 -oN out.txt host.test --max-rate 3 --scan-delay 334ms", "host.test", "", 5},
		{"nmap -sSUV --top-ports 50 host.test", "host.test", "", 50},
		{"nmap -F -iL " + list, "a.test b.test", "", 100},
		{"nmap -p T:80,443,U:53,161 1.2.3.4 2001:db8::1", "1.2.3.4 2001:db8::1", "80 443", 2},
		{"naabu -host a.test,b.test -port 8000-8003 -c 3 -rate 3 -timeout 1000 -silent", "a.test b.test", "", 4},
		{"naabu -silent -tp full", "host.test", "", 65535},
		{"naabu -list - -p 80", "host.test", "80", 1},
	} {
		fields := strings.Fields(c.command)
		opts, err := parseArgs(fields[0], fields[1:], strings.NewReader("host.test\n"))
		if err != nil {
			t.Errorf("%s: %v", c.command, err)
			continue
		}
		if got := strings.Join(opts.targets, " "); got != c.targets {
			t.Errorf("%s: targets %q, want %q", c.command, got, c.targets)
		}
		if len(opts.ports) != c.count || c.ports != "" && strings.Trim(fmt.Sprint(opts.ports), "[]") != c.ports {
			t.Errorf("%s: %d ports, want %d %s", c.command, len(opts.ports), c.count, c.ports)
		}
	}
	for _, command := range []string{"nmap -p 80", "nmap -p http host.test", "nmap 10.0.0.0/24", "nmap localhost", "nmap http://127.0.0.1:80/", "nmap -p U:53 host.test", "nmap -sU --top-ports 50 host.test", "nmap -p 70000 host.test"} {
		fields := strings.Fields(command)
		if _, err := parseArgs(fields[0], fields[1:], strings.NewReader("")); err == nil {
			t.Errorf("%s: want an error", command)
		}
	}
}

func TestPortOrderWithoutNmapsList(t *testing.T) {
	old := nmapServicesFile
	t.Cleanup(func() { nmapServicesFile = old })
	nmapServicesFile = filepath.Join(t.TempDir(), "missing")
	c := loadCatalog()
	if got := c.top(3); !slices.Equal(got, []int{80, 443, 22}) {
		t.Errorf("top ports %v", got)
	}
	ports := []int{9, 7, 22, 443}
	c.likeliestFirst(ports)
	if !slices.Equal(ports, []int{443, 22, 9, 7}) {
		t.Errorf("order %v", ports)
	}
}
