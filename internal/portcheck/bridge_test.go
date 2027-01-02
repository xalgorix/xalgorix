package portcheck

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	egressproxy "github.com/xalgord/xalgorix/v4/internal/proxy"
)

// checkThroughBridge runs nmap's stand-in the way a scan command does: through
// the local bridge to the configured upstream proxies.
func checkThroughBridge(t *testing.T, upstreams, ports string) string {
	t.Helper()
	oldConnect, oldBanner := connectTimeout, bannerTimeout
	connectTimeout, bannerTimeout = time.Second, 150*time.Millisecond
	t.Cleanup(func() { connectTimeout, bannerTimeout = oldConnect, oldBanner })
	t.Cleanup(egressproxy.Reset)
	if err := egressproxy.InitWithPolicy(true, true, upstreams, "", "roundrobin", 10*time.Second); err != nil {
		t.Fatal(err)
	}
	bridge, err := egressproxy.LocalURL()
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"HTTPS_PROXY": bridge, UserAgentEnv: "scan-agent"}
	var out bytes.Buffer
	Run(context.Background(), "nmap", []string{"-sV", "-p", ports, "host.test"}, func(k string) string { return env[k] }, strings.NewReader(""), &out, &out)
	return out.String()
}

func wantOutput(t *testing.T, out string, wanted ...string) {
	t.Helper()
	for _, want := range wanted {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// httpUpstream answers CONNECT with the given status for each port; 200 speaks SSH.
func httpUpstream(t *testing.T, status map[string]int, other int) (string, *atomic.Int64) {
	t.Helper()
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get(egressproxy.PortCheckHeader) != "" {
			t.Error("the bridge's own header reached the upstream proxy")
		}
		_, port, _ := net.SplitHostPort(r.Host)
		code := status[port]
		if code == 0 {
			code = other
		}
		if code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		fmt.Fprint(conn, "HTTP/1.1 200 OK\r\n\r\n")
		ssh(conn)
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), &requests
}

// A refused port is an answer. It must not be asked of the next upstream, and it
// must not make the scan's other traffic leave the upstream it was using.
func TestClosedPortsDoNotCountAgainstTheUpstream(t *testing.T) {
	first, firstRequests := httpUpstream(t, map[string]int{"22": 200, "25": 504}, http.StatusBadGateway)
	second, secondRequests := httpUpstream(t, nil, http.StatusOK)
	out := checkThroughBridge(t, first+","+second, "22,25,80,443")
	wantOutput(t, out, "22/tcp    open          ssh", "Not open: 2 ports without a connection, 1 without an answer")
	if firstRequests.Load() != 6 || secondRequests.Load() != 0 {
		t.Errorf("first upstream got %d requests, second %d; want 6 and 0", firstRequests.Load(), secondRequests.Load())
	}
}

func TestUpstreamThatIsDownIsReplaced(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	down := ln.Addr().String()
	_ = ln.Close()
	up, _ := httpUpstream(t, map[string]int{"22": 200}, http.StatusServiceUnavailable)
	wantOutput(t, checkThroughBridge(t, down+","+up, "22,80"), "22/tcp    open", "1 ports without a connection")
	wantOutput(t, checkThroughBridge(t, down, "22,80"), "No result for host.test: the proxy could not be used")
}

func TestUpstreamThatAllowsOnlyWebPorts(t *testing.T) {
	up, _ := httpUpstream(t, map[string]int{"443": 200}, http.StatusForbidden)
	wantOutput(t, checkThroughBridge(t, up, "22,443"), "443/tcp   open", "1 not allowed by the proxy")
	wantOutput(t, checkThroughBridge(t, up, "22,25"), "No result for host.test: the proxy does not allow connections to these ports")
}

func TestSOCKSUpstream(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				head := make([]byte, 2)
				if _, err := io.ReadFull(conn, head); err != nil {
					return
				}
				_, _ = io.ReadFull(conn, make([]byte, head[1]))
				_, _ = conn.Write([]byte{5, 0})
				request := make([]byte, 5) // version, command, reserved, type 3, name length
				if _, err := io.ReadFull(conn, request); err != nil {
					return
				}
				rest := make([]byte, int(request[4])+2)
				if _, err := io.ReadFull(conn, rest); err != nil {
					return
				}
				reply := map[byte]byte{22: 0, 25: 2, 80: 5, 110: 4}[rest[len(rest)-1]]
				if port := int(rest[len(rest)-2])<<8 | int(rest[len(rest)-1]); port == 1 || port == 47811 {
					reply = 5
				}
				_, _ = conn.Write([]byte{5, reply, 0, 1, 0, 0, 0, 0, 0, 0})
				if reply == 0 {
					ssh(conn)
				}
			}()
		}
	}()
	out := checkThroughBridge(t, "socks5://"+ln.Addr().String(), "22,25,80,110")
	wantOutput(t, out, "22/tcp    open          ssh", "Not open: 2 ports without a connection, 0 without an answer, 1 not allowed by the proxy")
}
