package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSplitProxyList(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"1.1.1.1:3000", []string{"1.1.1.1:3000"}},
		{"1.1.1.1:3000:user:pass", []string{"1.1.1.1:3000:user:pass"}}, // colons inside one proxy are kept
		{"a:1, b:2", []string{"a:1", "b:2"}},
		{"a:1\n b:2\tc:3", []string{"a:1", "b:2", "c:3"}},
		{"socks5://u:p@h:1,2.2.2.2:2", []string{"socks5://u:p@h:1", "2.2.2.2:2"}},
		{"   ", nil},
	}
	for _, c := range cases {
		got := splitProxyList(c.in)
		if len(got) == 0 && len(c.want) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("splitProxyList(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// PickHealthy must keep returning one proxy (stable egress IP) until it fails,
// then advance to the next healthy one and stick there.
func TestPoolPickHealthyStickyAndFailover(t *testing.T) {
	p := NewPool([]string{"10.0.0.1:1", "10.0.0.2:2", "10.0.0.3:3"})
	a, b, c := p.proxies[0], p.proxies[1], p.proxies[2]

	if got := p.PickHealthy(); got != a {
		t.Fatalf("first pick = %v, want a", got)
	}
	if got := p.PickHealthy(); got != a {
		t.Fatalf("sticky broke: %v, want a again", got)
	}

	p.Report(a, false, time.Hour) // a down
	if got := p.PickHealthy(); got != b {
		t.Fatalf("after a down, pick = %v, want b", got)
	}
	if got := p.PickHealthy(); got != b {
		t.Fatalf("not sticky on b: %v", got)
	}

	p.Report(b, false, time.Hour) // b down too
	if got := p.PickHealthy(); got != c {
		t.Fatalf("after b down, pick = %v, want c", got)
	}

	p.Report(c, false, time.Hour) // all down
	if got := p.PickHealthy(); got == nil {
		t.Fatal("all-down returned nil; must keep trying the soonest-to-recover")
	}

	p.Report(a, true, 0) // a recovers (a was reported down first → soonest, so sticky is on a)
	if got := p.PickHealthy(); got != a {
		t.Fatalf("after a recovers, pick = %v, want a", got)
	}
}

func TestPoolReportUnknownProxyIgnored(t *testing.T) {
	p := NewPool([]string{"10.0.0.1:1"})
	other, _ := Parse("10.9.9.9:9")
	p.Report(other, false, time.Hour) // must not panic or affect the pool
	if got := p.PickHealthy(); got != p.proxies[0] {
		t.Fatalf("unknown Report disturbed the pool: %v", got)
	}
}

// Proxy-required mode used to reject more than one upstream; it must now accept a
// list and build a pool from it.
func TestInitWithPolicyAcceptsMultipleUpstreams(t *testing.T) {
	defer Reset()
	if err := InitWithPolicy(true, true, "1.1.1.1:3000,2.2.2.2:3000", "", "roundrobin", 10*time.Second); err != nil {
		t.Fatalf("multi-proxy required mode should initialize: %v", err)
	}
	m := defaultManager.Load()
	if m == nil || !m.required {
		t.Fatal("required mode not set")
	}
	if n := m.pool.Len(); n != 2 {
		t.Fatalf("pool has %d proxies, want 2", n)
	}
}

// parseProxyHostPort turns an "http://host:port" test-server URL into a Proxy.
func parseProxyHostPort(t *testing.T, serverURL string) *Proxy {
	t.Helper()
	p, err := Parse(strings.TrimPrefix(serverURL, "http://"))
	if err != nil {
		t.Fatalf("parse proxy %q: %v", serverURL, err)
	}
	return p
}

// newRequiredBridge builds a bridge handler backed by the given ordered pool.
func newRequiredBridge(proxies []*Proxy) *localHandler {
	pool := &Pool{proxies: proxies, downUntil: make([]time.Time, len(proxies))}
	m := &Manager{enabled: true, required: true, pool: pool}
	return &localHandler{manager: m}
}

// The HTTP forward path must fail over from a dead upstream to a healthy one.
func TestBridgeRoundTripFailsOverToHealthyUpstream(t *testing.T) {
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer live.Close()

	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := dead.URL
	dead.Close() // connections to deadURL now refuse

	deadProxy := parseProxyHostPort(t, deadURL)
	liveProxy := parseProxyHostPort(t, live.URL)
	h := newRequiredBridge([]*Proxy{deadProxy, liveProxy})

	req, _ := http.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.RequestURI = ""
	resp, err := h.bridgeRoundTrip(req)
	if err != nil {
		t.Fatalf("expected failover to succeed, got error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	// The dead upstream should now be sticky-skipped in favor of the live one.
	if got := h.manager.pickUpstream(); got != liveProxy {
		t.Fatalf("after failover, sticky upstream = %v, want the live proxy", got)
	}
}

// When every upstream is unreachable, the bridge returns an error (never a direct
// connection) so the fail-closed guarantee holds.
func TestBridgeRoundTripAllUpstreamsDown(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := s.URL
	s.Close()
	h := newRequiredBridge([]*Proxy{parseProxyHostPort(t, url)})

	req, _ := http.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.RequestURI = ""
	if _, err := h.bridgeRoundTrip(req); err == nil {
		t.Fatal("expected an error when all upstreams are down, got nil")
	}
}

// The CONNECT path (the primary scan traffic) must also fail over.
func TestBridgeDialConnectFailsOverToHealthyUpstream(t *testing.T) {
	// echo target the tunnel connects to.
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) }(c)
		}
	}()

	liveAddr, stopLive := connectProxy(t)
	defer stopLive()

	deadLn, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := deadLn.Addr().String()
	deadLn.Close() // refuse connections

	deadProxy, _ := Parse(deadAddr)
	liveProxy, _ := Parse(liveAddr)
	h := newRequiredBridge([]*Proxy{deadProxy, liveProxy})

	conn, _, err := h.bridgeDialConnect(context.Background(), echo.Addr().String())
	if err != nil {
		t.Fatalf("CONNECT failover failed: %v", err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("ping"))
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("tunnel read: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("tunnel echoed %q, want ping", buf)
	}
}

// connectProxy is a minimal HTTP CONNECT proxy for tests: it tunnels to req.Host.
func connectProxy(t *testing.T) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				target, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer target.Close()
				if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					return
				}
				go func() { _, _ = io.Copy(target, br) }()
				_, _ = io.Copy(c, target)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}
