package proxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// echoURLViaProxy is a plain-HTTP echo URL: with a proxy configured the
// request goes to the proxy as an absolute-URI GET, so a fake proxy can answer
// it directly with its "exit" address. The host never resolves.
const echoURLViaProxy = "http://echo.invalid/"

func resetEgressState(t *testing.T) {
	t.Helper()
	clear := func() {
		egressState.mu.Lock()
		egressState.owner = nil
		egressState.mode = ""
		egressState.probes = nil
		egressState.mu.Unlock()
		Reset()
	}
	clear()
	t.Cleanup(clear)
}

// fakeExitProxy acts as an HTTP forward proxy whose exit address is exitIP.
// When wantUser is set it demands matching Basic proxy credentials (407
// otherwise).
func fakeExitProxy(t *testing.T, exitIP, wantUser, wantPass string, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if wantUser != "" {
			want := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))
			if r.Header.Get("Proxy-Authorization") != want {
				w.WriteHeader(http.StatusProxyAuthRequired)
				return
			}
		}
		if !r.URL.IsAbs() {
			http.Error(w, "not a proxy request", http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, exitIP+"\n")
	}))
	t.Cleanup(srv.Close)
	return srv
}

func addrOf(srv *httptest.Server) string { return srv.Listener.Addr().String() }

func initRequiredPool(t *testing.T, entries ...string) *Manager {
	t.Helper()
	if err := InitWithPolicy(true, true, strings.Join(entries, ","), "", "roundrobin", 5*time.Second); err != nil {
		t.Fatalf("InitWithPolicy: %v", err)
	}
	m := defaultManager.Load()
	if m == nil || m.pool.Len() != len(entries) {
		t.Fatalf("pool not initialized with %d entries", len(entries))
	}
	return m
}

func TestEgressStatus_ReportsEachExitIPAndMarksStickyActive(t *testing.T) {
	resetEgressState(t)
	var h1, h2 atomic.Int32
	p1 := fakeExitProxy(t, "203.0.113.10", "u1", "secret-one", &h1)
	p2 := fakeExitProxy(t, "198.51.100.20", "", "", &h2)
	initRequiredPool(t, addrOf(p1)+":u1:secret-one", addrOf(p2))

	rep := EgressStatus(context.Background(), echoURLViaProxy, time.Hour)
	if rep.Mode != EgressModeProxy {
		t.Fatalf("mode = %q, want %q", rep.Mode, EgressModeProxy)
	}
	if len(rep.IPs) != 2 {
		t.Fatalf("got %d IPs, want 2: %+v", len(rep.IPs), rep.IPs)
	}
	if rep.IPs[0].IP != "203.0.113.10" || !rep.IPs[0].Active || rep.IPs[0].Error != "" {
		t.Errorf("first upstream = %+v, want active 203.0.113.10", rep.IPs[0])
	}
	if rep.IPs[1].IP != "198.51.100.20" || rep.IPs[1].Active {
		t.Errorf("second upstream = %+v, want inactive 198.51.100.20", rep.IPs[1])
	}
	if rep.IPs[0].CheckedAt.IsZero() {
		t.Error("checked_at not set")
	}
}

func TestEgressStatus_CachesIPsButReportsFailoverLive(t *testing.T) {
	resetEgressState(t)
	var h1, h2 atomic.Int32
	p1 := fakeExitProxy(t, "203.0.113.10", "", "", &h1)
	p2 := fakeExitProxy(t, "198.51.100.20", "", "", &h2)
	m := initRequiredPool(t, addrOf(p1), addrOf(p2))

	_ = EgressStatus(context.Background(), echoURLViaProxy, time.Hour)
	// The first upstream fails: failover moves to the second one.
	m.reportUpstream(m.pool.All()[0], false)
	rep := EgressStatus(context.Background(), echoURLViaProxy, time.Hour)

	if h1.Load() != 1 || h2.Load() != 1 {
		t.Fatalf("probe hits = %d/%d, want 1/1 (second call must reuse the cache)", h1.Load(), h2.Load())
	}
	if rep.IPs[0].Active || !rep.IPs[0].CoolingDown {
		t.Errorf("failed upstream = %+v, want inactive and cooling down", rep.IPs[0])
	}
	if !rep.IPs[1].Active || rep.IPs[1].IP != "198.51.100.20" {
		t.Errorf("failover upstream = %+v, want active 198.51.100.20", rep.IPs[1])
	}
	// Reporting must not have moved the real selection on its own: the next
	// PickHealthy agrees with what was reported as active.
	if got := m.pool.PickHealthy(); got != m.pool.All()[1] {
		t.Error("PickHealthy disagrees with the reported active upstream")
	}
}

func TestEgressStatus_FailuresNeverLeakProxyAddressOrCredentials(t *testing.T) {
	resetEgressState(t)
	var hits atomic.Int32
	authProxy := fakeExitProxy(t, "203.0.113.10", "scanuser", "right-pass", &hits)

	// A listener that is closed at once: connections to it are refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()

	initRequiredPool(t, addrOf(authProxy)+":scanuser:wrong-pass", deadAddr+":deaduser:dead-pass")
	rep := EgressStatus(context.Background(), echoURLViaProxy, time.Hour)

	if rep.IPs[0].IP != "" || rep.IPs[0].Error != "proxy rejected the login" {
		t.Errorf("wrong-login upstream = %+v, want error %q", rep.IPs[0], "proxy rejected the login")
	}
	if rep.IPs[1].IP != "" || rep.IPs[1].Error == "" {
		t.Errorf("dead upstream = %+v, want an error and no IP", rep.IPs[1])
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	out := string(raw)
	for _, secret := range []string{
		"scanuser", "wrong-pass", "deaduser", "dead-pass",
		addrOf(authProxy), deadAddr, "127.0.0.1",
	} {
		if strings.Contains(out, secret) {
			t.Errorf("report leaks %q: %s", secret, out)
		}
	}
}

func TestEgressStatus_RetriesFailedProbesSooner(t *testing.T) {
	resetEgressState(t)
	var good, flaky atomic.Int32
	pGood := fakeExitProxy(t, "203.0.113.10", "", "", &good)
	pFlaky := fakeExitProxy(t, "198.51.100.20", "u", "p", &flaky)
	initRequiredPool(t, addrOf(pGood), addrOf(pFlaky)+":u:wrong")

	_ = EgressStatus(context.Background(), echoURLViaProxy, time.Hour)
	// Age both cached probes past the failure window but well inside maxAge.
	egressState.mu.Lock()
	for i := range egressState.probes {
		egressState.probes[i].at = time.Now().Add(-2 * egressFailureMaxAge)
	}
	egressState.mu.Unlock()
	_ = EgressStatus(context.Background(), echoURLViaProxy, time.Hour)

	if good.Load() != 1 {
		t.Errorf("successful probe re-run %d times, want it reused (1)", good.Load())
	}
	if flaky.Load() != 2 {
		t.Errorf("failed probe ran %d times, want a retry after the failure window (2)", flaky.Load())
	}
}

func TestEgressStatus_DirectModeProbesOwnAddress(t *testing.T) {
	resetEgressState(t)
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "192.0.2.5")
	}))
	defer echo.Close()

	rep := EgressStatus(context.Background(), echo.URL, time.Hour)
	if rep.Mode != EgressModeDirect || len(rep.IPs) != 1 {
		t.Fatalf("report = %+v, want one direct entry", rep)
	}
	if rep.IPs[0].IP != "192.0.2.5" || !rep.IPs[0].Active {
		t.Errorf("direct entry = %+v, want active 192.0.2.5", rep.IPs[0])
	}
}

func TestEgressStatus_RejectsNonIPEchoBody(t *testing.T) {
	resetEgressState(t)
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "<html>captive portal</html>")
	}))
	defer echo.Close()

	rep := EgressStatus(context.Background(), echo.URL, time.Hour)
	if rep.IPs[0].IP != "" || rep.IPs[0].Error != errEgressNotIP.Error() {
		t.Errorf("entry = %+v, want error %q", rep.IPs[0], errEgressNotIP.Error())
	}
}

func TestEgressStatus_CanceledCallerDoesNotPoisonCache(t *testing.T) {
	resetEgressState(t)
	var hits atomic.Int32
	p := fakeExitProxy(t, "203.0.113.10", "", "", &hits)
	initRequiredPool(t, addrOf(p))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep := EgressStatus(ctx, echoURLViaProxy, time.Hour)
	if rep.IPs[0].IP != "203.0.113.10" {
		t.Errorf("entry = %+v, want the probe to finish despite the canceled caller", rep.IPs[0])
	}
}

func TestPoolStatusSnapshot_RotationMarksEveryProxyActive(t *testing.T) {
	pool := NewPool([]string{"10.0.0.1:3000", "10.0.0.2:3000"})
	for i, e := range pool.statusSnapshot(time.Now(), false) {
		if !e.active {
			t.Errorf("entry %d inactive under rotation", i)
		}
	}
	sticky := pool.statusSnapshot(time.Now(), true)
	if !sticky[0].active || sticky[1].active {
		t.Errorf("sticky snapshot = %+v, want only the first active", sticky)
	}
}
