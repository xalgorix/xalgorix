package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

func TestHostHeaderAllowed(t *testing.T) {
	extra := []string{"Xalgorix.Internal", " tailnet-box.example.net. "}
	cases := []struct {
		host string
		want bool
	}{
		// Loopback names and IP literals, with and without ports.
		{"127.0.0.1:9137", true},
		{"127.0.0.1", true},
		{"localhost:9137", true},
		{"LOCALHOST:8080", true},
		{"localhost.:9137", true},
		{"[::1]:9137", true},
		{"[::1]", true},
		{"192.168.1.20:9137", true},
		{"0.0.0.0:9137", true},
		{"", true},

		// Operator-listed names (case and trailing dot ignored).
		{"xalgorix.internal:9137", true},
		{"tailnet-box.example.net", true},

		// Anything else is a name the dashboard was never told about —
		// exactly what a DNS rebinding page sends.
		{"rebind.attacker.example:9137", false},
		{"attacker.example", false},
		{"localhost.attacker.example:9137", false},
		{"dash.localhost:9137", false}, // left to the resolver on some systems
		{"localhost..:9137", false},
		{"[fe80::1%25eth0]:9137", false},
		{"127.0.0.1.nip.io:9137", false},
		{"xalgorix.internal.attacker.example", false},
		{":9137", false},
	}
	for _, tc := range cases {
		if got := hostHeaderAllowed(tc.host, extra); got != tc.want {
			t.Errorf("hostHeaderAllowed(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

// hostGuardTestServer returns a Server whose wrapHandler chain ends in a stub
// mux that records whether a request got through.
func hostGuardTestServer(t *testing.T, cfg *config.Config) (http.Handler, *bool) {
	t.Helper()
	rl := NewRateLimiter(1000, time.Minute)
	t.Cleanup(rl.Stop)
	s := &Server{cfg: cfg, rateLimiter: rl}
	reached := new(bool)
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*reached = true
		w.WriteHeader(http.StatusOK)
	})
	return s.wrapHandler(mux), reached
}

func rebindRequest(method, path, host string) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	req.Host = host
	// What a browser sends once the attacker's hostname resolves to
	// loopback: the request looks same-origin in every header but Host.
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "http://"+host)
	if path == "/ws" {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	}
	return req
}

// Without a login, a request addressed to a foreign hostname must be refused
// before it reaches any handler. Before the guard, these exact requests were
// served: the settings export (cleartext keys), settings writes and the
// WebSocket upgrade all passed the same-origin CSRF and origin checks.
func TestDashboardRefusesRebindingHostWithoutLogin(t *testing.T) {
	h, reached := hostGuardTestServer(t, &config.Config{})
	evil := "rebind.attacker.example:9137"
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/settings/export"},
		{http.MethodPost, "/api/settings/rate-limit"},
		{http.MethodPost, "/api/scan"},
		{http.MethodGet, "/ws"},
		{http.MethodGet, "/"},
	} {
		*reached = false
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, rebindRequest(tc.method, tc.path, evil))
		if rr.Code != http.StatusForbidden {
			t.Errorf("%s %s with Host %s: status %d, want 403", tc.method, tc.path, evil, rr.Code)
		}
		if *reached {
			t.Errorf("%s %s with Host %s reached the handler", tc.method, tc.path, evil)
		}
		if !strings.Contains(rr.Body.String(), "XALGORIX_ALLOWED_HOSTS") {
			t.Errorf("%s %s: refusal should say how to allow a hostname, got %q", tc.method, tc.path, rr.Body.String())
		}
	}
}

func TestDashboardServesLoopbackHostsWithoutLogin(t *testing.T) {
	h, reached := hostGuardTestServer(t, &config.Config{AllowedHosts: []string{"xalgorix.internal"}})
	for _, host := range []string{
		"127.0.0.1:9137",
		"localhost:9137",
		"localhost:8080", // SSH tunnel on another local port
		"[::1]:9137",
		"10.0.0.5:9137",
		"xalgorix.internal:9137",
	} {
		*reached = false
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, rebindRequest(http.MethodGet, "/api/settings/export", host))
		if rr.Code != http.StatusOK || !*reached {
			t.Errorf("Host %s: status %d reached=%v, want 200 and served", host, rr.Code, *reached)
		}
	}
}

// With a login configured the guard steps aside: authenticated deployments
// sit behind reverse proxies with arbitrary hostnames, and a rebinding page
// has no session for them. Auth still answers 401.
func TestDashboardHostGuardOffWhenLoginConfigured(t *testing.T) {
	h, reached := hostGuardTestServer(t, &config.Config{Username: "admin", Password: "pw"})
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, rebindRequest(http.MethodGet, "/api/settings/export", "scanner.example.org"))
	if rr.Code != http.StatusUnauthorized || *reached {
		t.Fatalf("status %d reached=%v, want 401 from auth and not served", rr.Code, *reached)
	}

	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, rebindRequest(http.MethodGet, "/api/auth/status", "scanner.example.org"))
	if rr.Code != http.StatusOK {
		t.Fatalf("public route behind a proxy hostname: status %d, want 200", rr.Code)
	}

	// A token-only (headless) configuration also counts as a login.
	h, reached = hostGuardTestServer(t, &config.Config{APITokens: []string{"machine-token-for-tests-0123456789"}})
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, rebindRequest(http.MethodGet, "/api/settings/export", "scanner.example.org"))
	if rr.Code != http.StatusUnauthorized || *reached {
		t.Fatalf("token-only config: status %d reached=%v, want 401 from auth and not served", rr.Code, *reached)
	}
}

// A password set at runtime (Settings) turns the guard off without a restart.
func TestDashboardHostGuardFollowsRuntimeLogin(t *testing.T) {
	cfg := &config.Config{}
	h, _ := hostGuardTestServer(t, cfg)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, rebindRequest(http.MethodGet, "/api/auth/status", "scanner.example.org"))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("before login: status %d, want 403", rr.Code)
	}
	cfg.Username, cfg.Password = "admin", "pw"
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, rebindRequest(http.MethodGet, "/api/auth/status", "scanner.example.org"))
	if rr.Code != http.StatusOK {
		t.Fatalf("after login: status %d, want 200", rr.Code)
	}
}

// pprof never has a login, so its listener always refuses foreign hostnames.
func TestDebugHandlerRefusesRebindingHost(t *testing.T) {
	t.Setenv("XALGORIX_ALLOWED_HOSTS", "")
	reached := false
	h := debugHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
	}))

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, rebindRequest(http.MethodGet, "/debug/pprof/cmdline", "rebind.attacker.example:6060"))
	if rr.Code != http.StatusForbidden || reached {
		t.Fatalf("rebinding host: status %d reached=%v, want 403 and not served", rr.Code, reached)
	}

	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, rebindRequest(http.MethodGet, "/debug/pprof/cmdline", "127.0.0.1:6060"))
	if rr.Code != http.StatusOK || !reached {
		t.Fatalf("loopback host: status %d reached=%v, want 200 and served", rr.Code, reached)
	}
}
