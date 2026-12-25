package agent

import (
	"errors"
	"strings"
	"testing"

	egressproxy "github.com/xalgord/xalgorix/v4/internal/proxy"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

func testHostScope(t *testing.T, targets, pages []string) *hostScope {
	t.Helper()
	scope, _, err := newHostScope(scopeguard.Config{BindAddr: "127.0.0.1", AllowLocalTargets: true}, targets, pages)
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

func TestHostScopeCheckRequest(t *testing.T) {
	scope := testHostScope(t,
		[]string{"https://app.example.com/login", "api.example.com:8443", "http://203.0.113.7", "http://[2001:db8::1]:3000", "https://bücher.example"},
		[]string{"login.example.net", "*.cdn.example.net"})

	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"https://app.example.com/x?u=https://evil.test/", true},
		{"app.example.com/x", true},
		{"https://APP.example.com./x", true},
		{"https://www.app.example.com/", true},
		{"http://app.example.com:8080/", true}, // no port named, so any port
		{"https://api.example.com:8443/v1", true},
		{"http://203.0.113.7/", true},
		{"http://[2001:db8::1]:3000/", true},
		{"http://[2001:0db8:0:0::1]:3000/", true},
		{"https://xn--bcher-kva.example/", true},
		{"https://BÜCHER.example/", true},

		{"https://api.example.com/v1", false}, // held to the port it names
		{"https://example.com/", false},
		{"https://other.example.com/", false},
		{"https://sub.app.example.com/", false},
		{"https://app.example.com.evil.test/", false},
		{"https://evil.test/app.example.com", false},
		{"https://app.example.com@evil.test/", false},
		{"https://evil.test#app.example.com", false},
		{"https://evil.test\\@app.example.com/", false},
		{"HTTPS://evil.test/", false},
		{"//evil.test/", false},
		{"file:///etc/passwd", false},
		{"ftp://app.example.com/", false},
		{"http://3405803783/", false},    // 203.0.113.7 written as one number
		{"http://0313.0.0161.7/", false}, // and in octal
		{"http://127.0.0.1/", false},
		{"https://login.example.net/", false}, // pages only
		{"https://a.cdn.example.net/", false},
		{"", false},
	} {
		if err := scope.checkRequest(tc.url); (err == nil) != tc.want {
			t.Errorf("checkRequest(%q) = %v, want allowed=%v", tc.url, err, tc.want)
		}
	}
}

func TestHostScopeCheckDestination(t *testing.T) {
	scope := testHostScope(t, []string{"https://app.example.com:8443"}, []string{"login.example.net:443", "*.cdn.example.net"})
	for address, want := range map[string]bool{
		"app.example.com:8443":     true,
		"login.example.net:443":    true,
		"cdn.example.net:443":      true,
		"a.b.cdn.example.net:80":   true,
		"app.example.com:443":      false,
		"login.example.net:80":     false,
		"evilcdn.example.net:443":  false,
		"cdn.example.net.evil:443": false,
		"203.0.113.9:443":          false,
		"no-port":                  false,
	} {
		err := scope.checkDestination(address)
		if (err == nil) != want {
			t.Errorf("checkDestination(%q) = %v, want allowed=%v", address, err, want)
		}
		if err != nil && !errors.Is(err, egressproxy.ErrOutOfScope) {
			t.Errorf("checkDestination(%q) = %v, want ErrOutOfScope", address, err)
		}
	}
	if got := len(scope.newlyRefused()); got != 6 {
		t.Errorf("remembered %d refused destinations, want 6", got)
	}
	_ = scope.checkDestination("no-port")
	if got := scope.newlyRefused(); len(got) != 0 {
		t.Errorf("refused destinations were reported twice: %v", got)
	}
	_ = scope.checkDestination("accounts.google.com:443") // Chromium asks for it by itself
	if got := scope.newlyRefused(); len(got) != 0 {
		t.Errorf("the browser's own request was reported as the page's: %v", got)
	}
	if pages, background := scope.allRefused(); len(pages) != 6 || len(background) != 1 {
		t.Errorf("lists %d page and %d background destinations, want 6 and 1", len(pages), len(background))
	}
}

func TestNewHostScopeRejectsUnclearHosts(t *testing.T) {
	remote := scopeguard.Config{BindAddr: "127.0.0.1"}
	for name, tc := range map[string]struct {
		targets, pages []string
		want           string
	}{
		"no target":         {nil, nil, "--target is required"},
		"blank target":      {[]string{" "}, nil, "--target is required"},
		"wildcard target":   {[]string{"*.example.com"}, nil, "name each host"},
		"network range":     {[]string{"203.0.113.0/24"}, nil, "network range"},
		"other scheme":      {[]string{"ftp://example.com"}, nil, "not http or https"},
		"local path":        {[]string{"./app"}, nil, "no host"},
		"password in URL":   {[]string{"https://user:hunter2@example.com"}, nil, "XALGORIX_TARGET_AUTH"},
		"this machine":      {[]string{"http://127.0.0.1:3000"}, nil, "XALGORIX_ALLOW_LOCAL_TARGETS"},
		"wildcard over TLD": {[]string{"https://example.com"}, []string{"*.co.uk"}, "unrelated sites"},
		"shared hosting":    {[]string{"https://example.com"}, []string{"*.github.io"}, "unrelated sites"},
		"everything":        {[]string{"https://example.com"}, []string{"*"}, "may only stand first"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := newHostScope(remote, tc.targets, tc.pages)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one mentioning %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Fatalf("the error repeats the password: %v", err)
			}
		})
	}
}

// A target on this machine without a port would otherwise include every other
// service running here, the scanner's own dashboard among them.
func TestLocalTargetWithoutPortIsHeldToOnePort(t *testing.T) {
	scope := testHostScope(t, []string{"http://localhost"}, nil)
	if err := scope.checkRequest("http://localhost/"); err != nil {
		t.Errorf("the target itself was refused: %v", err)
	}
	if err := scope.checkRequest("http://localhost:9137/"); err == nil {
		t.Error("another port of this machine was allowed")
	}
}
