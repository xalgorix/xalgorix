package agent

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

func TestReportFieldHost(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  string
	}{
		{"empty", "", ""},
		{"relative path", "/api/users", ""},
		{"method and path", "GET /api/users", ""},
		{"target URL", tgtURL + "/login", "app.acmecorp-target.com"},
		{"other org URL", otherOrg, "api.partnervendor-backend.net"},
		{"method then URL", "POST " + otherOrg, "api.partnervendor-backend.net"},
		{"port in URL", "https://api.partnervendor-backend.net:8443/x", "api.partnervendor-backend.net"},
		{"first URL wins", tgtURL + " (redirects to https://sso.partnervendor-backend.net)", "app.acmecorp-target.com"},
		{"payload in query", tgtURL + "/r?next=https://api.partnervendor-backend.net", "app.acmecorp-target.com"},
		{"URL as a field value", "redirect_uri=https://api.partnervendor-backend.net", ""},
		{"IP literal", "http://203.0.113.7/admin", ""},
		{"octal IP literal", "http://0177.0.0.1/", ""},
		{"templated host", "https://$HOST/x", ""},
		// Bare names are not read: file names parse as hosts on real TLDs.
		{"bare other-org host", "api.partnervendor-backend.net/v1", ""},
		{"file name on a real TLD", "backup.zip", ""},
		{"markdown file", "README.md", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := reportFieldHost(tc.value); got != tc.want {
				t.Fatalf("reportFieldHost(%q) = %q, want %q", tc.value, got, tc.want)
			}
		})
	}
}

// In a single-host scan, a report filed on another organization's host is
// refused like a fetch of it (#911 follow-up). Only the target and endpoint
// fields count: payload hosts in the description or proof are expected.
func TestShouldBlockForTargetScope_SingleHostReport(t *testing.T) {
	a := &Agent{targets: []string{tgtURL}, singleHostScope: true}
	cases := []struct {
		name    string
		args    map[string]string
		blocked bool
	}{
		{"endpoint on another org", map[string]string{"title": "IDOR", "endpoint": otherOrg}, true},
		{"target on another org", map[string]string{"title": "IDOR", "target": otherOrg, "endpoint": "/v1/users"}, true},
		{"method before other-org endpoint", map[string]string{"title": "IDOR", "endpoint": "POST " + otherOrg}, true},
		{"target URL, other-org endpoint", map[string]string{"title": "IDOR", "target": tgtURL, "endpoint": otherOrg}, true},
		{"the target", map[string]string{"title": "IDOR", "target": tgtURL, "endpoint": tgtURL + "/api/orders/7"}, false},
		{"the app's own API subdomain", map[string]string{"title": "IDOR", "target": tgtURL, "endpoint": sameOrg}, false},
		{"relative endpoint", map[string]string{"title": "IDOR", "target": tgtURL, "endpoint": "GET /api/orders/7"}, false},
		{"target by IP", map[string]string{"title": "IDOR", "target": "http://203.0.113.10/", "endpoint": "/api/orders/7"}, false},
		{"SSRF payload in endpoint query", map[string]string{"title": "SSRF", "endpoint": tgtURL + "/fetch?url=" + otherOrg}, false},
		{"payload hosts in description and proof", map[string]string{
			"title": "SSRF", "target": tgtURL, "endpoint": tgtURL + "/fetch",
			"description":        "The fetch endpoint requests any URL, for example " + otherOrg + ".",
			"exploitation_proof": "curl -sk " + tgtURL + "/fetch?url=https://abcdef.oast.live/ -> callback received",
			"poc_script_code":    "curl -sk " + otherOrg,
		}, false},
		{"brand-embedding bucket", map[string]string{"title": "Open bucket", "endpoint": "https://acmecorp-target-assets.s3.amazonaws.com/"}, false},
		{"payload test domain", map[string]string{"title": "Open redirect", "endpoint": "https://evil.com/"}, false},
		{"bare other-org host is not read", map[string]string{"title": "IDOR", "endpoint": "api.partnervendor-backend.net/v1/users"}, false},
		{"file name on a real TLD", map[string]string{"title": "Backup exposed", "target": tgtURL, "endpoint": "backup.zip"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			blocked, reason := a.shouldBlockForTargetScope("report_vulnerability", tc.args)
			if blocked != tc.blocked {
				t.Fatalf("blocked = %v (%q), want %v", blocked, reason, tc.blocked)
			}
			if blocked {
				for _, want := range []string{"different organization", "api.partnervendor-backend.net", "report it again with the target's own URL"} {
					if !strings.Contains(reason, want) {
						t.Fatalf("reason missing %q: %q", want, reason)
					}
				}
			}
		})
	}

	// Wildcard and multi-target scans keep reports unchecked: the prompt says
	// the runtime will usually not refuse them, and the scope is open-ended.
	broad := &Agent{targets: []string{tgtURL}, singleHostScope: false}
	if blocked, reason := broad.shouldBlockForTargetScope("report_vulnerability", map[string]string{"endpoint": otherOrg}); blocked {
		t.Fatalf("a non-single scan must not refuse reports through this guard: %s", reason)
	}
}

// The operator-machine guard refuses loopback, this machine and the
// dashboard listener, not private networks. Its refusals must say so: a
// message that claims RFC1918 or the "local network" is refused teaches the
// model to skip internal targets and SSRF payloads that would be allowed.
func TestOperatorGuardRefusalsDoNotClaimPrivateNetworks(t *testing.T) {
	withScopeguardLookupHost(t, func(string) ([]string, error) { return nil, nil })
	a := &Agent{localGuard: scopeguard.Config{BindAddr: "127.0.0.1", Port: 9137}}

	refusals := []struct {
		tool string
		args map[string]string
	}{
		{"http_request", map[string]string{"url": "http://127.0.0.1:9137/api/scans"}},
		{"terminal_execute", map[string]string{"command": "curl -s http://127.0.0.1:9137/api/scans"}},
		{"report_vulnerability", map[string]string{"title": "x", "endpoint": "127.0.0.1:9137"}},
	}
	for _, r := range refusals {
		blocked, reason := a.shouldBlockForOutOfScope(r.tool, r.args)
		if !blocked {
			t.Fatalf("%s %v: expected an operator-machine refusal", r.tool, r.args)
		}
		lower := strings.ToLower(reason)
		for _, stale := range []string{"rfc1918", "local network"} {
			if strings.Contains(lower, stale) {
				t.Errorf("%s refusal claims %q is refused: %q", r.tool, stale, reason)
			}
		}
		if !strings.Contains(reason, operatorGuardPrivateNote) {
			t.Errorf("%s refusal should say private addresses are not refused: %q", r.tool, reason)
		}
	}

	// The same guard allows a private address that is not this machine.
	if blocked, reason := a.shouldBlockForOutOfScope("terminal_execute", map[string]string{"command": "curl -s http://10.20.30.40/admin"}); blocked {
		t.Fatalf("a private address that is not this machine must not be refused: %s", reason)
	}

	// Every probe and verify tool builds its own refusal string. None may
	// describe the guard as covering the local network.
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			if strings.Contains(strings.ToLower(s), "local network") {
				t.Errorf("%s: string literal says the guard covers the local network: %q", fset.Position(lit.Pos()), s)
			}
			return true
		})
	}
}
