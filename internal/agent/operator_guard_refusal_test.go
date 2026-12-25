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

// The operator-machine guard refuses loopback, this machine and the
// dashboard listener, not private networks. Its refusals must say so: a
// message that claims RFC1918 or the "local network" is refused teaches the
// model to skip internal targets and SSRF payloads that would be allowed
// (#911 follow-up).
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
