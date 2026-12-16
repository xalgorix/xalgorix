package agent

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var operatorEnvName = regexp.MustCompile(`XALGORIX_[A-Z0-9_]+`)

// The probe and verifier tools put every string they build into requests to
// the target, so none of their source may carry a scanner-identifying literal.
// Comments are not checked; only string literals are.
func TestTargetFacingProbeSourcesHaveNoBrandLiterals(t *testing.T) {
	files, err := filepath.Glob("verify_*.go")
	if err != nil {
		t.Fatal(err)
	}
	// The other agent files that build requests to the target.
	files = append(files, "batch_probe.go", "probe_body_contract.go", "probe_hypothesis.go",
		"authz_matrix.go", "oob_verify.go", "injection_point.go", "har_ingest.go")
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		checked++
		ast.Inspect(f, func(n ast.Node) bool {
			if _, isImport := n.(*ast.ImportSpec); isImport {
				return false // module paths are not request content
			}
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			value, err := strconv.Unquote(lit.Value)
			if err != nil {
				value = lit.Value
			}
			// Operator setting names (XALGORIX_*) appear in operator-facing
			// messages, never in requests.
			value = operatorEnvName.ReplaceAllString(value, "")
			if strings.Contains(strings.ToLower(value), "xalg") {
				t.Errorf("%s: string literal %s carries a scanner brand token", fset.Position(lit.Pos()), lit.Value)
			}
			return true
		})
	}
	if checked < 12 {
		t.Fatalf("expected to scan the probe sources, scanned only %d files", checked)
	}
}

// Prompt examples are copied by the model into the target: a signup example
// with a branded inbox name ends up as an account on every target.
func TestPromptSignupExamplesAreBrandFree(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "agent_prompt.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	branded := regexp.MustCompile(`(?i)(username=xalg|xalg[a-z0-9._-]*@)`)
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if ok && lit.Kind == token.STRING && branded.MatchString(lit.Value) {
			t.Errorf("%s: prompt example uses a branded inbox or username: %q", fset.Position(lit.Pos()), branded.FindString(lit.Value))
		}
		return true
	})
}

func TestProbeMarkersAreBrandFreeAndFresh(t *testing.T) {
	tagName := regexp.MustCompile(`^<[a-z][a-z0-9]{9}>$`)
	rawSeen := map[string]bool{}
	for i := 0; i < 50; i++ {
		raw, encoded := xssScreenMarkers()
		if !tagName.MatchString(raw) {
			t.Fatalf("XSS screen marker %q is not a letter-led tag", raw)
		}
		if encoded != "&lt;"+raw[1:len(raw)-1]+"&gt;" {
			t.Fatalf("encoded marker %q does not match raw %q", encoded, raw)
		}
		rawSeen[raw] = true
	}
	if len(rawSeen) < 45 {
		t.Fatalf("XSS screen markers barely vary: %d distinct of 50", len(rawSeen))
	}

	// Same 21-character length as before: agents size identifiers around it.
	timingShape := regexp.MustCompile(`^[a-z][a-z0-9]{4}[0-9a-f]{16}$`)
	nonces := map[string]bool{}
	for i := 0; i < 50; i++ {
		n := newTimingNonce()
		if !timingShape.MatchString(n) || strings.Contains(n, "xalg") {
			t.Fatalf("timing nonce %q must be 21 brand-free characters, letter first", n)
		}
		nonces[n] = true
	}
	if len(nonces) != 50 {
		t.Fatalf("timing nonces repeat: %d distinct of 50", len(nonces))
	}

	// Same shape as the fixed value it replaced, so validators react the same.
	sentinelShape := regexp.MustCompile(`^[a-z]{8}_[a-z]{5}$`)
	sentinels := map[string]bool{}
	for i := 0; i < 50; i++ {
		s := newBodyContractSentinel()
		if !sentinelShape.MatchString(s) || strings.Contains(s, "xalg") {
			t.Fatalf("body-contract sentinel %q must be 8 letters, '_', 5 letters, brand-free", s)
		}
		sentinels[s] = true
	}
	if len(sentinels) < 45 {
		t.Fatalf("body-contract sentinels barely vary: %d distinct of 50", len(sentinels))
	}

	soft := authBypassSoftURL("https://app.example", "/admin/users", "?page=2")
	if !strings.HasPrefix(soft, "https://app.example/admin/users-") || !strings.HasSuffix(soft, "?page=2") {
		t.Fatalf("soft-404 control %q lost the sibling shape", soft)
	}
	if strings.Contains(strings.ToLower(soft), "xalg") {
		t.Fatalf("soft-404 control %q carries a scanner brand token", soft)
	}
	if soft == authBypassSoftURL("https://app.example", "/admin/users", "?page=2") {
		t.Fatal("soft-404 control path must be fresh per call")
	}

	m, err := newXXEProbeMarkers()
	if err != nil {
		t.Fatal(err)
	}
	missing := xxeMissingFileURI(m)
	tokens := []string{m.Nonce, m.Start, m.End, m.Control}
	for i, a := range tokens {
		if len(a) != 32 || strings.Contains(strings.ToLower(a), "xalg") {
			t.Fatalf("XXE token %q must be 32 hex characters and brand-free", a)
		}
		for j, b := range tokens {
			if i != j && strings.Contains(a, b) {
				t.Fatalf("XXE tokens overlap: %q contains %q", a, b)
			}
		}
	}
	if !strings.HasPrefix(missing, "file:///") || strings.Contains(strings.ToLower(missing), "xalg") {
		t.Fatalf("missing-file control URI %q", missing)
	}
	for _, anchor := range []string{m.Start, m.End, m.Control} {
		if strings.Contains(missing, anchor) {
			t.Fatalf("an echoed missing-file URI would contain anchor %q", anchor)
		}
	}
	if other, _ := newXXEProbeMarkers(); other.Start == m.Start {
		t.Fatal("XXE anchors must be fresh per call")
	}
}
