package browser

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestSnapshotRefAttrIsRandomAndBrandFree(t *testing.T) {
	shape := regexp.MustCompile(`^data-[a-z]{8}$`)
	if !shape.MatchString(snapshotRefAttr) {
		t.Fatalf("snapshotRefAttr = %q, want data- plus 8 random letters", snapshotRefAttr)
	}
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		a := newSnapshotRefAttr()
		if !shape.MatchString(a) || strings.Contains(a, "xalg") {
			t.Fatalf("newSnapshotRefAttr() = %q", a)
		}
		seen[a] = true
	}
	if len(seen) < 45 {
		t.Fatalf("attribute names barely vary: %d distinct of 50", len(seen))
	}
}

// The snapshot script runs inside the target's page, and other literals here
// go to the target too, so browser.go must not carry a scanner brand token in
// any string literal (imports and operator setting names aside). The snapshot
// script must also read and write the ref attribute only through the
// placeholder that takeSnapshot replaces.
func TestBrowserSourceHasNoBrandLiterals(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "browser.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Operator setting names (XALGORIX_*) appear only in operator-facing errors.
	operatorEnvName := regexp.MustCompile(`XALGORIX_[A-Z0-9_]+`)
	placeholderUses := 0
	ast.Inspect(f, func(n ast.Node) bool {
		if _, isImport := n.(*ast.ImportSpec); isImport {
			return false // module paths are not page content
		}
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		value, err := strconv.Unquote(lit.Value)
		if err != nil {
			value = lit.Value
		}
		if strings.Contains(strings.ToLower(operatorEnvName.ReplaceAllString(value, "")), "xalg") {
			t.Errorf("%s: string literal carries a scanner brand token", fset.Position(lit.Pos()))
		}
		if strings.Contains(value, "setAttribute(") || strings.Contains(value, "getAttribute(") {
			placeholderUses += strings.Count(value, snapshotRefAttrPlaceholder)
		}
		return true
	})
	if placeholderUses != 2 {
		t.Fatalf("snapshot script uses the ref-attribute placeholder %d times, want 2 (set + label lookup)", placeholderUses)
	}
}
