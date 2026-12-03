package agent

import (
	"encoding/json"
	"testing"
)

func TestFlexIntUnmarshal(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    int
		wantErr bool
	}{
		{"number", `6`, 6, false},
		{"string-wrapped", `"6"`, 6, false},
		{"string-with-space", `" 6 "`, 6, false},
		{"whole-float", `6.0`, 6, false},
		{"empty-string", `""`, 0, false},
		{"null", `null`, 0, false},
		{"zero", `0`, 0, false},
		{"non-numeric-string", `"recon"`, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var f flexInt
			err := json.Unmarshal([]byte(c.in), &f)
			if c.wantErr {
				if err == nil {
					t.Fatalf("want error for %q, got none (value %d)", c.in, int(f))
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", c.in, err)
			}
			if int(f) != c.want {
				t.Fatalf("flexInt(%q) = %d, want %d", c.in, int(f), c.want)
			}
		})
	}
}

func TestFlexStringListUnmarshal(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    []string
		wantErr bool
	}{
		{"array", `["a","b"]`, []string{"a", "b"}, false},
		{"single-string", `"recon"`, []string{"recon"}, false},
		{"empty-string", `""`, nil, false},
		{"null", `null`, nil, false},
		{"empty-object", `{}`, nil, false},
		{"placeholder-object", `{"x":1}`, nil, false},
		{"empty-array", `[]`, nil, false},
		{"array-mixed-elements", `["recon",2,{},"","x"]`, []string{"recon", "2", "x"}, false},
		{"scalar-number", `5`, nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var l flexStringList
			err := json.Unmarshal([]byte(c.in), &l)
			if c.wantErr {
				if err == nil {
					t.Fatalf("want error for %q, got none (%v)", c.in, l)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", c.in, err)
			}
			if !equalStrings([]string(l), c.want) {
				t.Fatalf("flexStringList(%q) = %v, want %v", c.in, []string(l), c.want)
			}
		})
	}
}

// TestBuildPlanDecodeCoercesFieldLeaks feeds the field-observed malformed shapes
// through the real decode path (decodeToolListArg into []planTaskInput) and
// asserts they now parse instead of rejecting the whole plan.
func TestBuildPlanDecodeCoercesFieldLeaks(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		wantPhase int
		wantDeps  []string
	}{
		{
			name:      "well-formed-unchanged",
			raw:       `[{"id":"recon","title":"Recon","phase":1,"vuln_class":"recon","depends_on":["seed"]}]`,
			wantPhase: 1,
			wantDeps:  []string{"seed"},
		},
		{
			name:      "phase-as-string",
			raw:       `[{"id":"recon","title":"Recon","phase":"1","vuln_class":"recon","endpoint":"https://x/"}]`,
			wantPhase: 1,
			wantDeps:  nil,
		},
		{
			name:      "depends_on-as-empty-object",
			raw:       `[{"id":"recon","title":"Recon","phase":2,"depends_on":{}}]`,
			wantPhase: 2,
			wantDeps:  nil,
		},
		{
			name:      "depends_on-as-single-string",
			raw:       `[{"id":"sqli","title":"SQLi","phase":"6","depends_on":"recon"}]`,
			wantPhase: 6,
			wantDeps:  []string{"recon"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var inputs []planTaskInput
			if err := decodeToolListArg(c.raw, &inputs, "tasks"); err != nil {
				t.Fatalf("decodeToolListArg rejected %q: %v", c.raw, err)
			}
			if len(inputs) != 1 {
				t.Fatalf("got %d tasks, want 1", len(inputs))
			}
			if int(inputs[0].Phase) != c.wantPhase {
				t.Fatalf("phase = %d, want %d", int(inputs[0].Phase), c.wantPhase)
			}
			if !equalStrings([]string(inputs[0].DependsOn), c.wantDeps) {
				t.Fatalf("depends_on = %v, want %v", []string(inputs[0].DependsOn), c.wantDeps)
			}
		})
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
