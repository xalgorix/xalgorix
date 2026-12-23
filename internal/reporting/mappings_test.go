package reporting

import "testing"

func TestOWASPCategoryID(t *testing.T) {
	for value, want := range map[string]string{
		"":                               "",
		"A03":                            "A03",
		"a3":                             "A03",
		"A10":                            "A10",
		"A03:2021":                       "A03",
		"A03:2021 Injection":             "A03",
		"A03:2021-Injection":             "A03",
		"A03:2021 – Injection":           "A03",
		"A01:2021 Broken Access Control": "A01",
		"OWASP A10:2021 Server-Side Request Forgery (SSRF)": "A10",
		"Security Misconfiguration":                         "A05",
		// Other editions number the categories differently.
		"A05:2025 Injection":                          "A03",
		"A03:2017 Sensitive Data Exposure":            "",
		"API4:2023 Unrestricted Resource Consumption": "",
		"none": "",
	} {
		if got := OWASPCategoryID(value); got != want {
			t.Errorf("OWASPCategoryID(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestInferMappingsOWASP(t *testing.T) {
	tests := []struct {
		name     string
		vuln     Vuln
		id, desc string
	}{
		{"with name", Vuln{OWASP: "A03:2021 Injection"}, "A03", "Injection"},
		{"other edition falls back to the CWE", Vuln{OWASP: "API1:2023 Broken Object Level Authorization", CWE: "CWE-639"}, "A01", "Broken Access Control"},
		{"unknown stays as given", Vuln{OWASP: " API4:2023 Unrestricted Resource Consumption "}, "API4:2023 Unrestricted Resource Consumption", ""},
	}
	for _, tt := range tests {
		if m := InferMappings(tt.vuln); m.OWASP != tt.id || m.OWASPName != tt.desc {
			t.Errorf("%s: got %q %q, want %q %q", tt.name, m.OWASP, m.OWASPName, tt.id, tt.desc)
		}
	}
}

func TestFitText(t *testing.T) {
	measure := func(s string) float64 { return float64(len([]rune(s))) }
	for _, tt := range []struct {
		in    string
		width float64
		want  string
	}{
		{"short", 10, "short"},
		{"Broken Access Control", 12, "Broken Ac..."},
		{"Broken Access Control", 10, "Broken..."},
		{"already cut...", 10, "already..."},
		{"数据库注入漏洞", 6, "数据库..."},
		{"abc", 2, ""},
	} {
		if got := FitText(measure, tt.in, tt.width); got != tt.want {
			t.Errorf("FitText(%q, %v) = %q, want %q", tt.in, tt.width, got, tt.want)
		}
	}
}
