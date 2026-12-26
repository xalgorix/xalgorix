package reporting

import (
	"strings"
	"testing"
)

const fullImpact = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"

func TestHighIntegrityNeedsProofOfControl(t *testing.T) {
	tests := []struct {
		name, title, proof string
		want               bool
	}{
		{"code execution", "Command injection", "The id command returned uid=33(www-data)", true},
		{"rce as a word", "Template injection", "RCE confirmed: the template printed the host name", true},
		{"account taken over", "IDOR in profile update", "Logged in as the victim with the new address", true},
		{"takeover shown", "Password reset flaw", "Full account takeover: the reset link of user B opened their account", true},
		{"password changed", "Missing authentication", "The victim's password was changed to the test value and the old one stopped working", true},
		{"anonymous write", "Open storage bucket", "=== Unauthenticated PUT ===\nHTTP/1.1 200 OK", true},
		{"forged token", "JWT signature never verified", "A forged admin token returned the user list", true},
		{"role in the response", "Privilege escalation through mass assignment", `{"id": 7, "role": "team-admin"}`, true},
		{"login bypassed", "SQL injection authentication bypass", "The password check was bypassed and the dashboard loaded", true},
		{"empty password", "Empty password accepted for the administrator", "session from an empty password -> HTTP 200", true},
		{"file planted", "Arbitrary file write in the export", "The file was written to /static/probe.txt and served back", true},

		{"rce inside resource", "Information disclosure", "The resource list and its source were returned", false},
		{"uid inside uuid", "Information disclosure", "uuid=6f1c returned the invoice", false},
		{"read-only dump", "SQL injection", "UNION SELECT returned the users table with password hashes", false},
		{"brute force without a hit", "Unlimited OTP attempts", "50 wrong codes in a row were answered with the same error", false},
		{"takeover that could follow", "Password reset flaw", "The code is in the response, which could lead to account takeover", false},
		{"write refused", "Public storage bucket", "Anonymous write is denied with 403", false},
		{"takeover ruled out", "Password reset flaw", "Account takeover was not possible with the leaked code", false},
		{"code execution refuted", "File upload", "No code execution: the file is served as text", false},
		{"role only claimed in the title", "Privilege escalation through mass assignment", "The request was answered with 200", false},
		{"role without such a claim", "Verbose profile response", `{"id": 7, "role": "admin"}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasHighIntegrityProof(tt.title, tt.proof); got != tt.want {
				t.Errorf("hasHighIntegrityProof(%q, %q) = %v, want %v", tt.title, tt.proof, got, tt.want)
			}
			kept := strings.Contains(reconcileCVSS(fullImpact, "9.1", "critical", tt.title, tt.proof).Vector, "/I:H/")
			if kept != tt.want {
				t.Errorf("I:H kept = %v, want %v", kept, tt.want)
			}
		})
	}
}

func TestReconcileCVSSKeepsSomeImpact(t *testing.T) {
	tests := []struct{ name, vector, proof, want, severity string }{
		{
			"messages sent without limit", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H",
			"40 requests in a row each sent a text message to the test phone", "/C:N/I:L/A:L", "medium",
		},
		{
			"only integrity claimed", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
			"The form accepted the hardcoded value for every reference", "/C:N/I:L/A:N", "medium",
		},
		{
			"confidentiality remains", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			"The resource list returned every invoice", "/C:H/I:N/A:N", "high",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := reconcileCVSS(tt.vector, "9.8", "critical", "Finding", tt.proof)
			if !strings.HasSuffix(r.Vector, tt.want) || r.Severity != tt.severity {
				t.Errorf("got %s (%s), want %s (%s)", r.Vector, r.Severity, tt.want, tt.severity)
			}
			if len(r.ImpactChanges) == 0 || !strings.Contains(r.Vector, strings.TrimPrefix(r.ImpactChanges[0], "I:H → ")) {
				t.Errorf("changes %v do not describe %s", r.ImpactChanges, r.Vector)
			}
		})
	}
}

func TestHighAvailabilityNeedsWholeWords(t *testing.T) {
	for proof, want := range map[string]bool{
		"The service became unavailable for two minutes": true,
		"whoami printed www-data":                        true,
		"The resource and its source were returned":      false,
		"uuid=6f1c returned the invoice":                 false,
		"The service did not become unavailable":         false,
	} {
		if got := hasHighAvailabilityProof(proof); got != want {
			t.Errorf("hasHighAvailabilityProof(%q) = %v, want %v", proof, got, want)
		}
	}
}
