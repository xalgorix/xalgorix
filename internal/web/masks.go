package web

import (
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/auth"
)

// maskSecret hides a secret in a JSON response. The dashboard sends the masked
// value back when nobody changed it, and isMaskedSecret recognizes it.
func maskSecret(v string) string {
	if len(v) > 8 {
		return "****" + v[len(v)-8:]
	}
	if v != "" {
		return "****"
	}
	return ""
}

// isMaskedSecret reports whether v is a masked value, not a real secret.
func isMaskedSecret(v string) bool {
	v = strings.TrimSpace(v)
	return strings.HasPrefix(v, "****") || strings.Contains(v, "••••")
}

// maskProfile returns a copy of p with its API key, access token and refresh
// token masked. Every other field is copied unchanged.
func maskProfile(p auth.Profile) auth.Profile {
	out := p
	out.APIKey = maskSecret(p.APIKey)
	out.AccessToken = maskSecret(p.AccessToken)
	out.RefreshToken = maskSecret(p.RefreshToken)
	return out
}
