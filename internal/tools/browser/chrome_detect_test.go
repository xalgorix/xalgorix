package browser

import "testing"

// TestIsGoogleChrome exercises the name-based fallback. The paths are
// nonexistent so `--version` always fails, making the result depend only on
// the binary name rather than whatever browser the test host has installed.
func TestIsGoogleChrome(t *testing.T) {
	cases := map[string]bool{
		"/nonexistent/chromium":                 false,
		"/nonexistent/chromium-browser":         false,
		"/nonexistent/bin/chromium":             false,
		"/nonexistent/google-chrome":            true,
		"/nonexistent/google-chrome-stable":     true,
		"/opt/nonexistent/google/chrome/chrome": true,
		"/nonexistent/chrome":                   true,
	}
	for path, want := range cases {
		if got := isGoogleChrome(path); got != want {
			t.Errorf("isGoogleChrome(%q) = %v, want %v", path, got, want)
		}
	}
}
