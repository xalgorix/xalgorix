package browser

import "testing"

func TestLoginInputValid(t *testing.T) {
	cases := []struct {
		name string
		in   LoginInput
		want bool
	}{
		{"empty", LoginInput{}, false},
		{"url only", LoginInput{LoginURL: "https://x/login"}, false},
		{"missing password", LoginInput{LoginURL: "https://x/login", Username: "u"}, false},
		{"blank url", LoginInput{LoginURL: "   ", Username: "u", Password: "p"}, false},
		{"complete", LoginInput{LoginURL: "https://x/login", Username: "u", Password: "p"}, true},
	}
	for _, c := range cases {
		if got := c.in.valid(); got != c.want {
			t.Errorf("%s: valid()=%v want %v", c.name, got, c.want)
		}
	}
}

func TestLoginAndCaptureRejectsIncomplete(t *testing.T) {
	// An incomplete login must fail fast without touching the browser.
	if _, err := LoginAndCaptureCookies("ctx-test", nil, LoginInput{LoginURL: "https://x/login"}); err == nil {
		t.Error("expected error for an incomplete login input")
	}
}
