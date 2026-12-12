package web

import "testing"

func TestLoginConfigUsable(t *testing.T) {
	cases := []struct {
		name string
		cfg  *LoginConfig
		want bool
	}{
		{"nil", nil, false},
		{"empty", &LoginConfig{}, false},
		{"missing password", &LoginConfig{LoginURL: "https://x/login", Username: "u"}, false},
		{"blank url", &LoginConfig{LoginURL: "  ", Username: "u", Password: "p"}, false},
		{"complete", &LoginConfig{LoginURL: "https://x/login", Username: "u", Password: "p"}, true},
	}
	for _, c := range cases {
		if got := c.cfg.usable(); got != c.want {
			t.Errorf("%s: usable()=%v want %v", c.name, got, c.want)
		}
	}
}

func TestLoginConfigToAgentLogin(t *testing.T) {
	if (*LoginConfig)(nil).toAgentLogin() != nil {
		t.Error("nil config should convert to nil LoginSpec")
	}
	if (&LoginConfig{LoginURL: "https://x/login"}).toAgentLogin() != nil {
		t.Error("incomplete config should convert to nil LoginSpec")
	}
	got := (&LoginConfig{
		LoginURL:         "  https://x/login  ",
		Username:         "alice",
		Password:         "secret",
		UsernameSelector: "  #user  ",
	}).toAgentLogin()
	if got == nil {
		t.Fatal("complete config should convert to a LoginSpec")
	}
	if got.LoginURL != "https://x/login" {
		t.Errorf("LoginURL not trimmed: %q", got.LoginURL)
	}
	if got.UsernameSelector != "#user" {
		t.Errorf("UsernameSelector not trimmed: %q", got.UsernameSelector)
	}
	if got.Username != "alice" || got.Password != "secret" {
		t.Errorf("credentials not carried: %+v", got)
	}
}
