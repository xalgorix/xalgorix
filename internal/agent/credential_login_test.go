package agent

import "testing"

func TestLoginSpecUsable(t *testing.T) {
	cases := []struct {
		name string
		spec *LoginSpec
		want bool
	}{
		{"nil", nil, false},
		{"empty", &LoginSpec{}, false},
		{"url only", &LoginSpec{LoginURL: "https://x/login"}, false},
		{"no password", &LoginSpec{LoginURL: "https://x/login", Username: "u"}, false},
		{"blank url", &LoginSpec{LoginURL: "   ", Username: "u", Password: "p"}, false},
		{"complete", &LoginSpec{LoginURL: "https://x/login", Username: "u", Password: "p"}, true},
	}
	for _, c := range cases {
		if got := c.spec.usable(); got != c.want {
			t.Errorf("%s: usable()=%v want %v", c.name, got, c.want)
		}
	}
}

func TestSetTargetLoginClearsOnUnusable(t *testing.T) {
	a := &Agent{}
	a.SetTargetLogin(&LoginSpec{LoginURL: "https://x/login", Username: "u", Password: "p"})
	if a.loginA == nil {
		t.Fatal("expected loginA set for a complete spec")
	}
	a.SetTargetLogin(&LoginSpec{LoginURL: "https://x/login"}) // incomplete
	if a.loginA != nil {
		t.Error("expected loginA cleared for an incomplete spec")
	}
	a.SetTargetLoginSecondary(nil)
	if a.loginB != nil {
		t.Error("expected loginB nil for nil spec")
	}
}

func TestMergeAuthSpecs(t *testing.T) {
	cases := []struct {
		name               string
		primary, secondary string
		want               string
	}{
		{"both empty", "", "", ""},
		{"primary only", "Cookie: a=1", "", "Cookie: a=1"},
		{"secondary only", "", "Cookie: a=1", "Cookie: a=1"},
		{"trims", "  Cookie: a=1  ", "  ", "Cookie: a=1"},
		{"joined, primary first", "Cookie: a=1", "Authorization: Bearer x", "Cookie: a=1\nAuthorization: Bearer x"},
	}
	for _, c := range cases {
		if got := mergeAuthSpecs(c.primary, c.secondary); got != c.want {
			t.Errorf("%s: mergeAuthSpecs(%q,%q)=%q want %q", c.name, c.primary, c.secondary, got, c.want)
		}
	}
}
