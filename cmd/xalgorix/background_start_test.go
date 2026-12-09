package main

import (
	"slices"
	"strings"
	"testing"
)

// The fallback start must run the binary directly. Sourcing the env file in a
// shell executed command substitutions stored in its values, and values can be
// written through the API.
func TestBackgroundStartCommandRunsBinaryWithoutShell(t *testing.T) {
	cmd := backgroundStartCommand("/usr/local/bin/xalgorix", "/home/op", []string{"PATH=/usr/bin", "HOME=/home/op"})
	if want := []string{"/usr/local/bin/xalgorix", "--web"}; !slices.Equal(cmd.Args, want) {
		t.Fatalf("args = %q, want %q", cmd.Args, want)
	}
	if cmd.Path != "/usr/local/bin/xalgorix" {
		t.Fatalf("path = %q, want the install path", cmd.Path)
	}
	for _, a := range cmd.Args {
		if strings.Contains(a, "bash") || strings.Contains(a, "source") || strings.Contains(a, ".xalgorix.env") {
			t.Fatalf("start command must not go through a shell or source the env file: %q", cmd.Args)
		}
	}
	if cmd.Dir != "/home/op" {
		t.Fatalf("dir = %q, want the home directory", cmd.Dir)
	}
	if !slices.Equal(cmd.Env, []string{"PATH=/usr/bin", "HOME=/home/op"}) {
		t.Fatalf("env = %q, want the inherited environment", cmd.Env)
	}
}

func TestBackgroundStartCommandDefaultsHome(t *testing.T) {
	cmd := backgroundStartCommand("/usr/local/bin/xalgorix", "", []string{"PATH=/usr/bin"})
	if cmd.Dir != "/root" {
		t.Fatalf("dir = %q, want /root", cmd.Dir)
	}
	if !slices.Contains(cmd.Env, "HOME=/root") {
		t.Fatalf("env %q must carry HOME so the server finds its env file", cmd.Env)
	}
}
