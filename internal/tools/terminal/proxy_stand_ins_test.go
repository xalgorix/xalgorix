package terminal

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestProxyStandIns(t *testing.T) {
	fakes := t.TempDir()
	echo := "#!/bin/sh\necho \"$(basename \"$0\")\" \"$@\"\n"
	for _, name := range []string{"nikto", "openssl", "nmap", "dig"} {
		if err := os.WriteFile(filepath.Join(fakes, name), []byte(echo), 0o755); err != nil { //nolint:gosec // G306: test program
			t.Fatal(err)
		}
	}
	old := selfPath
	selfPath = filepath.Join(fakes, "engine's program")
	t.Cleanup(func() { selfPath = old })
	if err := os.WriteFile(selfPath, []byte("#!/bin/sh\necho 'start-up log' >&2\necho message >&3\necho \"engine $*\"\n"), 0o755); err != nil { //nolint:gosec // G306: test program
		t.Fatal(err)
	}
	t.Setenv("PATH", fakes+":"+os.Getenv("PATH"))

	workDir := t.TempDir()
	dir, err := prepareProxyStandIns(workDir)
	if err != nil {
		t.Fatal(err)
	}
	env := append(commandEnv(t.TempDir(), t.TempDir(), workDir, requestRateRuntime{ProxyBinDir: dir, BinDir: t.TempDir()}),
		"HTTPS_PROXY=http://10.0.0.1:8080")
	for command, want := range map[string]string{
		`nmap -p 80 "a b" host.test`:                             "engine --proxy-port-check nmap -p 80 a b host.test\nmessage\n",
		"naabu -host host.test":                                  "engine --proxy-port-check naabu -host host.test\nmessage\n",
		"nikto -h https://host.test":                             "nikto -h https://host.test -useproxy http://10.0.0.1:8080\n",
		"nikto -h https://host.test -useproxy http://o:1":        "nikto -h https://host.test -useproxy http://o:1\n",
		"openssl s_client -connect host.test:443":                "openssl s_client -proxy 10.0.0.1:8080 -connect host.test:443\n",
		"openssl s_client -connect host.test:443 -proxy o:1":     "openssl s_client -connect host.test:443 -proxy o:1\n",
		"openssl x509 -noout -in s_client.pem":                   "openssl x509 -noout -in s_client.pem\n",
		"dig +short host.test || echo no answer from the lookup": "no answer from the lookup\ndig: not available here.",
	} {
		cmd := exec.Command("bash", "-c", command)
		cmd.Env = env
		var out, messages strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &messages
		if err := cmd.Run(); err != nil {
			t.Errorf("%s: %v", command, err)
		}
		if got := out.String() + messages.String(); !strings.HasPrefix(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", command, got, want)
		}
	}
}
