package terminal

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/portcheck"
)

// selfPath is read at start: after an update replaced the program's file, the
// system would name the deleted one.
var selfPath, selfPathErr = os.Executable()

// prepareProxyStandIns writes stand-ins for the programs that cannot work, or
// need to be told how, when the proxy is the only way out of a command's
// network. It returns their directory, which goes first on the PATH. Most
// HTTP tools are not here: they follow the proxy variables by themselves.
func prepareProxyStandIns(workDir string) (string, error) {
	if selfPathErr != nil {
		return "", selfPathErr
	}
	dir := filepath.Join(workDir, ".xalgorix-proxy", "bin")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	scripts := map[string]string{}
	// Package portcheck does what these two are used for. The program logs its
	// own settings while it starts, which do not belong in a command's output,
	// so its messages for the command use descriptor 3.
	for _, name := range []string{"nmap", "naabu"} {
		scripts[name] = fmt.Sprintf("HOME=%s %s=%s exec %s %s %s \"$@\" 3>&2 2>/dev/null", shellQuote(filepath.Dir(dir)),
			portcheck.UserAgentEnv, shellQuote(config.Get().EffectiveScanUserAgent()), shellQuote(selfPath), portcheck.Flag, name)
	}
	for _, name := range []string{"dig", "host", "nslookup", "whois"} {
		scripts[name] = "echo '" + name + ": not available here. All traffic goes through an HTTP proxy, which carries no DNS or whois queries; " +
			"this says nothing about the name. The proxy looks names up itself: request the URL instead.' >&2\nexit 1"
	}
	// These two have their own options for a proxy.
	for name, script := range map[string]string{
		"nikto": `case " $* " in *" -useproxy"*) exec %[1]s "$@";; esac
exec %[1]s "$@" -useproxy "$HTTPS_PROXY"`,
		"openssl": `case " $* " in " s_client "*" -proxy "*) ;; " s_client "*) shift; set -- s_client -proxy "${HTTPS_PROXY#*://}" "$@";; esac
exec %[1]s "$@"`,
	} {
		if path, err := exec.LookPath(name); err == nil {
			scripts[name] = fmt.Sprintf(script, shellQuote(path))
		}
	}
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil { //nolint:gosec // G306: generated executable wrapper needs exec bit
			return "", err
		}
	}
	return dir, nil
}
