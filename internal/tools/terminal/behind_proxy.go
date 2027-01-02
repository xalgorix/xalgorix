package terminal

import (
	"errors"
	"os/exec"

	"github.com/xalgord/xalgorix/v4/internal/config"
	egressproxy "github.com/xalgord/xalgorix/v4/internal/proxy"
)

// errNotBehindProxy is what the agent reads instead of a command's output. The
// [BLOCKED] mark keeps the command from counting as a test that ran.
var errNotBehindProxy = errors.New("[BLOCKED] Command not started: a proxy is required, and this machine cannot keep commands behind it, so the command could connect to the target directly. " +
	"Nothing was sent. Use http_request and browser_action instead, which go through the proxy. What needs a command cannot be tested here; it says nothing about the target")

// IsolateCommand makes cmd run inside the scan's own PID namespace; see
// isolateCommand. Call it after cmd.Path, cmd.Args and cmd.Dir are final and
// before Start. memLimitBytes is the address-space limit the command should
// apply to itself (0 = none).
//
// Where no proxy is required, a command that cannot be isolated runs as it is.
// With a required proxy it must not use this machine's network, because a
// program that ignores the proxy variables would show the machine's address to
// the target. It then gets at least the network whose only way out is the
// proxy, and without that an error: cmd must not be started.
func IsolateCommand(contextID string, cmd *exec.Cmd, memLimitBytes int64) error {
	if isolateCommand(contextID, cmd, memLimitBytes) || !egressproxy.Required() {
		return nil
	}
	if nsPath, ok := egressproxy.EgressNamespace(); ok && enterNetwork(cmd, nsPath) {
		return nil
	}
	if config.Get().ProxyAllowDirectCommands {
		return nil
	}
	return errNotBehindProxy
}

// enterNetwork rewrites cmd so it runs in the network namespace at nsPath. It
// reports false, leaving cmd untouched, when that is not possible.
func enterNetwork(cmd *exec.Cmd, nsPath string) bool {
	if cmd.Err != nil || cmd.Path == "" || len(cmd.Args) == 0 {
		return false
	}
	nsenter, err := exec.LookPath("nsenter")
	if err != nil {
		return false
	}
	cmd.Args = append([]string{nsenter, "--net=" + nsPath, "--", cmd.Path}, cmd.Args[1:]...)
	cmd.Path = nsenter
	return true
}
