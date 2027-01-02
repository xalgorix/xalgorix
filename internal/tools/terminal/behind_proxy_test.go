package terminal

import (
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	egressproxy "github.com/xalgord/xalgorix/v4/internal/proxy"
)

// requireProxyWithoutIsolation sets up a required proxy on a machine that
// cannot keep commands behind it. Root is skipped: there the real network for
// the commands would be created, or the one of a running scanner replaced.
func requireProxyWithoutIsolation(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root can keep commands behind the proxy")
	}
	if err := egressproxy.InitWithPolicy(true, true, "http://127.0.0.1:1", "", "", time.Second); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(egressproxy.Reset)
}

// directTarget counts the connections it gets. None of them used the proxy.
func directTarget(t *testing.T) (port string, connections *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	connections = new(atomic.Int32)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			_, _ = c.Write([]byte("hello\n"))
			_ = c.Close()
		}
	}()
	_, port, _ = net.SplitHostPort(l.Addr().String())
	return port, connections
}

func TestCommandThatCannotBeKeptBehindTheProxyIsRefused(t *testing.T) {
	requireProxyWithoutIsolation(t)
	port, connections := directTarget(t)
	connect := "echo started; exec 3<>/dev/tcp/127.0.0.1/" + port + "; cat <&3"

	result, err := ExecuteCommandForContext("direct-refused", connect)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(result.Output, "[BLOCKED] ") || strings.Contains(result.Output, "started\n") || connections.Load() != 0 {
		t.Fatalf("the command ran without the proxy: %d connections, output %q", connections.Load(), result.Output)
	}

	cfg := config.Get()
	previous := cfg.ProxyAllowDirectCommands
	cfg.ProxyAllowDirectCommands = true
	t.Cleanup(func() { cfg.ProxyAllowDirectCommands = previous })
	if result, err = ExecuteCommandForContext("direct-allowed", connect); err != nil || !strings.Contains(result.Output, "hello") {
		t.Fatalf("the setting did not allow the command: %q %v", result.Output, err)
	}
}

func TestCommandsRunAsBeforeWithoutARequiredProxy(t *testing.T) {
	cfg := config.Get()
	previous := cfg.ProcessIsolation
	cfg.ProcessIsolation = false
	t.Cleanup(func() { cfg.ProcessIsolation = previous })

	cmd := exec.Command("true")
	path := cmd.Path
	if err := IsolateCommand("no-proxy", cmd, 0); err != nil || cmd.Path != path {
		t.Fatalf("err %v, command %q", err, cmd.Args)
	}
}

func TestEnterNetworkKeepsTheCommand(t *testing.T) {
	nsenter, err := exec.LookPath("nsenter")
	if err != nil {
		t.Skip("nsenter is not installed")
	}
	cmd := exec.Command("bash", "-c", "echo $1", "--", "a b")
	bash := cmd.Path
	if !enterNetwork(cmd, "/run/netns/x") {
		t.Fatal("not entered")
	}
	want := []string{nsenter, "--net=/run/netns/x", "--", bash, "-c", "echo $1", "--", "a b"}
	if cmd.Path != nsenter || !slices.Equal(cmd.Args, want) {
		t.Fatalf("got %q, want %q", cmd.Args, want)
	}
	if missing := exec.Command("no-such-program-here"); enterNetwork(missing, "/run/netns/x") || missing.Err == nil {
		t.Fatal("a program that does not exist must stay an error")
	}
}
