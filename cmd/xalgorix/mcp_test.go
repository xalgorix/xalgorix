package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMCPHelperProcess is not a test: TestMCPKeepsStdoutForTheProtocol runs
// it as the xalgorix command.
func TestMCPHelperProcess(t *testing.T) {
	if os.Getenv("XALGORIX_TEST_MCP_HELPER") != "1" {
		t.Skip("helper process for TestMCPKeepsStdoutForTheProtocol")
	}
	i := slices.Index(os.Args, "--")
	os.Args = append([]string{"xalgorix"}, os.Args[i+1:]...)
	main()
	os.Exit(0)
}

func mcpCommand(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=TestMCPHelperProcess", "--", "--mcp"}, args...)...)
	home := t.TempDir()
	cmd.Env = append(os.Environ(),
		"XALGORIX_TEST_MCP_HELPER=1", "HOME="+home, "XALGORIX_HOME="+home, "XALGORIX_DATA_DIR="+home+"/data",
		"XALGORIX_DEBUG_CONFIG=1",            // prints while loading
		"XALGORIX_LLM=", "XALGORIX_API_KEY=", // none is needed
	)
	return cmd
}

// Any other text on stdout makes a client drop the connection.
func TestMCPKeepsStdoutForTheProtocol(t *testing.T) {
	cmd := mcpCommand(t, "--target", "https://app.example.com", "--allow-host", "login.example.net")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scan_info","arguments":{}}}`,
	} {
		if _, err := io.WriteString(stdin, line+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	lines := bufio.NewReader(out)
	for range 2 { // the replies; then the client leaves
		line, err := lines.ReadString('\n')
		stdout.WriteString(line)
		if err != nil {
			break
		}
	}
	_ = stdin.Close()
	_, _ = stdout.ReadFrom(lines)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the server did not end cleanly when its client left: %v\n%s", err, stderr.String())
	}

	replies := 0
	for line := range strings.Lines(stdout.String()) {
		var msg struct {
			JSONRPC string `json:"jsonrpc"`
		}
		if err := json.Unmarshal([]byte(line), &msg); err != nil || msg.JSONRPC != "2.0" {
			t.Errorf("stdout carries something other than the protocol: %q", line)
			continue
		}
		replies++
	}
	if replies != 2 {
		t.Errorf("got %d replies, want 2; stderr:\n%s", replies, stderr.String())
	}
	if !strings.Contains(stdout.String(), "login.example.net") {
		t.Error("scan_info does not show the --allow-host value")
	}
}

// A client that goes away closes the pipes the server writes to. The next
// write must fail rather than kill the server, which still has a browser
// and a session folder to clean up.
func TestMCPSurvivesItsClientLeaving(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no SIGPIPE on Windows")
	}
	cmd := mcpCommand(t, "--target", "https://app.example.com")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	errOut, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	send := func(line string) {
		t.Helper()
		if _, err := io.WriteString(stdin, line+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	if _, err := bufio.NewReader(out).ReadString('\n'); err != nil {
		t.Fatalf("no reply to initialize: %v", err)
	}
	// The client leaves: its ends of stdout and stderr close, then its last
	// request still arrives, so the server has a reply to write.
	_ = out.Close()
	_ = errOut.Close()
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	time.Sleep(time.Second)
	_ = stdin.Close()
	err = cmd.Wait()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			t.Fatalf("the server was killed by %v when its client left", status.Signal())
		}
	}
}

func TestMCPNeedsATarget(t *testing.T) {
	out, err := mcpCommand(t).Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || !strings.Contains(string(exit.Stderr), "at least one --target is required") {
		t.Errorf("error = %v, want one asking for --target", err)
	}
	if len(out) != 0 {
		t.Errorf("the error went to stdout: %q", out)
	}
}
