package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/mcpserver"
	"github.com/xalgord/xalgorix/v4/internal/proxy"
	"github.com/xalgord/xalgorix/v4/internal/resources"
	"github.com/xalgord/xalgorix/v4/internal/scanheaders"
)

// runMCP serves the testing tools to the AI assistant that started this
// process, until it disconnects.
func runMCP(args cliArgs) error {
	// Stdout carries protocol messages only. Send anything else that prints
	// there to stderr, which clients keep as the server's log.
	out := os.Stdout
	os.Stdout = os.Stderr
	// When the client goes away, a write to its stdout or stderr pipe would
	// end the process at once, before the browser and the session folder are
	// cleaned up. With SIGPIPE caught, such writes fail instead. Caught
	// rather than ignored, so the processes this one starts keep the default.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)

	cfg := config.Get()
	resources.ProtectCurrentProcess()
	initProxy(cfg)
	defer func() { _ = proxy.Close() }()
	if len(args.headers) > 0 {
		cfg.ScanHeaders = scanheaders.Merge(args.headers, cfg.ScanHeaders)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return mcpserver.Run(ctx, cfg, mcpserver.Options{
		Version: version,
		Session: agent.ToolSessionOptions{
			Targets:     args.targets,
			PageHosts:   args.allowHosts,
			Instruction: args.instruction,
		},
		In:  os.Stdin,
		Out: out,
	})
}
