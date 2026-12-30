package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/zksecurity/baxter/internal/buildinfo"
	"github.com/zksecurity/baxter/internal/gwclient"
	"github.com/zksecurity/baxter/internal/mcpproxy/mcppolicy"
	"github.com/zksecurity/baxter/internal/mcpstdio"
)

func printMCPUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx mcp <server>")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Serve the tools of an MCP server that Baxter's operator configured, on stdin")
	fmt.Fprintln(w, "and stdout. An MCP client starts it: use bx as the command, and mcp and the")
	fmt.Fprintln(w, "name of the server as the arguments. Baxter holds the URL and the credential,")
	fmt.Fprintln(w, "and checks each call and its arguments against the policy.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Run \"bx docs mcp\" for the setup of a client, policies and limits.")
}

func runMCP(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx mcp: %s; run \"bx mcp --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printMCPUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) != 1 || !mcppolicy.ValidServerName(pf.positional[0]) {
		fmt.Fprintln(opts.stderr, "bx mcp: give the name of one configured server; run \"bx mcp --help\" for usage")
		return exitUsage
	}
	if opts.stdin == nil {
		fmt.Fprintln(opts.stderr, "bx mcp: stdin is closed")
		return exitError
	}
	name := pf.positional[0]
	server := mcpstdio.Server{
		Backend: gwclient.MCPServer{Options: opts.sessionOptions(), Name: name},
		Name:    name,
		Version: buildinfo.Version,
	}
	if err := server.Serve(ctx, opts.stdin, opts.stdout); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(opts.stderr, "bx mcp: %s\n", gwclient.FormatClientError(err))
		return exitError
	}
	return exitOK
}
