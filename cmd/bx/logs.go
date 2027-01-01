package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/grants/grantval"
)

func printLogsUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx logs [--self | --agent <id>] [--since <duration>]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Print the gateway log for the last seven days, one JSON object per line,")
	fmt.Fprintln(w, "oldest first. Without a filter this asks for all agents and repositories.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "  --self              Read only this agent's events.")
	fmt.Fprintln(w, "  --agent <id>        Read one agent's events by enrollment ID.")
	fmt.Fprintln(w, "  --since <duration>  Go back further or less far, such as 30d or 1h. More than")
	fmt.Fprintln(w, "                      seven days needs a Baxter that keeps its log (-log-dir).")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "The policy must allow baxter.logs. Run \"bx docs logs\" for details.")
}

var logsFlagSpecs = []flagSpec{
	{name: "since", kind: flagString},
	{name: "self", kind: flagBool},
	{name: "agent", kind: flagStringSlice},
}

func runLogs(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, logsFlagSpecs)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx logs: %s; run \"bx logs --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printLogsUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 0 {
		fmt.Fprintln(opts.stderr, "bx logs: unexpected positional argument; run \"bx logs --help\" for usage")
		return exitUsage
	}

	since := pf.strings["since"]
	if _, valid := grantval.ParseLifetime(since); pf.stringSet["since"] && !valid {
		fmt.Fprintln(opts.stderr, "bx logs: --since needs a time such as 6h or 30d, at most 365d")
		return exitUsage
	}

	var agent string
	ids := pf.slices["agent"]
	if len(ids) > 1 || pf.boolSet["self"] && (len(ids) != 0 || !pf.bools["self"]) {
		fmt.Fprintln(opts.stderr, "bx logs: use --self or one --agent <id>")
		return exitUsage
	}
	if len(ids) == 1 {
		agent = ids[0]
		if _, _, err := agentpki.ValidateName(agent); err != nil {
			fmt.Fprintln(opts.stderr, "bx logs: --agent needs a valid agent ID")
			return exitUsage
		}
	}
	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx logs", err, false)
		return exitError
	}
	defer sess.Close()

	if pf.bools["self"] {
		agent = sess.Generation.Record.Name
		if agent == "" {
			fmt.Fprintln(opts.stderr, "bx logs: missing enrollment ID for --self")
			return exitError
		}
	}
	errOutput := errors.New("log output failed")
	truncated, err := sess.GetLogs(ctx, since, agent, func(line []byte) error {
		if !writeCheckedOutput(opts.stdout, opts.stderr, "bx logs", escapeJSONTerminalRunes(line, true), "") {
			return errOutput
		}
		return nil
	})
	if err != nil {
		if err != errOutput {
			printControlAPIError(opts.stderr, "bx logs", err, false)
		}
		return exitError
	}
	if truncated {
		fmt.Fprintln(opts.stderr, "bx logs: the oldest entries of this time were dropped by Baxter's size limit")
	}
	return exitOK
}
