package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/gwclient"
	"github.com/zksecurity/baxter/internal/termtext"
)

var requestFlagSpecs = []flagSpec{
	{name: "lifetime", kind: flagString}, {name: "refresh", kind: flagBool},
	{name: "policy", kind: flagString},
	{name: "intent", kind: flagString},
}

func printRequestUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx request [--intent <file>] [--policy <file>]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Ask a person for access: with a policy in Datalog that says what you may do,")
	fmt.Fprintln(w, "with an intent that says what you want to do, or with both. Then run bx wait.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --policy <file>         Policy in Datalog, checked before it is sent (see bx docs policy).")
	fmt.Fprintln(w, "                          It adds to what you have")
	fmt.Fprintln(w, "  --intent <file>         Add a message to the policy agent after user approval")
	fmt.Fprintln(w, "                          One of the files can be - for standard input")
	fmt.Fprintln(w, "  --lifetime <duration>   Set the lifetime of the manual policy only")
	fmt.Fprintln(w, "  --refresh[=<bool>]      Extend that policy on use, up to the configured maximum")
}

func runRequest(ctx context.Context, args []string, opts cliOptions) exitCode {
	usage := func(format string, args ...any) exitCode {
		fmt.Fprintf(opts.stderr, "bx request: "+format+"; run \"bx request --help\" for usage\n", args...)
		return exitUsage
	}
	pf, errMsg, ok := parseInterspersedFlags(args, requestFlagSpecs)
	switch {
	case !ok:
		return usage("%s", errMsg)
	case pf.help:
		printRequestUsage(opts.stdout)
		return exitOK
	case len(pf.positional) > 0:
		return usage("unexpected argument")
	case pf.strings["policy"] == "" && pf.strings["intent"] == "":
		return usage("pass --policy <file>, --intent <file> or both")
	case pf.strings["policy"] == "" && (pf.stringSet["lifetime"] || pf.boolSet["refresh"]):
		return usage("--lifetime and --refresh require --policy. Approved messages do not expire")
	case pf.strings["policy"] == "-" && pf.strings["intent"] == "-":
		return usage("only one file can be standard input")
	}
	var in gwclient.CreateIntentInput
	for _, f := range []struct {
		flag  string
		limit int
		to    *string
	}{{"policy", convscope.MaxPolicyBytes, &in.Policy}, {"intent", gwclient.MaxIntentBytes, &in.Text}} {
		name := pf.strings[f.flag]
		if name == "" {
			continue
		}
		data, err := readRequestFile(ctx, name, f.limit, opts)
		if err != nil {
			fmt.Fprintf(opts.stderr, "bx request: --%s: %v\n", f.flag, err)
			return exitUsage
		}
		*f.to = data
	}
	if in.Policy != "" {
		if _, err := termtext.NormalizeIntentText(in.Policy); err != nil {
			fmt.Fprintln(opts.stderr, "bx request: the policy must not have hidden characters, more than 2 blank lines in a row or more than 64 spaces in a row")
			return exitUsage
		}
		if err := convscope.CheckDraft(in.Policy); err != nil {
			fmt.Fprintf(opts.stderr, "bx request: the %s; see \"bx docs policy\"\n", gwclient.SanitizeDisplayText(err.Error()))
			return exitUsage
		}
	}
	if pf.strings["intent"] != "" {
		var err error
		if in.Text, err = termtext.NormalizeIntentText(in.Text); err != nil {
			fmt.Fprintf(opts.stderr, "bx request: %s\n", err.Error())
			return exitUsage
		}
	}
	return submitIntent(ctx, "bx request", pf, in, opts)
}

func readRequestFile(ctx context.Context, name string, limit int, opts cliOptions) (string, error) {
	from := opts.stdin
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return "", fmt.Errorf("cannot read %s", gwclient.EscapeDisplayName(name))
		}
		defer f.Close()
		from = f
	} else if from == nil {
		from = os.Stdin
	}
	data, err := readWithContext(ctx, from, int64(limit)+1)
	switch {
	case err != nil:
		return "", fmt.Errorf("cannot read %s", gwclient.EscapeDisplayName(name))
	case len(data) > limit:
		return "", fmt.Errorf("the file is longer than %d bytes", limit)
	case !utf8.Valid(data):
		return "", gwclient.ErrInvalidUTF8
	case strings.TrimSpace(string(data)) == "":
		return "", fmt.Errorf("the file is empty")
	}
	return string(data), nil
}
