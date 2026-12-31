package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zksecurity/baxter/internal/gwclient"
	"github.com/zksecurity/baxter/internal/termtext"
)

func isInteractiveTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func printIntentUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  bx intent <text>")
	fmt.Fprintln(w, "  bx intent < plan.md")
	fmt.Fprintln(w, "  bx intent list")
	fmt.Fprintln(w, "  bx intent rm <intent_id>")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Approved messages stay with this agent until withdrawn. A new user")
	fmt.Fprintln(w, "message in chat or through bx intent resumes a paused automatic policy.")
	fmt.Fprintln(w, "Removing an approved message from the CLI withdraws them all.")
	fmt.Fprintln(w, "The owner can remove one message in the UI.")
}

func runIntent(ctx context.Context, args []string, opts cliOptions) exitCode {
	if len(args) > 0 {
		switch args[0] {
		case "list":
			return runIntentList(ctx, args[1:], opts)
		case "rm":
			return runIntentRm(ctx, args[1:], opts)
		}
	}

	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx intent: %s; run \"bx intent --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printIntentUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 1 {
		fmt.Fprintln(opts.stderr, "bx intent: expected at most one text argument (or read from stdin); run \"bx intent --help\" for usage")
		return exitUsage
	}

	var text string
	if len(pf.positional) == 1 {
		text = pf.positional[0]
	} else {
		in := opts.stdin
		if in == nil {
			in = os.Stdin
		}
		if isInteractiveTerminal(in) {
			fmt.Fprintln(opts.stderr, "bx intent: pass intent text as an argument or pipe it on stdin; run \"bx intent --help\" for usage")
			return exitUsage
		}
		raw, err := readWithContext(ctx, in, gwclient.MaxIntentBytes+1)
		if err != nil {
			printControlAPIError(opts.stderr, "bx intent", fmt.Errorf("read stdin: %w", err), false)
			return exitError
		}
		text = string(raw)
	}
	if len(text) > gwclient.MaxIntentBytes {
		fmt.Fprintf(opts.stderr, "bx intent: intent text exceeds %d-byte (16 KiB) limit\n", gwclient.MaxIntentBytes)
		return exitUsage
	}
	if !utf8.ValidString(text) {
		fmt.Fprintf(opts.stderr, "bx intent: %s\n", gwclient.ErrInvalidUTF8.Error())
		return exitUsage
	}
	normalized, err := termtext.NormalizeIntentText(text)
	if err != nil {
		fmt.Fprintf(opts.stderr, "bx intent: %s\n", err.Error())
		return exitUsage
	}
	text = normalized

	return submitIntent(ctx, "bx intent", pf, gwclient.CreateIntentInput{Text: text}, opts)
}

// submitIntent sends the request of bx intent or bx request, and prints how it can be approved.
func submitIntent(ctx context.Context, name string, pf parsedFlags, in gwclient.CreateIntentInput, opts cliOptions) exitCode {
	lifetime := pf.strings["lifetime"]
	if pf.stringSet["lifetime"] && lifetime == "" {
		fmt.Fprintln(opts.stderr, name+": --lifetime requires a non-empty value")
		return exitUsage
	}
	if !utf8.ValidString(lifetime) {
		fmt.Fprintf(opts.stderr, "%s: %s\n", name, gwclient.ErrInvalidUTF8.Error())
		return exitUsage
	}
	var refreshPtr *bool
	if pf.boolSet["refresh"] {
		v := pf.bools["refresh"]
		refreshPtr = &v
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, name, err, false)
		return exitError
	}
	defer sess.Close()

	in.Lifetime, in.Refresh = lifetime, refreshPtr
	res, err := sess.CreateIntent(ctx, in)
	if err != nil {
		printControlAPIError(opts.stderr, name, err, false)
		return exitError
	}

	var outBuf bytes.Buffer
	fmt.Fprintf(&outBuf, "status: %s\n", gwclient.SanitizeDisplayText(string(res.Status)))
	fmt.Fprintf(&outBuf, "intent_id: %s\n", gwclient.SanitizeDisplayText(res.IntentID))
	fmt.Fprintf(&outBuf, "request_id: %s\n", gwclient.SanitizeDisplayText(res.RequestID))
	if res.ApprovalURL != "" {
		fmt.Fprintf(&outBuf, "approval_url: %s\n", gwclient.SanitizeDisplayText(res.ApprovalURL))
	}
	if res.Lifetime != "" {
		fmt.Fprintf(&outBuf, "lifetime: %s\n", gwclient.SanitizeDisplayText(res.Lifetime))
		fmt.Fprintf(&outBuf, "refresh: %t\n", res.Refresh)
	}
	if res.MaxLifetime != "" {
		fmt.Fprintf(&outBuf, "max_lifetime: %s\n", gwclient.SanitizeDisplayText(res.MaxLifetime))
	}
	if !res.ExpiresAt.IsZero() {
		fmt.Fprintf(&outBuf, "approval_expires_at: %s\n", res.ExpiresAt.UTC().Format(time.RFC3339))
	}
	note := fmt.Sprintf("intent %s was submitted on Baxter", gwclient.SanitizeDisplayText(res.IntentID))
	if !writeCheckedOutput(opts.stdout, opts.stderr, name, outBuf.Bytes(), note) {
		return exitError
	}
	return exitCodeForRequestState(res.Status)
}

func runIntentList(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx intent list: %s; run \"bx intent --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printIntentUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 0 {
		fmt.Fprintln(opts.stderr, "bx intent list: unexpected positional argument; run \"bx intent --help\" for usage")
		return exitUsage
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx intent list", err, false)
		return exitError
	}
	defer sess.Close()

	res, err := sess.ListIntents(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, "bx intent list", err, false)
		return exitError
	}

	var outBuf bytes.Buffer
	if len(res.Intents) == 0 {
		fmt.Fprintln(&outBuf, "no active intents")
	} else {
		for _, it := range res.Intents {
			expKey := "expires_at"
			if it.Status == gwclient.RequestStatePending {
				expKey = "approval_expires_at"
			}
			line := fmt.Sprintf("%s status=%s", gwclient.SanitizeDisplayText(it.ID), gwclient.SanitizeDisplayText(string(it.Status)))
			if it.Lifetime != "" {
				line += fmt.Sprintf(" lifetime=%s refresh=%t", gwclient.SanitizeDisplayText(it.Lifetime), it.Refresh)
			}
			if !it.ExpiresAt.IsZero() {
				line += fmt.Sprintf(" %s=%s", expKey, it.ExpiresAt.UTC().Format(time.RFC3339))
			}
			if it.MaxLifetime != "" {
				line += fmt.Sprintf(" max_lifetime=%s", gwclient.SanitizeDisplayText(it.MaxLifetime))
			}
			if !it.Deadline.IsZero() && it.Refresh && it.Deadline.After(it.ExpiresAt) {
				line += fmt.Sprintf(" deadline=%s", it.Deadline.UTC().Format(time.RFC3339))
			}
			if it.Policy != "" {
				line += " policy=true"
			}
			fmt.Fprintln(&outBuf, line)
		}
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx intent list", outBuf.Bytes(), "") {
		return exitError
	}
	return exitOK
}

func runIntentRm(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx intent rm: %s; run \"bx intent --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printIntentUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) != 1 || strings.TrimSpace(pf.positional[0]) == "" {
		fmt.Fprintln(opts.stderr, "bx intent rm: specify one <intent_id>; run \"bx intent --help\" for usage")
		return exitUsage
	}
	id := pf.positional[0]
	if !utf8.ValidString(id) {
		fmt.Fprintf(opts.stderr, "bx intent rm: %s\n", gwclient.ErrInvalidUTF8.Error())
		return exitUsage
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx intent rm", err, false)
		return exitError
	}
	defer sess.Close()

	res, err := sess.DeleteIntent(ctx, id)
	if err != nil {
		printControlAPIError(opts.stderr, "bx intent rm", err, false)
		return exitError
	}

	var outBuf bytes.Buffer
	fmt.Fprintf(&outBuf, "intent_id: %s\n", gwclient.SanitizeDisplayText(res.ID))
	fmt.Fprintf(&outBuf, "status: %s\n", gwclient.SanitizeDisplayText(string(res.Status)))
	note := fmt.Sprintf("intent %s was %s on Baxter", gwclient.SanitizeDisplayText(res.ID), gwclient.SanitizeDisplayText(string(res.Status)))
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx intent rm", outBuf.Bytes(), note) {
		return exitError
	}
	return exitOK
}
