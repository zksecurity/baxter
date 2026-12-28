package main

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/zksecurity/baxter/internal/gwclient"
	"github.com/zksecurity/baxter/internal/strictjson"
)

type flagKind int

const (
	flagBool flagKind = iota
	flagString
	flagStringSlice
)

type flagSpec struct {
	name string
	kind flagKind
}

func flagSpecNames(specs []flagSpec) []string {
	names := make([]string, len(specs))
	for i, s := range specs {
		names[i] = s.name
	}
	return names
}

type parsedFlags struct {
	help       bool
	bools      map[string]bool
	boolSet    map[string]bool
	strings    map[string]string
	stringSet  map[string]bool
	slices     map[string][]string
	positional []string
}

// parseInterspersedFlags parses known long flags (--flag, --flag=val) and -h/--help
// anywhere before "--", collecting positional arguments in order. On error it
// returns a fixed safe diagnostic that never echoes raw user arguments.
func parseInterspersedFlags(args []string, specs []flagSpec) (parsedFlags, string, bool) {
	specMap := make(map[string]flagKind, len(specs))
	for _, s := range specs {
		specMap[s.name] = s.kind
	}
	out := parsedFlags{
		bools:     make(map[string]bool),
		boolSet:   make(map[string]bool),
		strings:   make(map[string]string),
		stringSet: make(map[string]bool),
		slices:    make(map[string][]string),
	}

	afterDashDash := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if afterDashDash {
			out.positional = append(out.positional, arg)
			continue
		}
		if arg == "--" {
			afterDashDash = true
			continue
		}
		if arg == "-h" || arg == "--help" {
			out.help = true
			continue
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			out.positional = append(out.positional, arg)
			continue
		}
		if !strings.HasPrefix(arg, "--") {
			return parsedFlags{}, "invalid flags", false
		}

		body := arg[2:]
		name, val, hasEq := strings.Cut(body, "=")
		kind, known := specMap[name]
		if !known {
			return parsedFlags{}, "invalid flags", false
		}

		switch kind {
		case flagBool:
			b := true
			if hasEq {
				parsed, err := strconv.ParseBool(val)
				if err != nil {
					return parsedFlags{}, fmt.Sprintf("invalid --%s boolean value", name), false
				}
				b = parsed
			}
			out.bools[name] = b
			out.boolSet[name] = true

		case flagString:
			var v string
			if hasEq {
				v = val
			} else {
				if i+1 >= len(args) {
					return parsedFlags{}, fmt.Sprintf("missing value for --%s", name), false
				}
				i++
				v = args[i]
			}
			out.strings[name] = v
			out.stringSet[name] = true

		case flagStringSlice:
			var v string
			if hasEq {
				v = val
			} else {
				if i+1 >= len(args) {
					return parsedFlags{}, fmt.Sprintf("missing value for --%s", name), false
				}
				i++
				v = args[i]
			}
			out.slices[name] = append(out.slices[name], v)
		}
	}
	return out, "", true
}

// parsePositionalPairs parses positional arguments using the single design
// grammar "perm[=target]...", splitting each argument on its first '=' so
// permissions without targets (such as sign:commit or ssh:box:account) and
// targets containing '=' (such as hcloud:write=staging[env=dev]) map 1-to-1 to
// batch indices without heuristics.
func parsePositionalPairs(pos []string) ([]gwclient.PairInput, error) {
	if len(pos) == 0 {
		return nil, nil
	}
	pairs := make([]gwclient.PairInput, len(pos))
	for i, tok := range pos {
		if !utf8.ValidString(tok) {
			return nil, fmt.Errorf("%w: argument %d", gwclient.ErrInvalidUTF8, i+1)
		}
		perm, target, _ := strings.Cut(tok, "=")
		pairs[i] = gwclient.PairInput{
			Permission: perm,
			Target:     target,
		}
	}
	return pairs, nil
}

func printWaitUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx wait")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Wait for the most recent access request if it is pending, or report its")
	fmt.Fprintln(w, "outcome immediately if it was already decided.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Exits 0 when approved, 11 when declined, 12 when expired, 13 when the")
	fmt.Fprintln(w, "selected request is gone, and 1 when canceled, missing, or on error.")
}

func printClearUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx clear")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Cancel the pending access request without touching active grants.")
}

func printStatusUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx status [--full]")
	fmt.Fprintln(w, "       bx status <request_id>")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Show pending and recent reviews, or inspect a request by ID.")
	fmt.Fprintln(w, "Use --full to include the active client policy.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "With <request_id>, exits 0 when approved, 10 when pending, 11 when declined,")
	fmt.Fprintln(w, "12 when expired, and 1 when canceled or on operational error. Use \"bx wait\" to")
	fmt.Fprintln(w, "wait for the pending request.")
}

func printRmUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx rm <permission>[=<target>]...")

	fmt.Fprintln(w, "       bx rm --grant <grant_id> [--grant <grant_id> ...]")
	fmt.Fprintln(w, "       bx rm --all")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "End active operations and bearers. This does not change policy.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --all               Release all active grants")
	fmt.Fprintln(w, "  --grant <grant_id>  Release specific live grant IDs (repeatable)")
}

func printCapsUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx caps [--full] [--json]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Show the enrolled agent and its Datalog policy.")
	fmt.Fprintln(w, "  --full   Include enrollment details, signing identity and visible resources")
	fmt.Fprintln(w, "  --json   Print JSON")
}

func printDocsUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx docs [<topic>]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Show Baxter documentation for a topic (default: overview).")
}

func openControlSession(ctx context.Context, opts cliOptions) (*gwclient.GatewaySession, error) {
	return gwclient.OpenGatewaySession(ctx, gwclient.SessionOptions{
		Cwd:      opts.cwd,
		Mode:     gwclient.CallModeControl,
		Getenv:   opts.getenv,
		Now:      opts.nowFn,
		Warnings: opts.stderr,
		Notices:  opts.stderr,
	})
}

func exitCodeForRequestState(st gwclient.RequestState) exitCode {
	switch st {
	case gwclient.RequestStateApproved:
		return exitOK
	case gwclient.RequestStatePending:
		return exitPending
	case gwclient.RequestStateDeclined:
		return exitDeclined
	case gwclient.RequestStateExpired:
		return exitExpired
	default:
		return exitError
	}
}

func runWait(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx wait: %s; run \"bx wait --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printWaitUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 0 {
		fmt.Fprintln(opts.stderr, "bx wait: unexpected positional argument; run \"bx wait --help\" for usage")
		return exitUsage
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx wait", err, false)
		return exitError
	}
	defer sess.Close()

	page, err := sess.ListRequests(ctx, 1, "")
	if err != nil {
		printControlAPIError(opts.stderr, "bx wait", err, false)
		return exitError
	}
	if len(page.Requests) == 0 {
		fmt.Fprintln(opts.stderr, "bx wait: no pending review. Use bx status to see recent requests.")
		return exitError
	}
	view := page.Requests[0]
	if view.Status == gwclient.RequestStatePending {
		receipt := view.RequestID
		view, err = sess.WaitPendingStatus(ctx, view.PendingID, view.PendingGeneration, gwclient.MaxWaitPollSeconds)
		if err != nil {
			printControlAPIError(opts.stderr, "bx wait", err, false)
			if errors.Is(err, gwclient.ErrPendingRequestGone) {
				return exitPendingGone
			}
			return exitError
		}
		// The shared review may have been opened by an earlier submission.
		// Show the caller's receipt, as status <request_id> does.
		view.RequestID = receipt
	}
	var outBuf bytes.Buffer
	printRequestView(&outBuf, view, true)
	waitNote := fmt.Sprintf("request %s reached status %s on Baxter",
		gwclient.SanitizeDisplayText(view.RequestID),
		gwclient.SanitizeDisplayText(string(view.Status)),
	)
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx wait", outBuf.Bytes(), waitNote) {
		return exitError
	}
	return exitCodeForRequestState(view.Status)
}

func runClear(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx clear: %s; run \"bx clear --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printClearUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 0 {
		fmt.Fprintln(opts.stderr, "bx clear: unexpected positional argument; run \"bx clear --help\" for usage")
		return exitUsage
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx clear", err, false)
		return exitError
	}
	defer sess.Close()

	res, err := sess.ClearPending(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, "bx clear", err, false)
		return exitError
	}

	var outBuf bytes.Buffer
	committedNote := ""
	if len(res.CanceledRequestIDs) == 0 {
		fmt.Fprintln(&outBuf, "no pending request")
	} else {
		committedNote = "pending request was canceled on Baxter"
		for _, id := range res.CanceledRequestIDs {
			fmt.Fprintf(&outBuf, "canceled: %s\n", gwclient.SanitizeDisplayText(id))
		}
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx clear", outBuf.Bytes(), committedNote) {
		return exitError
	}
	return exitOK
}

type deadlineReader interface {
	SetReadDeadline(time.Time) error
}

func readWithContext(ctx context.Context, r io.Reader, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type result struct {
		data []byte
		err  error
	}
	ch := make(chan result, 1)
	var stopDeadline func() bool
	if dl, ok := r.(deadlineReader); ok {
		stopDeadline = context.AfterFunc(ctx, func() {
			_ = dl.SetReadDeadline(time.Now())
		})
	}
	go func() {
		data, err := io.ReadAll(io.LimitReader(r, limit))
		ch <- result{data: data, err: err}
	}()
	select {
	case <-ctx.Done():
		if stopDeadline != nil {
			stopDeadline()
		}
		return nil, ctx.Err()
	case res := <-ch:
		if stopDeadline != nil {
			stopDeadline()
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return res.data, res.err
	}
}

var statusFlagSpecs = []flagSpec{
	{name: "full", kind: flagBool},
}

func runStatus(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, statusFlagSpecs)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx status: %s; run \"bx status --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printStatusUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 1 {
		fmt.Fprintln(opts.stderr, "bx status: unexpected positional argument; run \"bx status --help\" for usage")
		return exitUsage
	}
	if len(pf.positional) == 1 && pf.bools["full"] {
		fmt.Fprintln(opts.stderr, "bx status: --full lists all live grants and takes no request ID; run \"bx status --help\" for usage")
		return exitUsage
	}

	var leftoverReported atomic.Bool
	sess, err := gwclient.OpenGatewaySession(ctx, gwclient.SessionOptions{
		Cwd:              opts.cwd,
		Mode:             gwclient.CallModeControl,
		Getenv:           opts.getenv,
		Now:              opts.nowFn,
		Warnings:         opts.stderr,
		Notices:          opts.stderr,
		LeftoverReported: &leftoverReported,
	})
	if err != nil {
		printControlAPIError(opts.stderr, "bx status", err, false)
		if (errors.Is(err, gwclient.ErrWorkspaceNotFound) || errors.Is(err, gwclient.ErrNotEnrolled)) &&
			!errors.Is(err, gwclient.ErrWorkspaceRelocated) &&
			leftoverReported.CompareAndSwap(false, true) {
			gwclient.WarnLeftoverStageDirsForCwd(opts.stderr, opts.cwd, opts.getenv)
		}
		return exitError
	}
	defer sess.Close()
	sess.WarnLeftoverStageDirs(opts.stderr)

	if len(pf.positional) == 1 {
		view, err := sess.GetRequestStatus(ctx, pf.positional[0], 0)
		if err != nil {
			printControlAPIError(opts.stderr, "bx status", err, false)
			return exitError
		}
		var outBuf bytes.Buffer
		printRequestView(&outBuf, view, true)
		if !writeCheckedOutput(opts.stdout, opts.stderr, "bx status", outBuf.Bytes(), "") {
			return exitError
		}
		return exitCodeForRequestState(view.Status)
	}

	// No request_id supplied.
	reqs, err := sess.ListAllRequests(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, "bx status", err, false)
		return exitError
	}

	caps, err := sess.GetCapabilities(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, "bx status", err, false)
		return exitError
	}
	var outBuf bytes.Buffer
	printOverallStatus(&outBuf, caps, reqs, pf.bools["full"])
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx status", outBuf.Bytes(), "") {
		return exitError
	}
	return exitOK
}

var rmFlagSpecs = []flagSpec{
	{name: "all", kind: flagBool},
	{name: "grant", kind: flagStringSlice},
}

func runRm(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, rmFlagSpecs)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx rm: %s; run \"bx rm --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printRmUsage(opts.stdout)
		return exitOK
	}

	all := pf.bools["all"]
	grantIDs := pf.slices["grant"]
	hasPos := len(pf.positional) > 0

	selectorKinds := 0
	if all {
		selectorKinds++
	}
	if len(grantIDs) > 0 {
		selectorKinds++
	}
	if hasPos {
		selectorKinds++
	}
	if selectorKinds != 1 {
		fmt.Fprintln(opts.stderr, "bx rm: specify exactly one of <permission>[=<target>]..., --grant <id>..., or --all; run \"bx rm --help\" for usage")
		return exitUsage
	}
	for _, gid := range grantIDs {
		if gid == "" {
			fmt.Fprintln(opts.stderr, "bx rm: --grant requires a non-empty grant ID; run \"bx rm --help\" for usage")
			return exitUsage
		}
		if !utf8.ValidString(gid) {
			fmt.Fprintf(opts.stderr, "bx rm: %s\n", gwclient.ErrInvalidUTF8.Error())
			return exitUsage
		}
	}

	var relIn gwclient.ReleaseInput
	switch {
	case all:
		relIn.All = true
	case len(grantIDs) > 0:
		relIn.GrantIDs = grantIDs
	default:
		parsed, err := parsePositionalPairs(pf.positional)
		if err != nil {
			fmt.Fprintf(opts.stderr, "bx rm: %s\n", gwclient.FormatClientError(err))
			return exitUsage
		}
		relPairs := make([]gwclient.ReleasePair, len(parsed))
		for i, p := range parsed {
			relPairs[i] = gwclient.ReleasePair{
				Permission: p.Permission,
				Target:     p.Target,
			}
		}
		relIn.Pairs = relPairs
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx rm", err, false)
		return exitError
	}
	defer sess.Close()

	res, err := sess.Release(ctx, relIn)
	if err != nil {
		printControlAPIError(opts.stderr, "bx rm", err, false)
		return exitError
	}

	var outBuf bytes.Buffer
	printReleaseResponse(&outBuf, res)
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx rm", outBuf.Bytes(), "release was committed on Baxter") {
		return exitError
	}
	return exitOK
}

var capsFlagSpecs = []flagSpec{
	{name: "json", kind: flagBool},
	{name: "full", kind: flagBool},
}

func runCaps(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, capsFlagSpecs)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx caps: %s; run \"bx caps --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printCapsUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 0 {
		fmt.Fprintln(opts.stderr, "bx caps: unexpected positional argument; run \"bx caps --help\" for usage")
		return exitUsage
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx caps", err, false)
		return exitError
	}
	defer sess.Close()

	caps, err := sess.GetCapabilities(ctx)
	if err != nil {
		printControlAPIError(opts.stderr, "bx caps", err, false)
		return exitError
	}
	full := pf.bools["full"]
	if pf.bools["json"] {
		var value any = caps
		if !full {
			value = summarizeCapabilities(caps)
		}
		encoded, err := strictjson.Marshal(value, jsontext.WithIndent("  "))
		if err != nil {
			fmt.Fprintf(opts.stderr, "bx caps: encode JSON: %s\n", gwclient.SanitizeDisplayText(err.Error()))
			return exitError
		}
		encoded = escapeJSONTerminalRunes(encoded, true)
		encoded = append(encoded, '\n')
		if !writeCheckedOutput(opts.stdout, opts.stderr, "bx caps", encoded, "") {
			return exitError
		}
		return exitOK
	}
	var buf bytes.Buffer
	if full {
		printCapabilities(&buf, caps)
	} else {
		printCapabilitySummary(&buf, caps)
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx caps", buf.Bytes(), "") {
		return exitError
	}
	return exitOK
}

func runDocs(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx docs: %s; run \"bx docs --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printDocsUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 1 {
		fmt.Fprintln(opts.stderr, "bx docs: unexpected positional argument; run \"bx docs --help\" for usage")
		return exitUsage
	}

	topic := gwclient.DefaultDocsTopic
	if len(pf.positional) == 1 {
		topic = pf.positional[0]
	}

	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx docs", err, false)
		return exitError
	}
	defer sess.Close()

	doc, err := sess.GetDocs(ctx, topic)
	if err != nil {
		printControlAPIError(opts.stderr, "bx docs", err, false)
		return exitError
	}

	cleaned := gwclient.SanitizeMultilineDisplayText(doc)
	if !strings.HasSuffix(cleaned, "\n") {
		cleaned += "\n"
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx docs", []byte(cleaned), "") {
		return exitError
	}
	return exitOK
}

func escapeJSONTerminalRunes(raw []byte, keepNewline bool) []byte {
	var escaped strings.Builder
	escaped.Grow(len(raw))
	for _, r := range string(raw) {
		if keepNewline && r == '\n' {
			escaped.WriteByte('\n')
			continue
		}
		if r == 0x7f || !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
			if r <= 0xFFFF {
				fmt.Fprintf(&escaped, "\\u%04x", r)
			} else {
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(&escaped, "\\u%04x\\u%04x", r1, r2)
			}
			continue
		}
		escaped.WriteRune(r)
	}
	return []byte(escaped.String())
}
