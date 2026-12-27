package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/zksecurity/baxter/internal/gwclient"
)

var mintFlagSpecs = []flagSpec{{name: "lease", kind: flagString}}

func printMintUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx mint [--lease <duration>]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Print a bundle that enrolls one sub-identity of this agent on another")
	fmt.Fprintln(w, "machine, such as a container. It has the same access as this agent, now and")
	fmt.Fprintln(w, "later, and can ask for more. What it does counts as activity of this agent.")
	fmt.Fprintln(w, "It ends when this agent ends, or when the owner removes it on the Agents page.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "The bundle works once, within 10 minutes. Until then it is a secret:")
	fmt.Fprintln(w, "  bx mint | ssh box bx init --bundle -")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --lease <duration>  End the sub-identity when nothing has renewed it for this")
	fmt.Fprintln(w, "                      long, from 1m to 1h. Run \"bx hold\" next to the work, and")
	fmt.Fprintln(w, "                      it ends soon after the machine stops.")
}

func printHoldUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx hold")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Renew the certificate of this workspace's identity in the background of other")
	fmt.Fprintln(w, "work, until this process is stopped. An identity with a lease (see \"bx help")
	fmt.Fprintln(w, "mint\") then ends when the lease runs out. Exits with 1 if Baxter no longer")
	fmt.Fprintln(w, "accepts the identity.")
}

func runMint(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, mintFlagSpecs)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx mint: %s; run \"bx mint --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printMintUsage(opts.stdout)
		return exitOK
	}
	if len(pf.positional) > 0 {
		fmt.Fprintln(opts.stderr, "bx mint: unexpected positional argument; run \"bx mint --help\" for usage")
		return exitUsage
	}
	var lease time.Duration
	if raw, set := pf.strings["lease"], pf.stringSet["lease"]; set {
		var err error
		if lease, err = time.ParseDuration(raw); err != nil || lease < time.Minute || lease > time.Hour {
			fmt.Fprintln(opts.stderr, "bx mint: --lease needs a duration from 1m to 1h")
			return exitUsage
		}
	}
	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx mint", err, false)
		return exitError
	}
	defer sess.Close()
	bundle, err := sess.Mint(ctx, lease, opts.getenv)
	if err != nil {
		printControlAPIError(opts.stderr, "bx mint", err, false)
		return exitError
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx mint", []byte(bundle.String()+"\n"), "") {
		return exitError
	}
	return exitOK
}

func runHold(ctx context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok || len(pf.positional) > 0 {
		if ok {
			errMsg = "unexpected positional argument"
		}
		fmt.Fprintf(opts.stderr, "bx hold: %s; run \"bx hold --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printHoldUsage(opts.stdout)
		return exitOK
	}
	sess, err := openControlSession(ctx, opts)
	if err != nil {
		printControlAPIError(opts.stderr, "bx hold", err, false)
		return exitError
	}
	defer sess.Close()
	// Show Baxter a certificate that was just renewed, too.
	if _, err := sess.GetCapabilities(ctx); err != nil && ctx.Err() == nil {
		printControlAPIError(opts.stderr, "bx hold", err, false)
		return exitError
	}
	if err := sess.Hold(ctx); err != nil {
		printControlAPIError(opts.stderr, "bx hold", err, false)
		return exitError
	}
	return exitOK
}

func readBundle(path string, stdin io.Reader) (*gwclient.Bundle, error) {
	in := stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, errors.New("could not open the bundle")
		}
		defer f.Close()
		in = f
	}
	if in == nil {
		return nil, errors.New("there is no standard input")
	}
	text, err := io.ReadAll(io.LimitReader(in, gwclient.MaxBundleBytes+1))
	if err != nil {
		return nil, errors.New("could not read the bundle")
	}
	return gwclient.ParseBundle(string(text))
}
