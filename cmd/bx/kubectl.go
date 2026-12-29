package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/zksecurity/baxter/internal/gwclient"
)

func runKubectl(ctx context.Context, args []string, opts gwclient.SessionOptions, stderr io.Writer) exitCode {
	if err := checkWrapDepth(opts.Getenv); err != nil {
		fmt.Fprintf(stderr, "bx kubectl: %s\n", err)
		return exitError
	}
	path, code := resolveNativeTool("kubectl", opts.Getenv, stderr)
	if code != exitOK {
		return code
	}
	if flag := gwclient.KubectlConflict(args); flag != "" {
		fmt.Fprintf(stderr, "bx kubectl: %s is incompatible with the private Kubernetes relay; select a cluster with %s\n", flag, gwclient.EnvKubeCluster)
		return exitUsage
	}
	var relay gwclient.ToolRelay
	defer relay.Close()
	env, err := relay.PrepareKubectl(ctx, opts, os.Environ())
	if err != nil {
		return launchFailure(stderr, "bx kubectl", err)
	}
	if err := ctx.Err(); err != nil {
		return launchFailure(stderr, "bx kubectl", err)
	}
	return runNativeWithRelay(path, "kubectl", args, env, stderr, &relay, gwclient.MaintainExisting(ctx, opts))
}
