// Command scopetool gives a model acting as the permission agent the read-only
// tools of convscope.Explorer, on a file of test conversations.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/decider"
)

const usage = `usage:
  scopetool FILE NAME operations              how the rule language works
  scopetool FILE NAME configured              what is configured for this client
  scopetool FILE NAME check POLICY REQUEST    what the Lua file POLICY answers, and whether it counts`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("%s", usage)
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	var all []struct {
		Name       string              `json:"name"`
		Turns      []convscope.Turn    `json:"turns"`
		Facts      convscope.Facts     `json:"facts"`
		Configured map[string][]string `json:"configured"`
	}
	if err := json.Unmarshal(data, &all); err != nil {
		return err
	}
	for _, c := range all {
		if c.Name != args[1] {
			continue
		}
		e := convscope.Explorer{Turns: c.Turns, Facts: c.Facts, Configured: c.Configured}
		var out any
		switch {
		case args[2] == "operations":
			out = map[string]any{"notes": convscope.Notes, "operations": e.Operations()}
		case args[2] == "configured":
			out = e.Configured
		case args[2] == "check" && len(args) == 5:
			source, err := os.ReadFile(args[3])
			if err != nil {
				return err
			}
			var req decider.RequestInfo
			if err := json.Unmarshal([]byte(args[4]), &req); err != nil {
				return fmt.Errorf("request: %w", err)
			}
			outcome, reason, err := e.Check(context.Background(), string(source), req)
			if err != nil {
				return err
			}
			out = map[string]any{"outcome": outcome, "reason": reason}
		default:
			return fmt.Errorf("%s", usage)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", " ")
		return enc.Encode(out)
	}
	return fmt.Errorf("no conversation named %q", args[1])
}
