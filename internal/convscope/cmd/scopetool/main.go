// Command scopetool gives a model acting as the permission agent the read-only
// tools of convscope.Explorer, on a file of test conversations.
package main

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"os"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

const usage = `usage:
  scopetool replay FILE DECISION_ID [--explain]  print a captured request, without sending it
  scopetool FILE NAME instructions            the prompt of the permission agent
  scopetool FILE NAME conversation            what is kept of it
  scopetool FILE NAME prompt REQUEST [GOAL POLICY]  all that the model reads, in the parts of its cache
  scopetool FILE NAME operations              how the rule language works
  scopetool FILE NAME configured              what is configured for this client
  scopetool FILE NAME check POLICY REQUEST    what the file POLICY answers`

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
	if args[0] == "replay" {
		if len(args) > 4 || (len(args) == 4 && args[3] != "--explain") {
			return fmt.Errorf("%s", usage)
		}
		f, err := os.Open(args[1])
		if err != nil {
			return err
		}
		defer f.Close()
		return replay(f, os.Stdout, args[2], len(args) == 4)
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
		Key        string              `json:"key"`
	}
	if err := json.Unmarshal(data, &all); err != nil {
		return err
	}
	for _, c := range all {
		if c.Name != args[1] {
			continue
		}
		e := convscope.Explorer{Chat: true, Turns: convscope.Compact(c.Turns), Facts: c.Facts, Configured: c.Configured, Key: c.Key}
		var out any
		switch {
		case args[2] == "instructions":
			fmt.Print(e.Instructions())
			return nil
		case args[2] == "conversation":
			out = e.Turns
		case args[2] == "prompt" && (len(args) == 4 || len(args) == 6):
			var req requestinfo.RequestInfo
			if err := json.Unmarshal([]byte(args[3]), &req, json.RejectUnknownMembers(true)); err != nil {
				return fmt.Errorf("request: %w", err)
			}
			goal, policy := "", ""
			if len(args) == 6 {
				goal, policy = args[4], args[5]
			}
			if out, err = e.Prompt(goal, policy, req); err != nil {
				return err
			}
		case args[2] == "operations":
			out = map[string]any{"notes": e.Notes(), "operations": e.Operations()}
		case args[2] == "configured":
			out = e.Configured
		case args[2] == "check" && len(args) == 5:
			source, err := os.ReadFile(args[3])
			if err != nil {
				return err
			}
			var req requestinfo.RequestInfo
			if err := json.Unmarshal([]byte(args[4]), &req, json.RejectUnknownMembers(true)); err != nil {
				return fmt.Errorf("request: %w", err)
			}
			policy, dropped, err := convscope.CheckQuotes(string(source), convscope.Saids(c.Turns))
			if err != nil {
				return json.MarshalWrite(os.Stdout, map[string]any{"allow": false, "deny": false, "error": err.Error()})
			}
			run := e.Check(context.Background(), policy, req)
			out = map[string]any{"policy": policy, "allow": run.Allow, "deny": run.Deny, "error": run.Error, "dropped": dropped}
		default:
			return fmt.Errorf("%s", usage)
		}
		return json.MarshalWrite(os.Stdout, out, jsontext.WithIndent(" "))
	}
	return fmt.Errorf("no conversation named %q", args[1])
}
