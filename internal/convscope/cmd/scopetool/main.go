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
	"github.com/zksecurity/baxter/internal/decider"
)

const usage = `usage:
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
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	var all []struct {
		Name       string              `json:"name"`
		Turns      []convscope.Turn    `json:"turns"`
		Facts      convscope.Facts     `json:"facts"`
		Configured map[string][]string `json:"configured"`
		Decisions  bool                `json:"decisions"` // covers() is on
		Key        string              `json:"key"`
	}
	if err := json.Unmarshal(data, &all); err != nil {
		return err
	}
	for _, c := range all {
		if c.Name != args[1] {
			continue
		}
		e := convscope.Explorer{Turns: convscope.Compact(c.Turns), Total: len(c.Turns), Facts: c.Facts, Configured: c.Configured, Decisions: c.Decisions, Key: c.Key}
		var out any
		switch {
		case args[2] == "instructions":
			text, err := e.Instructions()
			if err != nil {
				return err
			}
			fmt.Print(text)
			return nil
		case args[2] == "conversation":
			out = e.Turns
		case args[2] == "prompt" && (len(args) == 4 || len(args) == 6):
			var req decider.RequestInfo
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
			var req decider.RequestInfo
			if err := json.Unmarshal([]byte(args[4]), &req, json.RejectUnknownMembers(true)); err != nil {
				return fmt.Errorf("request: %w", err)
			}
			// No model here: show the question instead.
			var asked []string
			model := func(_ context.Context, text string, _ decider.RequestInfo) (bool, error) {
				asked = append(asked, text)
				return true, nil
			}
			if !c.Decisions {
				model = nil
			}
			policy, dropped, err := convscope.CheckQuotes(string(source), convscope.Saids(c.Turns))
			if err != nil {
				return json.MarshalWrite(os.Stdout, map[string]any{"allow": false, "block": false, "error": err.Error()})
			}
			run := e.Check(context.Background(), model, policy, req)
			out = map[string]any{"policy": policy, "allow": run.Allow, "block": run.Block, "error": run.Error, "dropped": dropped, "if the model says yes to": asked}
		default:
			return fmt.Errorf("%s", usage)
		}
		return json.MarshalWrite(os.Stdout, out, jsontext.WithIndent(" "))
	}
	return fmt.Errorf("no conversation named %q", args[1])
}
