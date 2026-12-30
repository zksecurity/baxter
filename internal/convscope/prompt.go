package convscope

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

// Prompt is what a permission agent reads, ordered for the cache of the
// provider: a request costs little when it starts with the same bytes as an
// earlier one. Shared is the same for all agents, Agent for all requests of one,
// and Conversation grows by one part per user message until the next summary.
// Now differs each time and comes last.
//
// Each part has to be a content block of its own, as providers only look for a match
// at the end of a block. A breakpoint belongs after Shared and after the last part of
// Conversation. OpenAI also needs one after the parts before it, to find what an
// earlier request stored, and "explicit" mode, so that Now is not stored.
type Prompt struct {
	Shared       string
	Agent        string
	Conversation []string
	Now          string
}

// Prompt puts together the question about one request.
func (e Explorer) Prompt(goal, policy string, req requestinfo.RequestInfo) (Prompt, error) {
	var p Prompt
	op, _, _, err := NameRequest(req)
	if err != nil {
		return p, err
	}
	e.command, e.api = op == "ssh.exec", req.Method != ""
	var failed error
	text := func(v any) string { // maps are sorted by key, so it is the same each time
		var b strings.Builder
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			failed = err
		}
		return b.String()
	}
	p.Shared = e.Instructions() + "\n# Operations\n\n" + strings.Join(e.Notes(), "\n") + "\n\n" + e.Operations()
	p.Shared += "\n# Policy Helpers\n\n" +
		"Each helper is a Datalog predicate. Use the narrowest applicable helper as a fact or rule head. " +
		"Put an exact # @quote user: line directly above every helper use, even for reads. " +
		"Baxter adds the definitions. Do not copy them into the policy.\n\n" + e.Library.Documentation() + "\n"
	p.Agent = "# Configured\n\n" + text(e.Configured) + "Workspace: " + text(e.Facts.Repos)
	if e.Chat {
		p.Agent += "\n# Conversation\n\nThe key is " + e.Key + ".\n\n"
		if e.Summary != "" {
			p.Agent += e.message(Turn{Author: "summary", Text: e.Summary})
		}
	} else {
		p.Agent += "\n# What the user approved\n\n"
	}
	part := ""
	for _, turn := range e.Turns {
		if e.Chat {
			part += e.message(turn)
		} else if turn.Author == Parent {
			// Only approved messages belong here, even if a caller supplied other turns.
			part = turn.Text + "\n"
		}
		if turn.Author == Parent {
			p.Conversation = append(p.Conversation, part)
			part = ""
		}
	}
	latest := ""
	for _, turn := range e.Latest {
		latest += e.message(turn)
	}
	asked, err := describeRequest(req)
	if err != nil {
		return p, err
	}
	p.Now = "# Now\n\n"
	if e.Chat {
		p.Now += "The agent wrote since:\n" + latest + "\n"
	}
	p.Now += fmt.Sprintf("Your goal: %sYour policy: %sThe request: %s", text(goal), text(policy), asked)
	if e.Problem != "" {
		p.Now += "\nYour last answer to this did not work. Correct it, or refuse. The problem: " + e.Problem + "\n"
	}
	return p, failed
}

// message writes a message so that nobody can fake another one inside it. Its
// header has a key that the agent does not know, and each line of a text that the
// parent did not write starts with a bar.
func (e Explorer) message(turn Turn) string {
	header := func(who string) string { return fmt.Sprintf("=== %s %s ===\n", e.Key, who) }
	barred := func(text string) string {
		// A model may take any of these for a new line.
		text = newlines.Replace(text)
		return "| " + strings.ReplaceAll(text, "\n", "\n| ") + "\n"
	}
	out := header(string(turn.Author))
	if turn.Author == Parent {
		out += turn.Text + "\n"
	} else {
		out += barred(turn.Text)
	}
	if turn.Cited != "" {
		out += header("quoted") + barred(turn.Cited)
	}
	if turn.Pasted != "" {
		out += header("pasted") + barred(turn.Pasted)
	}
	return out
}

var newlines = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\v", "\n", "\f", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n")

// describeRequest writes a request as the facts that a policy gets, with what the
// operator says about its target.
func describeRequest(req requestinfo.RequestInfo) (string, error) {
	c, err := callOf(req)
	if err != nil {
		return "", err
	}
	out := c.requestFacts()
	if req.Description != "" {
		who := "the operator"
		if operationByName[c.op].Service == "Stored Secret" {
			who = "the agent that stored it, unverified"
		}
		out += "Description by " + who + ": " + quoted(req.Description) + "\n"
	}
	return out, nil
}

func quoted(texts ...string) string {
	var out []string
	for _, text := range texts {
		var b strings.Builder
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(text) // a string always works
		out = append(out, strings.TrimSpace(b.String()))
	}
	return strings.Join(out, ", ")
}

func (c call) requestFacts() string {
	var out strings.Builder
	// Show a shared input once, even when a mutation returns many fields.
	// References preserve the binding between arguments and sibling aliases.
	if len(c.selections) != 0 {
		for _, field := range c.selections {
			out.WriteString("request(" + quoted(c.op, c.arg(0), field.Path) + ")")
			if len(field.Arguments) != 0 {
				out.WriteString(" # arguments")
				for _, index := range field.Arguments {
					fmt.Fprintf(&out, " %d", index+1)
				}
			}
			out.WriteByte('\n')
		}
		for i, arg := range c.arguments {
			fmt.Fprintf(&out, "# argument %d\n", i+1)
			out.WriteString("graphql_arg(" + quoted(arg.Path, arg.Name, arg.Value) + ")\n")
			if value, ok := arg.StringValue(); ok {
				out.WriteString("graphql_string(" + quoted(arg.Path, arg.Name, value) + ")\n")
			}
		}
		return out.String()
	}
	out.WriteString("request(" + quoted(append([]string{c.op}, c.args...)...) + ")\n")
	for _, arg := range c.mcp {
		out.WriteString("mcp_arg(" + quoted(arg.Path, arg.JSON) + ")\n")
		switch value := arg.Value.(type) {
		case string:
			out.WriteString("mcp_string(" + quoted(arg.Path, value) + ")\n")
		case int64:
			fmt.Fprintf(&out, "mcp_int(%s, %d)\n", quoted(arg.Path), value)
		}
	}
	if repo, owner, ok := c.ghOwner(); ok {
		out.WriteString("gh_owner(" + quoted(repo, owner) + ")\n")
	}
	if c.publicRepo {
		out.WriteString("public_repo(" + quoted(c.arg(0)) + ")\n")
	}
	if c.exact != c.op {
		out.WriteString("operation(" + quoted(c.exact) + ")\n")
	}
	return out.String()
}

// RequestFacts is exactly what the policy evaluates. It excludes the
// optional description, credentials, headers, request body and model input.
func RequestFacts(req requestinfo.RequestInfo) (operation, facts string) {
	c, err := callOf(req)
	if err != nil {
		return "", ""
	}
	return c.exact, strings.TrimSpace(c.requestFacts())
}
