package convscope

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

// Prompt is what a permission agent reads, ordered for the cache of the
// provider: a request costs little when it starts with the same bytes as an
// earlier one. Shared is the same for all agents, Agent for all requests of one,
// and Conversation only gets new parts at its end, one for each message of the
// parent. Now differs each time and comes last.
//
// Each part has to be a content deny of its own, as providers only look for a match
// at the end of a deny. A breakpoint belongs after Shared and after the last part of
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
	asks, err := callOf(req)
	if err != nil {
		return p, err
	}
	e.command, e.api = asks.op == "ssh.exec", req.Method != ""
	_, _, e.named = asks.name()
	e.known = asks.resource.name != ""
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
	if e.named { // only then, as with the notes
		p.Shared += "\n# Names\n\n" + e.Names()
	}
	p.Agent = "# Configured\n\n" + text(e.Configured) + "Workspace: " + text(e.Facts.Repos) + "\n# Conversation\n\nThe key is " + e.Key + ".\n\n"
	part := ""
	for _, turn := range e.Turns {
		part += e.message(turn)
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
	p.Now = fmt.Sprintf("# Now\n\nThe agent wrote since:\n%s\nIts issues and pull requests: %sIts uses: %sTurns: %d\nYour goal: %sYour policy: %sThe request: %s",
		latest, text(e.Facts.Created), text(e.Facts.Used), e.Total, text(goal), text(policy), asked)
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
		text = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\v", "\n", "\f", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n").Replace(text)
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

// describeRequest writes a request as the facts that a policy gets, with what the
// operator says about its target.
func describeRequest(req requestinfo.RequestInfo) (string, error) {
	c, err := callOf(req)
	if err != nil {
		return "", err
	}
	quoted := func(texts ...string) string {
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
	out := "request(" + quoted(append([]string{c.op}, c.args...)...) + ")\n"
	if op, args, ok := c.name(); ok {
		out += "request(" + quoted(append([]string{op}, args...)...) + ")\n"
	}
	if c.resource.name != "" {
		out += "resource(" + quoted(c.resource.name) + ")\n"
	}
	for _, key := range slices.Sorted(maps.Keys(c.resource.labels)) {
		out += "label(" + quoted(key, c.resource.labels[key]) + ")\n"
	}
	if c.exact != c.op {
		out += "operation(" + quoted(c.exact) + ")\n"
	}
	if req.Description != "" {
		who := "the operator"
		if operationByName[c.op].Service == "Stored Secret" {
			who = "the agent that stored it, unverified"
		}
		out += "Description by " + who + ": " + quoted(req.Description) + "\n"
	}
	return out, nil
}
