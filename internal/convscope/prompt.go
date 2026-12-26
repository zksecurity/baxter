package convscope

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/zksecurity/baxter/internal/decider"
)

// Prompt is what a permission agent reads, ordered for the cache of the
// provider: a request costs little when it starts with the same bytes as an
// earlier one. Shared is the same for all agents, Agent for all requests of one,
// and Conversation only gets new parts at its end, one for each message of the
// parent. Now differs each time and comes last.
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
func (e Explorer) Prompt(goal, policy string, req decider.RequestInfo) (Prompt, error) {
	var p Prompt
	instructions, err := e.Instructions()
	if err != nil {
		return p, err
	}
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
	p.Shared = instructions + "\n# Operations\n\n" + strings.Join(e.Notes(), "\n") + "\n" + text(e.Operations())
	p.Agent = "# Configured\n\n" + text(e.Configured) + "Branches of the agent: " + text(e.Facts.Prefix) + "Workspace: " + text(e.Facts.Repos) + "\n# Conversation\n\n"
	part := ""
	for _, turn := range e.Turns {
		part += text(turn)
		if turn.Author == Parent {
			p.Conversation = append(p.Conversation, part)
			part = ""
		}
	}
	p.Now = fmt.Sprintf("# Now\n\nThe agent wrote since: %sIts issues and pull requests: %sIts uses: %sTurns: %d\nYour goal: %sYour policy: %sThe request: %s",
		text(e.Latest), text(e.Facts.Created), text(e.Facts.Used), e.Total, text(goal), text(policy), text(req))
	return p, failed
}
