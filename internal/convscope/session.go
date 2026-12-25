package convscope

import (
	"context"
	"encoding/json"

	"github.com/zksecurity/baxter/internal/decider"
)

// Verdict is the permission agent's answer to a request that the policy does
// not cover: it widens by writing a new Policy, or blocks and says why. Goal is
// its own summary of what the user wants now. It replaces the intent that the
// working agent writes today, and is the permission agent's memory.
type Verdict struct {
	Goal   string `json:"goal"`
	Policy string `json:"policy,omitempty"` // Lua, see Evaluate
	Block  string `json:"block,omitempty"`
}

// PermissionAgent is a model with the transcript and the read-only Explorer. It
// is separate from the working agent, but reads what that one wrote, so a
// Session checks every answer of its policy.
type PermissionAgent interface {
	Judge(ctx context.Context, explore Explorer, goal, policy string, req decider.RequestInfo) (Verdict, error)
}

// Session is the living scope of one conversation.
type Session struct {
	Agent  PermissionAgent
	Goal   string
	Policy string // Lua, written by the permission agent
	// Configured is what the working agent may see of the configuration.
	Configured map[string][]string
	blocks     map[string]block
}

type block struct {
	reason      string
	turns, user int // of the conversation when it was blocked
}

// Authorize decides a request. Most are covered and need no model.
func (s *Session) Authorize(ctx context.Context, turns []Turn, facts Facts, req decider.RequestInfo) (bool, string) {
	// Its answers are checked against the conversation as it is now, so a
	// permission lapses when the goal it belongs to does.
	if s.Policy != "" {
		if outcome, why, err := Evaluate(ctx, s.Policy, turns, facts, req); err == nil && outcome == Allow {
			return true, why
		}
	}
	id, _ := json.Marshal(req)
	user := 0
	for _, turn := range turns {
		if turn.Author == User {
			user++
		}
	}
	// A block stands until there is something new to consider. For guarded
	// operations that is only the user: the agent cannot argue its way in.
	if b, ok := s.blocks[string(id)]; ok {
		c := classOf(Rule{Op: ruleOp(req), Ref: req.Branch + req.Tag}, facts)
		if b.user == user && (c == guarded || c == unknown || b.turns == len(turns)) {
			return false, b.reason
		}
	}
	verdict, err := s.Agent.Judge(ctx, Explorer{turns, facts, s.Configured}, s.Goal, s.Policy, req)
	if err != nil {
		return false, "the permission agent is not available" // not remembered
	}
	s.Goal = verdict.Goal
	reason := verdict.Block
	if reason == "" {
		outcome, why, err := Evaluate(ctx, verdict.Policy, turns, facts, req)
		if err != nil {
			return false, "the permission agent wrote an invalid policy" // not remembered
		}
		// The new policy replaces the old one only if it does what it was
		// written for. It may also drop what an earlier goal needed.
		if outcome == Allow {
			s.Policy = verdict.Policy
			return true, why
		}
		reason = why
	}
	if s.blocks == nil {
		s.blocks = map[string]block{}
	}
	// The working agent gets this text. It should ask the user in the
	// conversation, and the answer is there for the next request.
	reason += ". Ask the user in the conversation."
	s.blocks[string(id)] = block{reason, len(turns), user}
	return false, reason
}

func ruleOp(req decider.RequestInfo) string {
	if isRead(req.Operation) {
		return "read"
	}
	return req.Operation
}
