package convscope

import (
	"context"
	"encoding/json"
	"time"

	"github.com/zksecurity/baxter/internal/decider"
)

// Verdict is the permission agent's answer to a request that its policy
// did not allow: a new Policy to widen, or none to refuse this time. A policy can
// also derive block(): then the permission agent is not asked about any request that
// matches, until the parent writes. That is for an agent that keeps trying to go
// beyond its task. Goal is its own summary of what the parent wants now, and its memory. It replaces the intent that the
// working agent writes today.
type Verdict struct {
	Goal   string `json:"goal"`
	Policy string `json:"policy,omitempty"` // see Evaluate
}

// PermissionAgent is a model with the transcript, the documentation and the
// settings of the permission system, and nothing else.
type PermissionAgent interface {
	Judge(ctx context.Context, explore Explorer, goal, policy string, req decider.RequestInfo) (Verdict, error)
}

// Principal is someone an agent can work for.
type Principal interface {
	Authorize(ctx context.Context, req decider.RequestInfo) bool
}

// Person is the parent at the top. The operator's rules say what a person may
// have an agent do.
type Person struct {
	Rules func(decider.RequestInfo) bool
}

func (p Person) Authorize(_ context.Context, req decider.RequestInfo) bool { return p.Rules(req) }

// DefaultIdle is a suggestion for Session.Idle.
const DefaultIdle = 6 * time.Hour

// Session is the living scope of one agent. It is not safe for concurrent use.
type Session struct {
	// Parent is who the agent works for. It is required.
	Parent Principal
	// UseParent lets the agent do whatever its parent may, without a policy of
	// its own. That suits a subagent that does a part of the parent's work. Below
	// a person it means everything the operator allows.
	UseParent bool

	// Conversation returns the messages between the agent and its parent, and
	// what Baxter knows about the agent.
	Conversation func() ([]Turn, Facts)

	Agent PermissionAgent
	// Model is for covers() in a policy. It is off by default: without it covers()
	// does not exist. A model sees no more of a request than the rules do.
	Model Model
	// Screen is optional. What it flags does not reach Agent.
	Screen Screen
	Log    func(Run) // gets the inputs of every run
	Goal   string
	Policy string // a Datalog program
	// Configured is what the working agent may see of the configuration.
	Configured map[string][]string

	// Idle is how long the conversation may be silent before everything the agent
	// may do ends. A message of the parent starts it again, with a new look of the
	// permission agent. 0 is no limit.
	Idle time.Duration
	Now  func() time.Time // time.Now if nil

	heard   int             // messages of the parent when Policy was written
	blocked map[string]int  // request to the messages of the parent when it was refused
	flagged map[string]bool // message to what Screen said
}

// Authorize decides a request. Both the agent's own conversation and its parent
// must allow it, and so on up to the person. So a parent that is itself an
// agent can narrow what a subagent may do, but not widen it.
func (s *Session) Authorize(ctx context.Context, req decider.RequestInfo) bool {
	if s.Parent == nil {
		return false
	}
	return (s.UseParent || s.allows(ctx, req)) && s.Parent.Authorize(ctx, req)
}

// allows decides by the conversation. Most requests need no permission agent.
//
// The goal follows the conversation. When the parent has written since the
// policy was made, the permission agent looks again before the policy is used,
// so that what belonged to an earlier goal ends.
func (s *Session) allows(ctx context.Context, req decider.RequestInfo) bool {
	turns, facts := s.Conversation()
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	if expired(turns, s.Idle, now()) {
		return false
	}
	heard := 0
	for _, turn := range turns {
		if turn.Author == Parent {
			heard++
		}
	}
	if s.Policy != "" && s.heard == heard {
		if run := s.run(ctx, s.Policy, turns, facts, req); run.Allow || run.Block {
			return run.Allow
		}
	}
	id, _ := json.Marshal(req)
	if at, ok := s.blocked[string(id)]; ok && at == heard {
		return false // the parent said nothing new
	}
	verdict, err := s.Agent.Judge(ctx, Explorer{s.screened(ctx, Compact(turns, s.Idle)), len(turns), facts, s.Configured, s.Model != nil}, s.Goal, s.Policy, req)
	if err != nil {
		return false // not remembered
	}
	s.Goal = verdict.Goal
	if verdict.Policy != "" {
		run := s.run(ctx, verdict.Policy, turns, facts, req)
		if run.Error != "" {
			return false // not remembered
		}
		s.Policy, s.heard = verdict.Policy, heard
		if run.Allow {
			return true
		}
	}
	if s.blocked == nil {
		s.blocked = map[string]int{}
	}
	s.blocked[string(id)] = heard
	return false
}

func (s *Session) run(ctx context.Context, policy string, turns []Turn, facts Facts, req decider.RequestInfo) Run {
	run := Evaluate(ctx, s.Model, policy, len(turns), facts, req)
	if s.Log != nil {
		s.Log(run)
	}
	return run
}
