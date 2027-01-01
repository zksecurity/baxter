package convscope

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

// PermissionAgent is a model with the transcript, the documentation and the
// settings of the permission system, and nothing else.
type PermissionAgent interface {
	Judge(ctx context.Context, explore Explorer, goal, policy string, req requestinfo.RequestInfo) (Verdict, error)
}

// Principal is someone an agent can work for.
type Principal interface {
	Authorize(ctx context.Context, req requestinfo.RequestInfo) bool
}

// Everything is the policy of a person without limits.
const Everything = "allow()."

// Person is the parent at the top. It has a policy like everyone else, but the
// operator writes it, and it does not end. There is nobody to ask, so what it
// does not allow is refused. An empty policy allows nothing.
type Person struct {
	Policy string
	Log    func(Run)
}

func (p Person) Authorize(ctx context.Context, req requestinfo.RequestInfo) bool {
	run := Evaluate(ctx, p.Policy, Facts{}, req)
	if p.Log != nil {
		p.Log(run)
	}
	return run.Allow
}

// DefaultIdle is a suggestion for Session.Idle.
const DefaultIdle = 6 * time.Hour

// Session is the living scope of one agent. It is not safe for concurrent use.
type Session struct {
	// Library is the same snapshot used to describe and check policy helpers.
	Library  *Library
	authored string // policy before adding the helper rules
	// Parent is who the agent works for. It is required.
	Parent Principal
	// UseParent lets the agent do whatever its parent may, without a policy of
	// its own. That suits a subagent that does a part of the parent's work. Below
	// a person it means everything the policy of that person allows.
	UseParent bool

	// Conversation is nil for an agent without a chat. Then only Intents count.
	Conversation Conversation
	// Intents returns the approved intents that are still valid. One that ends takes
	// its permissions with it, as the policy is then written again.
	Intents func() []Intent
	// Facts returns what Baxter knows about the agent.
	Facts func() Facts

	Agent PermissionAgent
	// Screen is optional. What it flags does not reach Agent.
	Screen Screen
	Log    func(Run) // gets the inputs of every run
	// LogDropped gets the rules that CheckQuotes left out of a new policy, and why.
	LogDropped func([]string)
	Goal       string
	Policy     string // the last Datalog program, also used to propose amendments
	Writes     uint64 // successful policy writes, including a rewrite with identical text
	Superseded bool   // the user's instructions changed during the most recent decision
	Refusal    string // fixed diagnostic code for this decision, never model or conversation text
	active     bool
	// Whole says that requests are for access as a whole, without a command, method or path.
	Whole bool
	// Configured is what the working agent may see of the configuration.
	Configured map[string][]string

	// Idle is how long the conversation may be silent before the policy is
	// suspended. Messages of subagents count too. A message of the parent resumes
	// it. 0 is no limit.
	Idle time.Duration
	Now  func() time.Time // time.Now if nil

	key     string // marks who wrote a message in the prompt; the agent must not learn it
	summary conversationSummary
	basedOn prefix            // messages used for the last policy and goal
	heard   string            // what the parent had said when Policy was written
	denied  map[string]string // request to what the parent had said when it was refused
	flagged map[string]bool   // message to what Screen said
	// suspended is the last message of the parent when the session was suspended.
	suspended *string
}

// Authorize decides a request. Both the agent's own conversation and its parent
// must allow it, and so on up to the person. So a parent that is itself an
// agent can narrow what a subagent may do, but not widen it.
func (s *Session) Authorize(ctx context.Context, req requestinfo.RequestInfo) bool {
	s.Superseded = false
	s.Refusal = ""
	if s.Parent == nil {
		return false
	}
	if s.UseParent {
		// It has no policy of its own, but it can still be suspended.
		if _, err := s.turns(ctx); err != nil {
			return false
		}
	} else if !s.allows(ctx, req) {
		return false
	}
	return s.Parent.Authorize(ctx, req)
}

var errSuspended = errors.New("nobody wrote for too long")

// turns returns the conversation with the intents, or an error if it cannot be read or
// the session is suspended.
func (s *Session) turns(ctx context.Context) ([]Turn, error) {
	var turns []Turn
	var below []time.Time
	if s.Conversation != nil {
		var err error
		if turns, err = s.Conversation.Turns(ctx); err != nil {
			return nil, err
		}
		below = activity(ctx, s.Conversation)
	}
	if s.Intents != nil {
		turns = withIntents(turns, s.Intents())
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	// A longer limit does not resume what was suspended. Only the parent does.
	// So this counts only its messages: the agent may take back its own.
	last, messages := "", 0
	for _, turn := range turns {
		if turn.Author == Parent {
			messages++
			last = fmt.Sprintf("%d %q %s", messages, turn.Text, turn.At)
		}
	}
	if s.suspended != nil && *s.suspended == last {
		return nil, errSuspended
	}
	if expired(turns, below, s.Idle, now()) {
		s.suspended = &last
		return nil, errSuspended
	}
	s.suspended = nil
	return turns, nil
}

// activity returns when the subagents, and those below them, had a message. What
// cannot be read does not count.
func activity(ctx context.Context, c Conversation) []time.Time {
	var times []time.Time
	subagents, _ := c.Subagents(ctx)
	for _, sub := range subagents {
		turns, _ := sub.Turns(ctx)
		for _, turn := range turns {
			times = append(times, turn.At)
		}
		times = append(times, activity(ctx, sub)...)
	}
	return times
}

// maxRemembered limits what a session remembers about requests and messages. Beyond it, some
// are looked at again.
const maxRemembered = 2000

// ActivePolicy returns only a policy checked against the latest input.
// An old policy can still help the agent write a new one after a user message.
func (s *Session) ActivePolicy() string {
	if !s.active {
		return ""
	}
	return s.Policy
}

// allows decides by the conversation. Most requests need no permission agent.
//
// The goal follows the conversation. When the parent has written since the
// policy was made, the permission agent looks again before the policy is used,
// so that what belonged to an earlier goal ends.
func (s *Session) allows(ctx context.Context, req requestinfo.RequestInfo) bool {
	s.active = false
	if _, _, _, err := NameRequest(req); err != nil {
		return false // no policy can say yes
	}
	turns, err := s.turns(ctx)
	if err != nil {
		return false
	}
	hasUser := false
	for _, turn := range turns {
		if turn.Author == Parent && strings.TrimSpace(turn.Text) != "" {
			hasUser = true
			break
		}
	}
	if !hasUser {
		s.Refusal = "no_user_message"
		return false
	}
	facts, transcript := s.Facts(), heardFrom(turns)
	heard := transcript.digest
	// The permission agent read this too, so it writes the policy again when that changes.
	if configured, err := json.Marshal([]any{s.Configured, facts.Repos, facts.Agent, s.Library.Digest()}); err != nil {
		return false
	} else {
		heard += string(configured)
	}
	if s.Policy != "" && s.heard == heard {
		s.active = true
		if run := s.run(ctx, s.Policy, turns, facts, req); run.Allow || run.Deny {
			if !run.Allow {
				s.Refusal = "policy_deny"
			}
			return run.Allow
		}
	}
	id, _ := json.Marshal([]any{req, facts}) // with new facts it is a new question
	if at, ok := s.denied[string(id)]; ok && at == heard {
		s.Refusal = "previous_refusal"
		return false // the parent said nothing new
	}
	// The agent also chose the names and values of the request.
	if asked, err := describeRequest(req); err != nil || s.deceives(ctx, asked) {
		return false
	}
	if s.key == "" {
		s.key = rand.Text()
	}
	explore := Explorer{Library: s.Library, Facts: facts, Configured: s.Configured, Key: s.key, Whole: s.Whole, Chat: s.Conversation != nil}
	if !s.prepare(ctx, &explore, turns) {
		s.Refusal = "context_unavailable"
		return false
	}
	goal, prior := s.Goal, s.authored
	if s.basedOn != transcript && !s.basedOn.matches(turns) {
		// An edit or withdrawal also invalidates the old model's account
		// of it. Do not reintroduce deleted text via the amendment prompt.
		goal, prior = "", ""
	}
	said := Saids(explore.Turns) // only original, screened messages can supply evidence
	for try := range 2 {         // a second one if something was wrong with the first
		verdict, err := s.Agent.Judge(ctx, explore, goal, prior, req)
		if err != nil {
			return false // not remembered
		}
		if verdict.Policy == "" {
			s.Refusal = "agent_declined"
			break
		}
		authored, problems, err := s.Library.checkQuotes(verdict.Policy, said)
		if s.LogDropped != nil && len(problems) > 0 {
			s.LogDropped(problems)
		}
		var policy string
		if err == nil {
			policy, err = s.Library.Expand(authored)
		}
		if err == nil {
			err = onlyDecisions(policy)
		}
		if err == nil && try == 0 {
			// A deny() for all but some is common. It would also settle what the policy should allow.
			err = contradiction(ctx, policy, facts)
		}
		if err == nil {
			run := s.run(ctx, policy, turns, facts, req)
			if run.Error == "" {
				// Writing takes time. Recheck even a denial before publishing:
				// a new user instruction may have superseded the entire policy.
				now, readErr := s.turns(ctx)
				s.Superseded = readErr == nil && ctx.Err() == nil && heardFrom(now) != transcript
				if readErr != nil || ctx.Err() != nil || s.Superseded {
					s.active = false
					return false
				}
				s.Goal, s.Policy, s.authored, s.heard = verdict.Goal, policy, authored, heard
				s.basedOn = transcript
				s.active = true
				s.Writes++
				if run.Allow {
					s.Refusal = ""
					return true
				}
				if run.DeniesSome {
					s.Refusal = "policy_deny"
				} else {
					s.Refusal = "no_matching_rule"
				}
			} else {
				err = errors.New(run.Error)
			}
		}
		if err != nil {
			if try == 1 || err.Error() == errTimeout.Error() {
				s.Refusal = "invalid_policy"
				return false // not remembered
			}
			problems = append(problems, err.Error())
		}
		if len(problems) == 0 {
			break
		}
		explore.Problem = strings.Join(problems, "\n")
	}
	// The agent chooses the requests, so do not remember any number of them.
	if len(s.denied) >= maxRemembered {
		clear(s.denied)
	}
	if s.denied == nil {
		s.denied = map[string]string{}
	}
	s.denied[string(id)] = heard
	return false
}

func (s *Session) run(ctx context.Context, policy string, turns []Turn, facts Facts, req requestinfo.RequestInfo) Run {
	run := Evaluate(ctx, policy, facts, req)
	if s.Log != nil {
		s.Log(run)
	}
	return run
}
