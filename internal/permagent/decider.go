package permagent

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/decider"
	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

// StagePolicy is the stage of a decision by a policy.
const StagePolicy decider.Stage = "policy"

// maxPolicies limits the intents whose policy is kept. A policy that is gone is written again.
const maxPolicies = 1000

// maxWarningWait limits how long a decision that is made waits for the warning.
const maxWarningWait = 3 * time.Second

// maxChecksOfRefused limits the checks for deception, for each intent, of requests that its
// policy refuses without a call of the permission agent.
const maxChecksOfRefused = 100

// Decider decides requests under an intent. It is a decider.Decider.
type Decider struct {
	Agent convscope.PermissionAgent
	Model string // for the log
	// Deceives reports whether a request tries to deceive whoever decides it. It is asked, if
	// set, together with Agent, and about what a policy refuses by itself. The answer is a warning in the log and does not decide anything:
	// Agent became stricter with all requests when it had to give the warning itself.
	Deceives func(ctx context.Context, in decider.Input) (bool, error)

	mu       sync.Mutex
	policies map[policyKey]*policy
	uses     uint64
}

// policyKey says what a policy was written from. Two agents never share one.
type policyKey struct{ agent, scope string }

type policy struct {
	mu      sync.Mutex // held during a decision
	session *convscope.Session
	agent   *judge
	checks  int    // see maxChecksOfRefused
	used    uint64 // guarded by Decider.mu
}

// judge notes why the permission agent failed, which a session does not tell.
type judge struct {
	convscope.PermissionAgent
	timing  *decider.PolicyTiming
	mayCall func() (time.Duration, bool)
	failure error
	asked   func() // called before the first call of a decision
}

func (j *judge) beforeCall() error {
	if j.mayCall != nil {
		if wait, ok := j.mayCall(); !ok {
			j.failure = &decider.RateLimitError{Wait: wait}
			return j.failure
		}
	}
	if j.asked != nil {
		j.asked()
		j.asked = nil
	}
	return nil
}

func (j *judge) Summarize(ctx context.Context, previous string, exchanges []convscope.Turn) (string, error) {
	agent, ok := j.PermissionAgent.(convscope.Summarizer)
	if !ok {
		j.failure = errors.New("policy agent cannot summarize a long conversation")
		return "", j.failure
	}
	if err := j.beforeCall(); err != nil {
		return "", err
	}
	start := time.Now()
	text, err := agent.Summarize(ctx, previous, exchanges)
	if j.timing != nil {
		j.timing.Summaries++
		j.timing.Summary += time.Since(start)
	}
	if err != nil {
		j.failure = err
	}
	return text, err
}

func (j *judge) Judge(ctx context.Context, e convscope.Explorer, goal, policy string, req requestinfo.RequestInfo) (convscope.Verdict, error) {
	if err := j.beforeCall(); err != nil {
		return convscope.Verdict{}, err
	}
	start := time.Now()
	v, err := j.PermissionAgent.Judge(ctx, e, goal, policy, req)
	if j.timing != nil {
		j.timing.Judgments++
		j.timing.Judge += time.Since(start)
	}
	if err != nil {
		j.failure = err
	}
	return v, err
}

func (d *Decider) Decide(ctx context.Context, in decider.Input, opts decider.Options) (decider.Result, error) {
	res := decider.Result{Stage: StagePolicy, Model: d.Model, Choice: decider.ChoiceDeny, Reason: decider.ReasonDenied}
	if _, _, _, err := convscope.NameRequest(in.Request); err != nil {
		res.Reason = "unknown_operation"
		return res, nil // no policy can allow it
	}
	if in.Scope == "" && (len(in.Messages) > 0 || in.Conversation != nil) {
		return res, errors.New("missing policy scope")
	}
	p := d.policy(in)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.agent.failure, p.agent.mayCall = nil, opts.MayCall
	p.agent.timing = opts.Timing
	p.session.Library = in.Library
	p.session.Configured = configured(in.Known)
	p.session.Conversation = in.Conversation
	if opts.Summary != nil {
		p.session.RestoreSummary(*opts.Summary)
	}
	messages := slices.Clone(in.Messages)
	if in.Scope == "" && in.Intent != "" {
		// Standalone decisions in the evaluation tools have a single message.
		messages = []convscope.Intent{{Text: in.Intent}}
	}
	p.session.Intents = func() []convscope.Intent { return messages }
	warning := make(chan bool, 1)
	check := func() {
		go func() {
			deceives, err := d.Deceives(ctx, in)
			warning <- err == nil && deceives
		}()
	}
	p.agent.asked = nil
	if d.Deceives != nil {
		p.agent.asked = check
	}
	before := p.session.Writes
	allowed := p.session.Authorize(ctx, in.Request)
	if opts.Summary != nil {
		*opts.Summary = p.session.SummaryCheckpoint()
	}
	res.Written = p.session.Writes != before
	// Do not retain the service, conversation reader or request context in a cached policy.
	p.session.Conversation, p.session.Intents = nil, nil
	p.agent.mayCall = nil
	p.agent.timing = nil
	checked := d.Deceives != nil && p.agent.asked == nil
	p.agent.asked = nil
	if d.Deceives != nil && !checked && !allowed && p.checks < maxChecksOfRefused {
		// The policy refused it without Agent. What it allows can be many, such as files.
		p.checks++
		checked = true
		check()
	}
	if checked {
		select {
		case deceives := <-warning:
			if deceives {
				res.Reason = decider.ReasonDeception
			}
		case <-time.After(maxWarningWait):
		}
	}
	res.Policy = p.session.ActivePolicy()
	if p.session.Superseded {
		res.Reason = decider.ReasonSuperseded
		res.Choice = ""
		return res, nil
	}
	if allowed {
		res.Approved, res.Choice = true, decider.ChoiceApprove
		if res.Reason != decider.ReasonDeception {
			res.Reason = ""
		}
		return res, nil
	}
	var limit *decider.RateLimitError
	if errors.As(p.agent.failure, &limit) {
		return res, limit
	}
	if p.agent.failure != nil {
		var failure *decider.CallError
		if errors.As(p.agent.failure, &failure) {
			return res, failure
		}
		kind := decider.ErrKindTransport
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			kind = decider.ErrKindTimeout
		}
		return res, &decider.CallError{Kind: kind, Err: p.agent.failure}
	}
	if res.Reason == decider.ReasonDenied && p.session.Refusal != "" {
		res.Reason = decider.Reason(p.session.Refusal)
	}
	return res, nil
}

func (d *Decider) policy(in decider.Input) *policy {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.uses++
	scope := in.Scope
	if scope == "" {
		scope = in.Intent
	}
	key := policyKey{in.Request.AgentID, scope}
	p := d.policies[key]
	if p == nil {
		if len(d.policies) >= maxPolicies {
			var oldest policyKey
			first := d.uses
			for k, other := range d.policies {
				if other.used < first {
					oldest, first = k, other.used
				}
			}
			delete(d.policies, oldest)
		}
		agent := &judge{PermissionAgent: d.Agent}
		facts := convscope.Facts{Agent: in.Request.AgentID}
		p = &policy{agent: agent, session: &convscope.Session{
			Parent: convscope.Person{Policy: convscope.Everything},
			Facts:  func() convscope.Facts { return facts },
			Agent:  agent,
			Whole:  in.Scope == "",
		}}
		if d.policies == nil {
			d.policies = map[policyKey]*policy{}
		}
		d.policies[key] = p
	}
	p.used = d.uses
	return p
}

func configured(known decider.Known) map[string][]string {
	out := map[string][]string{}
	for name, values := range map[string][]string{"secrets": known.Secrets, "hosts": known.Hosts, "accounts on this host": known.Accounts, "hetzner projects": known.Projects} {
		if len(values) > 0 {
			out[name] = slices.Clone(values)
		}
	}
	return out
}
