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

// Decider decides requests under an intent. It is a decider.Decider.
type Decider struct {
	Agent convscope.PermissionAgent
	Model string // for the log

	mu       sync.Mutex
	policies map[policyKey]*policy
	uses     uint64
}

// policyKey says what a policy was written from. Two agents never share one.
type policyKey struct{ agent, intent string }

type policy struct {
	mu      sync.Mutex // held during a decision
	session *convscope.Session
	agent   *judge
	used    uint64 // guarded by Decider.mu
}

// judge notes why the permission agent failed, which a session does not tell.
type judge struct {
	convscope.PermissionAgent
	mayCall func() (time.Duration, bool)
	failure error
}

func (j *judge) Judge(ctx context.Context, e convscope.Explorer, goal, policy string, req requestinfo.RequestInfo) (convscope.Verdict, error) {
	if j.mayCall != nil {
		if wait, ok := j.mayCall(); !ok {
			j.failure = &decider.RateLimitError{Wait: wait}
			return convscope.Verdict{}, j.failure
		}
	}
	v, err := j.PermissionAgent.Judge(ctx, e, goal, policy, req)
	if err != nil {
		j.failure = err
	}
	return v, err
}

func (d *Decider) Decide(ctx context.Context, in decider.Input, opts decider.Options) (decider.Result, error) {
	res := decider.Result{Stage: StagePolicy, Model: d.Model, Choice: decider.ChoiceDeny, Reason: decider.ReasonDenied}
	if _, _, _, err := convscope.NameRequest(in.Request); err != nil {
		return res, nil // no policy can allow it
	}
	p := d.policy(in)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.agent.failure, p.agent.mayCall = nil, opts.MayCall
	p.session.Configured = configured(in.Known)
	allowed := p.session.Authorize(ctx, in.Request)
	res.Policy = p.session.Policy
	if allowed {
		res.Approved, res.Choice, res.Reason = true, decider.ChoiceApprove, ""
		return res, nil
	}
	var limit *decider.RateLimitError
	if errors.As(p.agent.failure, &limit) {
		return decider.Result{}, limit
	}
	if p.agent.failure != nil {
		kind := decider.ErrKindTransport
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			kind = decider.ErrKindTimeout
		}
		return decider.Result{}, &decider.CallError{Kind: kind, Err: p.agent.failure}
	}
	return res, nil
}

func (d *Decider) policy(in decider.Input) *policy {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.uses++
	key := policyKey{in.Request.AgentID, in.Intent}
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
		// The intent is all that the person said. Baxter ends it, so it does not end here.
		intent := []convscope.Intent{{Text: in.Intent, At: time.Unix(0, 0)}}
		agent := &judge{PermissionAgent: d.Agent}
		facts := convscope.Facts{Agent: in.Request.AgentID}
		p = &policy{agent: agent, session: &convscope.Session{
			Parent:  convscope.Person{Policy: convscope.Everything},
			Intents: func() []convscope.Intent { return intent },
			Facts:   func() convscope.Facts { return facts },
			Agent:   agent,
			Whole:   true, // the grant is for all of the permission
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
