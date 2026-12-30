package convscope

import (
	"codeberg.org/TauCeti/mangle-go/ast"
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

const (
	MaxPolicyBytes = 32 << 10
	// maxPremises limits the conditions of one rule. Mangle goes through them without looking
	// at the time, for each fact, so a policy that was given up could go on for seconds.
	maxPremises = 64
	// maxWorkflow limits what a request to start a workflow can have. GitHub takes 64 KiB.
	maxWorkflow   = 128 << 10
	policyTimeout = 500 * time.Millisecond // a policy takes about 1 ms, but the machine can be busy
)

// Run is everything that went into one decision, for the log. Replay gives the
// same answer from it.
type Run struct {
	Policy  string                  `json:"policy"`
	Request requestinfo.RequestInfo `json:"request"`
	Facts   Facts                   `json:"facts"`
	Allow   bool                    `json:"allow"`
	Deny    bool                    `json:"deny,omitempty"` // refused for good, see Session
	// DeniesSome says that the policy denies the request or a part of it, such as one
	// of all branches. Then no other policy can allow it either, see Policies.
	DeniesSome   bool   `json:"denies_some,omitempty"`
	RefusedField string `json:"refused_field,omitempty"`
	Error        string `json:"error,omitempty"`
}

var errTimeout = errors.New("the policy took too long")

// Evaluate runs a policy on one request. It starts afresh each time. Its only
// inputs are the request and the facts. An error does not allow.
func Evaluate(ctx context.Context, source string, facts Facts, req requestinfo.RequestInfo) Run {
	return evaluate(ctx, allowed, source, facts, req)
}

var allowed = ast.NewAtom("allow")

// evaluate is Evaluate for another fact than allow(), such as approval().
func evaluate(ctx context.Context, yes ast.Atom, source string, facts Facts, req requestinfo.RequestInfo) Run {
	// The caller can change its own later, but not what is logged for Replay.
	if len(req.Workflow) > maxWorkflow {
		req.Workflow = nil
		return Run{Policy: source, Request: req, Facts: facts, Error: "the inputs of the workflow are too long"}
	}
	facts.Repos, facts.Created = slices.Clone(facts.Repos), maps.Clone(facts.Created)
	req.Workflow = slices.Clone(req.Workflow)
	req.GraphQL = slices.Clone(req.GraphQL)
	req.MCPArguments = slices.Clone(req.MCPArguments)
	run := Run{Policy: source, Request: req, Facts: facts}
	if len(source) > MaxPolicyBytes {
		run.Error = "the policy is too long"
		return run
	}
	ctx, cancel := context.WithTimeout(ctx, policyTimeout)
	defer cancel()
	// The interpreter looks at ctx between steps, but one step can take long,
	// such as matching a bad pattern. So nothing waits for it: when the time is
	// up the answer is no, whatever the program is doing.
	done := make(chan Run, 1)
	go func(own Run) { // run is also written below
		allow, deny, some, field, err := runDatalog(ctx, yes, source, facts, req)
		if err != nil {
			own.Error = err.Error()
		} else {
			own.Allow, own.Deny, own.DeniesSome, own.RefusedField = allow, deny, some, field
		}
		done <- own
	}(run)
	select {
	case run = <-done:
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		run.Allow, run.Deny, run.DeniesSome, run.Error = false, false, false, errTimeout.Error()
	}
	return run
}

// Replay runs a logged decision again.
func Replay(ctx context.Context, logged Run) Run {
	return Evaluate(ctx, logged.Policy, logged.Facts, logged.Request)
}
