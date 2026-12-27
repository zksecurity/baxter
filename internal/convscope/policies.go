package convscope

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"codeberg.org/TauCeti/mangle-go/ast"
	"codeberg.org/TauCeti/mangle-go/parse"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

// Policies are all that people wrote about an agent. The policy of the permission agent
// comes after them, in Session.
type Policies struct {
	// General and Client are from the configuration: for all agents, and for those of
	// one client.
	General, Client string
	// Manual is what the agent asked for and a person approved.
	Manual string
}

// Decision is what Policies say about a request.
// The zero value refuses, unless a person approves it.
type Decision struct {
	Allow bool
	// Auto lets the permission agent decide from the conversation.
	Auto  bool
	Deny  bool   // also what a person approved
	By    string // the policy that decided: "general", "client" or "manual"
	Error string
}

// Decide combines the policies. One that allows is enough, and one that denies a part of
// the request is enough to refuse, whatever another one allows. Access is only given: what
// no rule covers is refused, and the permission agent decides only what auto() of the
// configuration gives it. A policy with an error refuses everything, as it may have a deny
// that cannot be read.
func (p Policies) Decide(ctx context.Context, facts Facts, req requestinfo.RequestInfo) Decision {
	var decided Decision
	for _, policy := range []struct{ by, source string }{{"general", p.General}, {"client", p.Client}, {"manual", p.Manual}} {
		if policy.source == "" {
			continue
		}
		run := Evaluate(ctx, policy.source, 0, facts, req)
		if run.Error != "" || run.DeniesSome {
			return Decision{Deny: true, By: policy.by, Error: run.Error}
		}
		if run.Allow && !decided.Allow {
			decided = Decision{Allow: true, By: policy.by}
		}
		if !decided.Allow && !decided.Auto && policy.by != "manual" {
			if run := evaluate(ctx, "auto", policy.source, 0, facts, req); run.Error != "" {
				return Decision{Deny: true, By: policy.by, Error: run.Error}
			} else if run.Allow {
				decided = Decision{Auto: true, By: policy.by}
			}
		}
	}
	return decided
}

// Check returns the first problem of the policies, for when Baxter starts, loads a new
// configuration, or gets a manual policy. It must not go on with a policy that fails.
func (p Policies) Check() error {
	for _, policy := range []struct{ by, source string }{{"general", p.General}, {"client", p.Client}, {"manual", p.Manual}} {
		if policy.source == "" {
			continue
		}
		if err := Check(policy.source); err != nil {
			return fmt.Errorf("%s policy: %w", policy.by, err)
		}
		if policy.by == "manual" && defines(policy.source, "auto") {
			return errors.New("manual policy: only the configuration can have auto()")
		}
	}
	return nil
}

func defines(source, predicate string) bool {
	unit, err := parse.Unit(strings.NewReader(source))
	return err != nil || slices.ContainsFunc(unit.Clauses, func(c ast.Clause) bool { return c.Head.Predicate.Symbol == predicate })
}

// Check refuses a policy that does not run, and one that says something that can never be
// true, such as a rule for an operation that does not exist. Without this, a deny with a
// typing error would deny nothing.
func Check(source string) error {
	if strings.TrimSpace(source) == "" {
		return errors.New("the policy is empty")
	}
	if len(source) > maxPolicyBytes {
		return fmt.Errorf("the policy is longer than %d bytes", maxPolicyBytes)
	}
	unit, err := parse.Unit(strings.NewReader(source))
	if err != nil {
		return fmt.Errorf("line %s", strings.TrimSpace(err.Error())) // it starts with line:column
	}
	rules, err := splitProgram(source, unit.Clauses)
	if err != nil {
		return err
	}
	var clauses []ast.Clause
	for _, r := range rules {
		nameOperation(r.clause)
		clauses = append(clauses, r.clause)
	}
	if err := lowerNames(clauses); err != nil { // as compile does
		return err
	}
	found := findKinds(clauses)
	for _, r := range rules {
		if err := checkRule(r.clause, found); err != nil {
			return fmt.Errorf("line %d: %w", strings.Count(source[:r.start], "\n")+1, err)
		}
	}
	policy, err := compile(source, "agent")
	if err != nil {
		return err
	}
	if err := checkUsed(policy.clauses); err != nil {
		return err
	}
	// Try it on each operation, as some problems only show when it runs.
	for _, op := range operations {
		c := newCall(op.Op)
		for range op.Args {
			c.args = append(c.args, "a/b")
		}
		ctx, cancel := context.WithTimeout(context.Background(), policyTimeout)
		_, _, err := evalDatalog(ctx, "allow", policy.info, 0, Facts{}, c)
		cancel()
		if err != nil {
			return fmt.Errorf("a request for %s: %w", op.Op, err)
		}
	}
	return nil
}

// checkUsed refuses a predicate that no decision needs, such as blok().
func checkUsed(clauses []ast.Clause) error {
	used := map[string]bool{"allow": true, "auto": true, "deny": true}
	for changed := true; changed; {
		changed = false
		for _, clause := range clauses {
			if !used[clause.Head.Predicate.Symbol] {
				continue
			}
			for _, premise := range clause.Premises {
				atom, ok := premise.(ast.Atom)
				if not, negated := premise.(ast.NegAtom); negated {
					atom, ok = not.Atom, true
				}
				if ok && !used[atom.Predicate.Symbol] {
					used[atom.Predicate.Symbol], changed = true, true
				}
			}
		}
	}
	decides := false
	for _, clause := range clauses {
		name := clause.Head.Predicate.Symbol
		decides = decides || name == "allow" || name == "auto" || name == "deny"
	}
	if !decides {
		return errors.New("the policy has no allow(), auto() or deny()")
	}
	for _, clause := range clauses {
		if name := clause.Head.Predicate.Symbol; !used[name] {
			return fmt.Errorf("%s is never used by allow(), auto() or deny()", name)
		}
	}
	return nil
}
