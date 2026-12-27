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
	// Client is from the configuration, for all agents of one client.
	Client string
	// Manual is what the agent asked for and a person approved.
	Manual string
}

// Decision is what Policies say about a request.
// The zero value refuses, unless a person approves it.
type Decision struct {
	Allow bool
	// Auto lets the permission agent decide from the conversation.
	Auto bool
	// Decide lets a model judge this one request from the intent, without a policy.
	Decide bool
	Deny   bool   // also what a person approved
	By     string // the policy that decided: "client" or "manual"
	Error  string
}

// Decide combines the policies. One that allows is enough, and one that denies a part of
// the request is enough to refuse, whatever another one allows. Access is only given: what
// no rule covers is refused, a model judges only what decide() of the configuration gives it,
// and the permission agent decides only what auto() of the
// configuration gives it. A policy with an error refuses everything, as it may have a deny
// that cannot be read.
func (p Policies) Decide(ctx context.Context, facts Facts, req requestinfo.RequestInfo) Decision {
	var decided Decision
	for _, policy := range []struct{ by, source string }{{"client", p.Client}, {"manual", p.Manual}} {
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
		if !decided.Allow && policy.by != "manual" {
			// Both can be true. Then the permission agent goes first.
			for _, rule := range []struct {
				name string
				is   *bool
			}{{"auto", &decided.Auto}, {"decide", &decided.Decide}} {
				run := evaluate(ctx, rule.name, policy.source, 0, facts, req)
				if run.Error != "" {
					return Decision{Deny: true, By: policy.by, Error: run.Error}
				}
				if run.Allow {
					*rule.is, decided.By = true, policy.by
				}
			}
		}
	}
	return decided
}

// Check returns the first problem of the policies, for when Baxter starts, loads a new
// configuration, or gets a manual policy. It must not go on with a policy that fails.
func (p Policies) Check() error {
	for _, policy := range []struct{ by, source string }{{"client", p.Client}, {"manual", p.Manual}} {
		if policy.source == "" {
			continue
		}
		if err := Check(policy.source); err != nil {
			return fmt.Errorf("%s policy: %w", policy.by, err)
		}
		for _, name := range []string{"auto", "decide"} {
			if policy.by == "manual" && defines(policy.source, name) {
				return fmt.Errorf("manual policy: only the configuration can have %s()", name)
			}
		}
	}
	return nil
}

// NeedsModel returns the first kind of rule in a policy that a model has to decide, such as
// "decide()", or "" if there is none.
func NeedsModel(source string) string {
	for _, name := range []string{"auto", "decide"} {
		if defines(source, name) {
			return name + "()"
		}
	}
	return ""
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
	if len(source) > MaxPolicyBytes {
		return fmt.Errorf("the policy is longer than %d bytes", MaxPolicyBytes)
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
	tried := operations
	for _, clause := range policy.clauses {
		for _, atom := range atomsOf(clause) {
			if atom.Predicate.Symbol == namedRequest {
				op, _ := words(atom.Args[0])
				tried = append(slices.Clip(tried), operationByName[op])
			}
		}
	}
	for _, op := range tried {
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
	used := map[string]bool{"allow": true, "auto": true, "decide": true, "deny": true}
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
		decides = decides || name == "allow" || name == "auto" || name == "decide" || name == "deny"
	}
	if !decides {
		return errors.New("the policy has no allow(), auto(), decide() or deny()")
	}
	for _, clause := range clauses {
		if name := clause.Head.Predicate.Symbol; !used[name] {
			return fmt.Errorf("%s is never used by allow(), auto(), decide() or deny()", name)
		}
	}
	return nil
}

// contradiction returns an error if the policy denies a request that one of its rules allows by
// name, such as with a deny() for all but some commands. deny() would win, and the permission
// agent would not hear of that request again.
func contradiction(ctx context.Context, source string, turns int, facts Facts) error {
	policy, err := compile(source, facts.Agent)
	if err != nil {
		return nil // running it tells
	}
	for _, clause := range policy.clauses {
		if clause.Head.Predicate.Symbol != "allow" {
			continue
		}
		for _, premise := range clause.Premises {
			atom, ok := premise.(ast.Atom)
			if !ok || atom.Predicate.Symbol != "request" && atom.Predicate.Symbol != namedRequest || len(atom.Args) == 0 {
				continue
			}
			var args []string
			for _, term := range atom.Args {
				if c, ok := term.(ast.Constant); ok && c.Type == ast.StringType {
					if text, err := c.StringValue(); err == nil {
						args = append(args, text)
					}
				}
			}
			if len(args) != len(atom.Args) || ctx.Err() != nil {
				continue
			}
			c := newCall(args[0])
			c.args = args[1:]
			c = c.raw()
			run, cancel := context.WithTimeout(ctx, policyTimeout)
			_, deny, err := evalDatalog(run, "allow", policy.info, turns, facts, c)
			cancel()
			if err == nil && deny {
				return fmt.Errorf("a deny() rule also matches %s, which another rule allows. Remove that deny(), or make it name exactly what the parent forbids", atom)
			}
		}
	}
	return nil
}

// Denies reports whether a policy has a deny().
func Denies(source string) bool { return defines(source, "deny") }
