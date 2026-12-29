package convscope

import (
	"context"
	"errors"
	"fmt"
	"regexp/syntax"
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

// Decision is what Policies say about a request. The zero value refuses.
type Decision struct {
	RefusedField string
	Allow        bool
	Deny         bool   // also what a person approved
	By           string // the policy that decided: "client" or "manual"
	// Auto asks the policy agent. Approval permits an owner-approved policy.
	Auto, Approval bool
	Error          string
}

// Decide combines the policies. One that allows is enough, and one that denies a part of
// the request is enough to refuse, whatever another one allows. Access is only given: what
// no rule covers is refused, and also nobody can approve it. A policy with an error refuses
// everything, as it may have a deny that cannot be read.
func (p Policies) Decide(ctx context.Context, facts Facts, req requestinfo.RequestInfo) Decision {
	var d Decision
	if p.Client != "" {
		run := Evaluate(ctx, p.Client, facts, req)
		d.RefusedField = run.RefusedField
		if run.Error != "" || run.DeniesSome {
			return Decision{Deny: true, By: "client", Error: run.Error, RefusedField: run.RefusedField}
		}
		if run.Allow {
			d.Allow, d.By = true, "client"
		} else {
			for _, rule := range []struct {
				name string
				yes  *bool
			}{{"auto", &d.Auto}, {"approval", &d.Approval}} {
				if !defines(p.Client, rule.name) {
					continue
				}
				r := evaluate(ctx, ast.NewAtom(rule.name), p.Client, facts, req)
				if r.Error != "" {
					return Decision{Deny: true, By: "client", Error: r.Error}
				}
				if r.Allow {
					*rule.yes, d.By = true, "client"
				}
			}
		}
	}
	if p.Manual != "" {
		run := Evaluate(ctx, p.Manual, facts, req)
		if run.Error != "" || run.DeniesSome {
			return Decision{Deny: true, By: "manual", Error: run.Error, RefusedField: run.RefusedField}
		}
		if p.Client == "" || d.Approval {
			d.RefusedField = run.RefusedField
		}
		if run.Allow && (p.Client == "" || d.Approval) {
			return Decision{Allow: true, By: "manual"}
		}
	}
	return d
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
		if policy.by == "manual" {
			if err := onlyDecisions(policy.source); err != nil {
				return fmt.Errorf("manual policy: %w", err)
			}
		}
	}
	return nil
}

// NeedsModel reports whether a policy has a rule that a model has to decide.
func NeedsModel(source string) bool { return defines(source, "auto") }

// UsesPublicRepo includes indirect and negated uses, but ignores examples in
// comments and string literals. An unreadable policy must never skip a check.
func UsesPublicRepo(source string) bool {
	if !strings.Contains(source, "public_repo") {
		return false
	}
	unit, err := parse.Unit(strings.NewReader(source))
	return err != nil || usedPredicates(unit.Clauses)["public_repo"]
}

// AllowsApproval reports whether any requests may go to the owner.
func AllowsApproval(source string) bool { return defines(source, "approval") }

// onlyDecisions refuses a policy that chooses how to decide. Only the configuration can do that.
func onlyDecisions(source string) error {
	for _, name := range []string{"auto", "approval"} {
		if defines(source, name) {
			return fmt.Errorf("only the configuration can have %s()", name)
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
	return checkProgram(source, false)
}

func checkProgram(source string, placeholder bool) error {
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
	for i, r := range rules {
		if placeholder && i == 0 {
			continue
		}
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
		_, _, err := evalDatalog(ctx, allowed, policy.info, Facts{}, c)
		cancel()
		if err != nil {
			return fmt.Errorf("a request for %s: %w", op.Op, err)
		}
	}
	return nil
}

func usedPredicates(clauses []ast.Clause) map[string]bool {
	used := map[string]bool{"allow": true, "auto": true, "approval": true, "deny": true}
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
	return used
}

// checkUsed refuses a predicate that no decision needs, such as blok().
func checkUsed(clauses []ast.Clause) error {
	used := usedPredicates(clauses)
	decides := false
	for _, clause := range clauses {
		name := clause.Head.Predicate.Symbol
		decides = decides || name == "allow" || name == "auto" || name == "approval" || name == "deny"
	}
	if !decides {
		return errors.New("the policy has no allow(), auto(), approval() or deny()")
	}
	for _, clause := range clauses {
		if name := clause.Head.Predicate.Symbol; !used[name] {
			return fmt.Errorf("%s is never used by allow(), auto(), approval() or deny()", name)
		}
	}
	return nil
}

// contradiction returns an error if the policy denies what one of its own rules allows, such
// as with a deny() for all but some commands. deny() would win, and the permission
// agent would not hear of that request again. A deny() for a part of what a rule allows is fine.
func contradiction(ctx context.Context, source string, facts Facts) error {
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
			if !ok || atom.Predicate.Symbol != "request" || len(atom.Args) == 0 {
				continue
			}
			denied, passed := 0, 0
			for _, c := range examples(clause, atom) {
				run, cancel := context.WithTimeout(ctx, policyTimeout)
				allow, deny, err := evalDatalog(run, allowed, policy.info, facts, c)
				cancel()
				switch {
				case err != nil || !allow && len(c.args)+1 == len(atom.Args):
					// The rule has another condition.
				case deny:
					denied++
				default:
					passed++
				}
			}
			if denied > 0 && passed == 0 {
				return fmt.Errorf("a deny() rule also matches %s, which another rule allows. A deny() that leaves out the last arguments is about all of them. Remove it, or make it name exactly what the user forbids", atom)
			}
		}
	}
	return nil
}

// examples returns requests that a rule with this atom is about. They end before the first
// argument that can be anything, as a deny() for some of its values is no contradiction.
func examples(clause ast.Clause, atom ast.Atom) []call {
	is, _, err := settle(clause)
	if err != nil {
		return nil
	}
	calls := make([]call, exampleTexts)
	for i, term := range atom.Args {
		texts := make([]string, exampleTexts)
		if text, ok := words(is.of(term)); ok {
			for j := range texts {
				texts[j] = text
			}
		} else if pattern, ok := patternOf(clause, term); ok {
			for j := range texts {
				texts[j] = exampleOf(pattern, j)
			}
		} else if i == 0 {
			return nil
		} else {
			break
		}
		for j, text := range texts {
			if i == 0 {
				calls[j] = newCall(text)
			} else {
				calls[j].args = append(calls[j].args, text)
			}
		}
	}
	return calls
}

// Refs returns names of branches and tags that the rules of policies are about, and one that they
// are likely not about. So if no push of these is allowed, there is no use in starting one.
func Refs(agent string, policies ...string) []string {
	refs := []string{"agent/" + agent + "/x", "x"}
	for _, source := range policies {
		policy, err := compile(source, agent)
		if err != nil {
			continue
		}
		for _, clause := range policy.clauses {
			for _, premise := range clause.Premises {
				atom, ok := premise.(ast.Atom)
				if !ok || atom.Predicate.Symbol != "request" || len(atom.Args) < 3 {
					continue
				}
				if text, ok := words(atom.Args[2]); ok {
					refs = append(refs, text)
				} else if pattern, ok := patternOf(clause, atom.Args[2]); ok {
					refs = append(refs, exampleOf(pattern, 1))
				}
			}
		}
	}
	slices.Sort(refs)
	return slices.Compact(refs)
}

// patternOf returns the first pattern that a rule compares a variable with.
func patternOf(clause ast.Clause, term ast.BaseTerm) (*syntax.Regexp, bool) {
	v, ok := term.(ast.Variable)
	if !ok || v.Symbol == "_" {
		return nil, false
	}
	for _, premise := range clause.Premises {
		atom, ok := premise.(ast.Atom)
		if !ok || atom.Predicate.Symbol != rawMatches || !atom.Args[0].Equals(v) {
			continue
		}
		if pattern, ok := words(atom.Args[1]); ok {
			re, err := syntax.Parse(pattern, syntax.Perl)
			return re, err == nil
		}
	}
	return nil, false
}

// exampleTexts is the number of texts that are tried for a pattern.
const exampleTexts = 3

// exampleOf returns a text that a pattern matches, a different one for each n if it can. For
// a pattern with a condition such as \b, the text may not match.
func exampleOf(re *syntax.Regexp, n int) string {
	repeat := func(count int) string { return strings.Repeat(exampleOf(re.Sub[0], n), count) }
	switch re.Op {
	case syntax.OpLiteral:
		return string(re.Rune)
	case syntax.OpCharClass:
		// Not the first of all, which can be a control character.
		for _, r := range []rune{'a', '7', 'k', 'Z', '-'}[n:] {
			for i := 0; i+1 < len(re.Rune); i += 2 {
				if re.Rune[i] <= r && r <= re.Rune[i+1] {
					return string(r)
				}
			}
		}
		if len(re.Rune) > 0 {
			return string(re.Rune[0])
		}
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return []string{"x", "7", "k"}[n]
	case syntax.OpCapture:
		return exampleOf(re.Sub[0], n)
	case syntax.OpStar, syntax.OpQuest:
		return repeat(min(n, 1))
	case syntax.OpPlus:
		return repeat(1 + n)
	case syntax.OpRepeat:
		return repeat(re.Min)
	case syntax.OpAlternate:
		return exampleOf(re.Sub[n%len(re.Sub)], n)
	case syntax.OpConcat:
		var text strings.Builder
		for _, sub := range re.Sub {
			text.WriteString(exampleOf(sub, n))
		}
		return text.String()
	}
	return ""
}

// Denies reports whether a policy has a deny().
func Denies(source string) bool { return defines(source, "deny") }
