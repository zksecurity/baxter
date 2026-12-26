package convscope

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"

	"codeberg.org/TauCeti/mangle-go/ast"
	"codeberg.org/TauCeti/mangle-go/parse"

	"github.com/zksecurity/baxter/internal/aws"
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
	for _, r := range rules {
		if err := checkNames(r.clause); err != nil {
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

// checkNames refuses names in a rule that no request can have.
func checkNames(clause ast.Clause) error {
	nameOperation(clause)
	if err := checkOneRequest(clause); err != nil {
		return err
	}
	// What each variable of a request stands for: an argument, or "Op".
	names := map[string]string{}
	check := func(name, value string) error {
		switch name {
		case "Op":
			if _, ok := operationByName[value]; !ok {
				return fmt.Errorf("there is no operation %q", value)
			}
		case "Method":
			if upper := strings.ToUpper(value); upper != value {
				return fmt.Errorf("a method is in upper case: %q", upper)
			}
		case "Repository", "Project", "Zone", "Record":
			if lower := strings.ToLower(value); lower != value {
				return fmt.Errorf("names like this are in lower case: %q", lower)
			}
		}
		return nil
	}
	for _, premise := range clause.Premises {
		atom, ok := premise.(ast.Atom)
		if not, negated := premise.(ast.NegAtom); negated {
			atom, ok = not.Atom, true
		}
		if ok && atom.Predicate.Symbol == "operation" && len(atom.Args) == 1 {
			if name, constant := words(atom.Args[0]); constant && !slices.Contains(readOperations, name) && operationByName[name].Op == "" {
				return fmt.Errorf("there is no operation %q", name)
			}
		}
		if !ok || atom.Predicate.Symbol != "request" || len(atom.Args) == 0 {
			continue
		}
		op, named := words(atom.Args[0])
		args := []string{"Op"}
		if named {
			if err := check("Op", op); err != nil {
				return err
			}
			known := operationByName[op].Args
			if n := len(atom.Args) - 1; n > len(known) {
				plural := "s"
				if len(known) == 1 {
					plural = ""
				}
				return fmt.Errorf("%s takes %d argument%s, not %d", op, len(known), plural, n)
			}
			args = append(args, known...)
			if op == "aws" && len(atom.Args) > 2 {
				service, ok1 := words(atom.Args[1])
				action, ok2 := words(atom.Args[2])
				if ok1 && ok2 && !aws.IsPermission("aws:"+service+":"+action) {
					return fmt.Errorf("there is no AWS action %s:%s", service, action)
				}
			}
		} else {
			args = append(args, "Maybe")
		}
		for i, name := range args[:min(len(args), len(atom.Args))] {
			if v, ok := atom.Args[i].(ast.Variable); ok {
				if v.Symbol != "_" {
					names[v.Symbol] = name
				}
			} else if value, ok := words(atom.Args[i]); ok && name == "Method" { // compile lowers the others
				if err := check(name, value); err != nil {
					return err
				}
			}
		}
	}
	compare := func(a, b ast.BaseTerm) error {
		for _, side := range [][2]ast.BaseTerm{{a, b}, {b, a}} {
			v, ok := side[0].(ast.Variable)
			value, constant := words(side[1])
			if ok && constant {
				if err := check(names[v.Symbol], value); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, premise := range clause.Premises {
		var err error
		switch p := premise.(type) {
		case ast.Eq:
			err = compare(p.Left, p.Right)
		case ast.Ineq:
			err = compare(p.Left, p.Right)
		case ast.Atom:
			err = checkPattern(p, names)
		case ast.NegAtom:
			err = checkPattern(p.Atom, names)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// checkOneRequest refuses a rule about two different requests, as there is only one.
func checkOneRequest(clause ast.Clause) error {
	var seen [5]string
	for _, premise := range clause.Premises {
		atom, ok := premise.(ast.Atom)
		if !ok || atom.Predicate.Symbol != "request" || len(atom.Args) > len(seen) {
			continue
		}
		for i, arg := range atom.Args {
			value, ok := words(arg)
			if ok && seen[i] != "" && !strings.EqualFold(seen[i], value) {
				return fmt.Errorf("a request cannot be for both %q and %q: write two rules", seen[i], value)
			}
			if ok {
				seen[i] = value
			}
		}
	}
	return nil
}

// needsCase reports whether a part of a pattern only matches letters of one case.
func needsCase(re *syntax.Regexp, is func(rune) bool, from, to rune) bool {
	switch re.Op {
	case syntax.OpLiteral:
		return re.Flags&syntax.FoldCase == 0 && slices.ContainsFunc(re.Rune, is)
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i] < from || re.Rune[i+1] > to {
				return false
			}
		}
		return len(re.Rune) > 0
	}
	return slices.ContainsFunc(re.Sub, func(sub *syntax.Regexp) bool { return needsCase(sub, is, from, to) })
}

func checkPattern(atom ast.Atom, names map[string]string) error {
	if atom.Predicate.Symbol != "matches" || len(atom.Args) != 2 {
		return nil
	}
	v, _ := atom.Args[0].(ast.Variable)
	pattern, _ := words(atom.Args[1])
	switch names[v.Symbol] {
	case "Repository", "Project", "Zone", "Record":
		if re, err := syntax.Parse(pattern, syntax.Perl); err == nil && needsCase(re, unicode.IsUpper, 'A', 'Z') {
			return fmt.Errorf("names like this are in lower case, so %q matches none", pattern)
		}
	case "Maybe": // a repository in some requests, see isMaybe
		if re, err := syntax.Parse(pattern, syntax.Perl); err == nil && strings.Contains(pattern, "/") && needsCase(re, unicode.IsUpper, 'A', 'Z') {
			return fmt.Errorf("names like this are in lower case, so %q matches none", pattern)
		}
	case "Method":
		if re, err := syntax.Parse(pattern, syntax.Perl); err == nil && needsCase(re, unicode.IsLower, 'a', 'z') {
			return fmt.Errorf("a method is in upper case, so %q matches none", pattern)
		}
	case "Op":
		re, err := regexp.Compile(`\A(?:` + pattern + `)\z`)
		if err != nil {
			return err
		}
		for _, op := range operations {
			if re.MatchString(op.Op) {
				return nil
			}
		}
		return fmt.Errorf("no operation matches %q", pattern)
	}
	return nil
}
