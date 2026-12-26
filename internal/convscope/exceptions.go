package convscope

import (
	"regexp"
	"slices"
	"strings"

	"codeberg.org/TauCeti/mangle-go/ast"
)

// Asking for less is never less permitted: a policy that allows a request allows each
// part of it. TestAskingForLess tries that with random policies.
//
// The rules alone do not give that. A request that leaves out its last arguments is for
// all of them: an AWS role without a resource reaches every resource. A rule such as
//
//	deny() :- request("aws", "s3", _, _, R), matches(R, ".*secret.*").
//
// does not match it, as there is no R, so the wide request would get what a narrow one
// does not. The same goes for an operation that can do what another one can.

// runCall runs a program on one call.
type runCall func(call) (allow, deny bool, err error)

// deniesPart reports whether a program denies a call or a part of it, whether or not it
// would allow it. So a deny also counts for what another policy allows.
func deniesPart(c call, clauses []ast.Clause, run runCall) (bool, error) {
	predicates := denials(clauses)
	for _, part := range append([]call{c}, c.parts()...) {
		if _, deny, err := run(part); err != nil || deny || dependsOnPart(clauses, part, predicates) {
			return true, err
		}
	}
	return false, nil
}

// denials returns the predicates that deny() depends on.
func denials(clauses []ast.Clause) map[ast.PredicateSym]bool {
	found := map[ast.PredicateSym]bool{{Symbol: "deny"}: true}
	for changed := true; changed; {
		changed = false
		for _, clause := range clauses {
			if !found[clause.Head.Predicate] {
				continue
			}
			for _, premise := range clause.Premises {
				var predicate ast.PredicateSym
				switch p := premise.(type) {
				case ast.Atom:
					predicate = p.Predicate
				case ast.NegAtom:
					predicate = p.Atom.Predicate
				default:
					continue
				}
				if !found[predicate] {
					found[predicate], changed = true, true
				}
			}
		}
	}
	return found
}

// dependsOnPart reports whether a rule for one of the predicates is about a part of what c
// asks for.
func dependsOnPart(clauses []ast.Clause, c call, predicates map[ast.PredicateSym]bool) bool {
	return slices.ContainsFunc(clauses, func(clause ast.Clause) bool {
		return predicates[clause.Head.Predicate] && slices.ContainsFunc(clause.Premises, func(premise ast.Term) bool {
			switch p := premise.(type) {
			case ast.Atom:
				return isPart(p, c) && !ruledOut(clause, p, c)
			case ast.NegAtom:
				return isPart(p.Atom, c)
			}
			return false
		})
	})
}

// permits decides a call with a program, which run runs on one call.
//
//   - It is allowed if a rule allows it, or allows a wider call.
//   - It is not if there is an exception for it, or for a part of it.
func permits(c call, clauses []ast.Clause, run runCall) (allow, deny bool, err error) {
	allow, deny, err = run(c)
	if err != nil || deny {
		return false, deny, err
	}
	for _, wide := range c.wider() {
		if allow {
			break
		}
		// The wider one has to be allowed with all its parts.
		if allow, _, err = permits(wide, clauses, run); err != nil {
			return false, false, err
		}
	}
	if !allow || partExcluded(clauses, c) {
		return false, false, nil
	}
	for _, part := range c.parts() {
		if _, deny, err := run(part); err != nil || deny || partExcluded(clauses, part) {
			return false, false, err
		}
	}
	return true, false, nil
}

// arg returns an argument, or "" if it is left out.
func (c call) arg(i int) string {
	if i < len(c.args) {
		return c.args[i]
	}
	return ""
}

func newCall(op string, args ...string) call { return call{op: op, args: trimmed(args), exact: op} }

// wider returns the calls of other operations, or in other words, that can do all that c
// can.
func (c call) wider() []call {
	switch c.op {
	case "ssh.sftp":
		return []call{newCall("ssh.exec", c.arg(0), c.arg(1))} // a shell
	case "secret.use":
		return []call{newCall("secret.raw", c.arg(0))}
	case "project.read":
		return []call{newCall("project.write", c.arg(0))}
	case "hcloud.read":
		return []call{newCall("hcloud.write", c.arg(0), "GET", c.arg(1))}
	case "storage.read":
		return []call{newCall("storage.write", c.arg(0), "GET", c.arg(1))}
	case "cloudflare":
		if c.arg(1) != "account" {
			return []call{newCall("cloudflare", c.arg(0), "account", c.arg(2), c.arg(3))}
		}
	}
	return nil
}

// parts returns the calls of other operations that c includes.
func (c call) parts() []call {
	switch c.op {
	case "ssh.exec":
		if c.arg(2) == "" {
			return []call{newCall("ssh.sftp", c.arg(0), c.arg(1))}
		}
	case "secret.raw":
		return []call{newCall("secret.use", c.arg(0))}
	case "project.write":
		return []call{newCall("project.read", c.arg(0))}
	case "hcloud.write", "storage.write":
		if method := c.arg(1); method == "" || method == "GET" {
			return []call{newCall(strings.TrimSuffix(c.op, "write")+"read", c.arg(0), c.arg(2))}
		}
	}
	return nil
}

// partExcluded reports whether a policy makes an exception for a part of what a call asks
// for. An exception is what deny(), a "!" or a count depends on.
//
// It looks at each condition alone, and only at those on arguments of the call. So it can
// also find an exception that does not apply. Then the agent has to ask for the parts that
// it needs.
func partExcluded(clauses []ast.Clause, c call) bool {
	// The predicates that can take a permission away, and what they are made of.
	excludes := map[ast.PredicateSym]bool{{Symbol: "deny"}: true}
	for _, clause := range clauses {
		if clause.Transform != nil { // one more fact can change a count to any side
			excludes[clause.Head.Predicate] = true
		}
		for _, premise := range clause.Premises {
			if not, ok := premise.(ast.NegAtom); ok {
				excludes[not.Atom.Predicate] = true
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, clause := range clauses {
			if !excludes[clause.Head.Predicate] {
				continue
			}
			for _, premise := range clause.Premises {
				if atom, ok := premise.(ast.Atom); ok && !excludes[atom.Predicate] {
					excludes[atom.Predicate], changed = true, true
				}
			}
		}
	}
	return dependsOnPart(clauses, c, excludes) || slices.ContainsFunc(clauses, func(clause ast.Clause) bool {
		return slices.ContainsFunc(clause.Premises, func(premise ast.Term) bool {
			not, ok := premise.(ast.NegAtom)
			return ok && isPart(not.Atom, c)
		})
	})
}

// ruledOut reports whether a condition of clause is false for all parts of c, when atom is
// about them. Parts only add arguments, so what c has is the same in each.
func ruledOut(clause ast.Clause, atom ast.Atom, c call) bool {
	if atom.Predicate.Symbol != "request" {
		return false
	}
	known := map[ast.Variable]string{}
	for i, value := range c.asked()[:min(len(c.args)+1, len(atom.Args))] {
		if v, ok := atom.Args[i].(ast.Variable); ok && v.Symbol != "_" && value != "" {
			known[v] = value
		}
	}
	value := func(term ast.BaseTerm) (string, bool) {
		if v, ok := term.(ast.Variable); ok {
			text, ok := known[v]
			return text, ok
		}
		return words(term)
	}
	matches := func(atom ast.Atom) (match, sure bool) {
		if atom.Predicate.Symbol != rawMatches {
			return false, false
		}
		text, ok1 := value(atom.Args[0])
		pattern, ok2 := words(atom.Args[1])
		if !ok1 || !ok2 {
			return false, false
		}
		re, err := regexp.Compile(pattern)
		return err == nil && re.MatchString(text), err == nil
	}
	return slices.ContainsFunc(clause.Premises, func(premise ast.Term) bool {
		switch p := premise.(type) {
		case ast.Eq:
			a, ok1 := value(p.Left)
			b, ok2 := value(p.Right)
			return ok1 && ok2 && a != b
		case ast.Ineq:
			a, ok1 := value(p.Left)
			b, ok2 := value(p.Right)
			return ok1 && ok2 && a == b
		case ast.Atom:
			match, sure := matches(p)
			return sure && !match
		case ast.NegAtom:
			match, sure := matches(p.Atom)
			return sure && match
		}
		return false
	})
}

// asked returns the arguments of a request for c. An empty one is for all values.
func (c call) asked() []string {
	asked := append([]string{c.op}, c.args...)
	if c.op == "cloudflare" && c.arg(1) == "account" {
		asked[2] = "" // every zone
	}
	return asked
}

// isPart reports whether atom can be about a part of what c asks for.
func isPart(atom ast.Atom, c call) bool {
	asked := c.asked()
	if atom.Predicate.Symbol == "operation" {
		return c.op == "read" && c.exact == "read" // a request to read everything
	}
	if atom.Predicate.Symbol != "request" {
		return false
	}
	missing := len(atom.Args) > len(asked)
	// The first arguments can be those of the request.
	for i, want := range asked[:min(len(asked), len(atom.Args))] {
		if want == "" { // every zone
			missing = true
			continue
		}
		if text, ok := words(atom.Args[i]); ok && text != want {
			return false
		}
	}
	return missing
}
