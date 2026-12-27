package convscope

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"codeberg.org/TauCeti/mangle-go/ast"
	"github.com/zksecurity/baxter/internal/gitgw/gitpolicy"
)

// place is an argument of a predicate.
type place struct {
	predicate ast.PredicateSym
	index     int
}

// kinds are what a value can stand for: the name of an argument of an operation, such as
// Branch, or one of these.
type kinds map[string]bool

const (
	kindOp     = "Op"     // the operation of a request
	kindReadOp = "ReadOp" // the argument of operation(Name)
	// kindFirst is the first argument of a request, if the rule does not name the operation:
	// a repository, but also a host, a secret or an HTTP method.
	kindFirst = "First"
)

// lowerCase are the names that Baxter has in lower case.
var lowerCase = kinds{"Repository": true, "Project": true, "Zone": true, "Record": true, "Host": true, "Account": true,
	"Secret": true, "Scope": true, "Service": true, "AWSService": true, "Region": true}

// has reports whether one of k is in other.
func (k kinds) has(other kinds) bool {
	for kind := range k {
		if other[kind] {
			return true
		}
	}
	return false
}

// kindOf returns what an argument of a predicate of Baxter stands for.
func kindOf(atom ast.Atom, i int) string {
	if !isGiven(atom) {
		return ""
	}
	switch atom.Predicate.Symbol {
	case "operation":
		return kindReadOp
	case "workspace", "created":
		if i == 0 {
			return "Repository"
		}
	case "request":
		if i == 0 {
			return kindOp
		}
		op, named := words(atom.Args[0])
		if !named && i == 1 {
			return kindFirst
		}
		if args := operationByName[op].Args; i <= len(args) {
			return args[i-1]
		}
	}
	return ""
}

// findKinds follows names through the predicates of the policy itself.
func findKinds(clauses []ast.Clause) map[place]kinds {
	found := map[place]kinds{}
	for changed := true; changed; {
		changed = false
		for _, clause := range clauses {
			vars := kindsOfVariables(clause, found)
			for _, atom := range atomsOf(clause) {
				if isGiven(atom) {
					continue
				}
				for i, arg := range atom.Args {
					v, _ := arg.(ast.Variable)
					for kind := range vars[v] {
						at := place{atom.Predicate, i}
						if found[at] == nil {
							found[at] = kinds{}
						}
						if !found[at][kind] {
							found[at][kind], changed = true, true
						}
					}
				}
			}
		}
	}
	return found
}

// kindsOfVariables returns what each variable of a clause stands for.
func kindsOfVariables(clause ast.Clause, found map[place]kinds) map[ast.Variable]kinds {
	vars := map[ast.Variable]kinds{}
	add := func(v ast.Variable, kind string) bool {
		if v.Symbol == "_" || kind == "" || vars[v][kind] {
			return false
		}
		if vars[v] == nil {
			vars[v] = kinds{}
		}
		vars[v][kind] = true
		return true
	}
	for _, atom := range atomsOf(clause) {
		for i, arg := range atom.Args {
			if v, ok := arg.(ast.Variable); ok {
				add(v, kindOf(atom, i))
				for kind := range found[place{atom.Predicate, i}] {
					add(v, kind)
				}
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, premise := range clause.Premises {
			eq, ok := premise.(ast.Eq)
			a, ok1 := eq.Left.(ast.Variable)
			b, ok2 := eq.Right.(ast.Variable)
			if !ok || !ok1 || !ok2 {
				continue
			}
			for kind := range vars[a] {
				changed = add(b, kind) || changed
			}
			for kind := range vars[b] {
				changed = add(a, kind) || changed
			}
		}
	}
	return vars
}

// lowerNames writes the names that Baxter has in lower case that way, wherever a rule compares
// them. Otherwise a deny() for Acme/Widgets would never match.
func lowerNames(clauses []ast.Clause) error {
	found := findKinds(clauses)
	for at, k := range found {
		for kind := range k {
			if k.has(lowerCase) && !lowerCase[kind] && kind != kindFirst || k["GitRepository"] && kind != "GitRepository" && kind != kindFirst {
				return fmt.Errorf("argument %d of %s is for names in lower case, such as repositories, and for others: use two predicates", at.index+1, at.predicate.Symbol)
			}
		}
	}
	for _, clause := range clauses {
		for _, atom := range atomsOf(clause) {
			for i, arg := range atom.Args {
				k := kinds{kindOf(atom, i): true}
				if !isGiven(atom) {
					k = found[place{atom.Predicate, i}]
				}
				atom.Args[i] = lowered(arg, k)
			}
		}
		vars := kindsOfVariables(clause, found)
		compared := func(a, b ast.BaseTerm) (ast.BaseTerm, ast.BaseTerm) {
			v, _ := a.(ast.Variable)
			w, _ := b.(ast.Variable)
			return lowered(a, vars[w]), lowered(b, vars[v])
		}
		for i, premise := range clause.Premises {
			switch p := premise.(type) {
			case ast.Atom:
				atom, err := anyCase(p, vars)
				if err != nil {
					return err
				}
				clause.Premises[i] = atom
			case ast.NegAtom:
				atom, err := anyCase(p.Atom, vars)
				if err != nil {
					return err
				}
				p.Atom = atom
				clause.Premises[i] = p
			case ast.Eq:
				p.Left, p.Right = compared(p.Left, p.Right)
				clause.Premises[i] = p
			case ast.Ineq:
				p.Left, p.Right = compared(p.Left, p.Right)
				clause.Premises[i] = p
			}
		}
	}
	return nil
}

// anyCase lets a pattern for a name in lower case have any. A value that can also be an HTTP
// method, which has upper case, must not match only because of that.
func anyCase(atom ast.Atom, vars map[ast.Variable]kinds) (ast.Atom, error) {
	if atom.Predicate.Symbol != rawMatches {
		return atom, nil
	}
	v, _ := atom.Args[0].(ast.Variable)
	if !ignoresCase(vars[v]) {
		return atom, nil
	}
	pattern, _ := words(atom.Args[1])
	loose := `\A(?is:` + strings.TrimPrefix(pattern, anchored)
	if vars[v][kindFirst] {
		exact, err1 := regexp.Compile(pattern)
		any, err2 := regexp.Compile(loose)
		if err := errors.Join(err1, err2); err != nil {
			return atom, err
		}
		for _, method := range methods {
			if any.MatchString(method) && !exact.MatchString(method) {
				return atom, fmt.Errorf("%s can be a name or an HTTP method such as %s: name the operation, or write methods in upper case", v.Symbol, method)
			}
		}
		// An unnamed operation can also refer to a case-sensitive Git path.
		// Match the canonical spelling exactly unless the rule opts in to (?i).
		return atom, nil
	}
	return ast.NewAtom(rawMatches, atom.Args[0], ast.String(loose)), nil
}

// ignoresCase reports whether a pattern for one of k can have any case.
func ignoresCase(k kinds) bool { return k.has(lowerCase) || k[kindFirst] }

var methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

// lowered writes a constant that is one of k in lower case, if Baxter has it that way.
func lowered(term ast.BaseTerm, k kinds) ast.BaseTerm {
	c, ok := term.(ast.Constant)
	if !ok || c.Type != ast.StringType {
		return term
	}
	if k[kindFirst] && (slices.Contains(methods, c.Symbol) || strings.HasPrefix(c.Symbol, "bxref:")) {
		return term
	}
	if k["GitRepository"] || k[kindFirst] && strings.Count(c.Symbol, "/") >= 2 {
		return ast.String(gitpolicy.Canonical(c.Symbol))
	}
	if k.has(lowerCase) || k[kindFirst] {
		return ast.String(strings.ToLower(c.Symbol))
	}
	return term
}

// atomsOf returns the head and the premises. They share their arguments with clause.
func atomsOf(clause ast.Clause) []ast.Atom {
	atoms := []ast.Atom{clause.Head}
	for _, premise := range clause.Premises {
		switch p := premise.(type) {
		case ast.Atom:
			atoms = append(atoms, p)
		case ast.NegAtom:
			atoms = append(atoms, p.Atom)
		}
	}
	return slices.DeleteFunc(atoms, func(a ast.Atom) bool {
		return strings.HasPrefix(a.Predicate.Symbol, ":") || a.Predicate.Symbol == "matches"
	})
}

func isGiven(atom ast.Atom) bool {
	decls, err := inputs()
	if err != nil {
		return true
	}
	_, given := decls[atom.Predicate]
	return given
}
