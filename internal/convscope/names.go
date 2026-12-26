package convscope

import (
	"fmt"
	"slices"
	"strings"

	"codeberg.org/TauCeti/mangle-go/ast"
)

// place is an argument of a predicate.
type place struct {
	predicate ast.PredicateSym
	index     int
}

// lowerNames writes names of repositories, projects and zones in lower case where a rule
// compares them, also through predicates of the policy itself. Baxter has them that way, so
// that a deny() for Acme/Widgets would never match. See lowered for the facts of Baxter.
func lowerNames(clauses []ast.Clause) error {
	// Where such names are, and where others are, such as branches.
	names, others, maybe := map[place]bool{}, map[place]bool{}, map[place]bool{}
	for changed := true; changed; {
		changed = false
		for _, clause := range clauses {
			for _, kind := range []struct {
				found  map[place]bool
				ofFact func(ast.Atom, int) bool
			}{{names, isName}, {others, isOther}, {maybe, isMaybe}} {
				vars := map[ast.Variable]bool{}
				for _, atom := range atomsOf(clause) {
					for i, arg := range atom.Args {
						if v, ok := arg.(ast.Variable); ok && v.Symbol != "_" && (kind.ofFact(atom, i) || kind.found[place{atom.Predicate, i}]) {
							vars[v] = true
						}
					}
				}
				for _, atom := range atomsOf(clause) {
					if isGiven(atom) {
						continue
					}
					for i, arg := range atom.Args {
						at := place{atom.Predicate, i}
						if v, ok := arg.(ast.Variable); ok && vars[v] && !kind.found[at] {
							kind.found[at], changed = true, true
						}
					}
				}
			}
		}
	}
	for at := range names {
		if others[at] {
			return fmt.Errorf("argument %d of %s is for names in lower case, such as repositories, and for others: use two predicates", at.index+1, at.predicate.Symbol)
		}
	}
	for _, clause := range clauses {
		vars, maybeVars := map[ast.Variable]bool{}, map[ast.Variable]bool{}
		for _, atom := range atomsOf(clause) {
			for i, arg := range atom.Args {
				at := place{atom.Predicate, i}
				v, isVar := arg.(ast.Variable)
				switch {
				case isName(atom, i) || names[at]:
					if isVar {
						vars[v] = true
					} else if !isGiven(atom) {
						atom.Args[i] = lower(arg)
					}
				case isMaybe(atom, i) || maybe[at]:
					if isVar {
						maybeVars[v] = true
					} else {
						atom.Args[i] = lowerRepository(arg)
					}
				}
			}
		}
		is := func(term ast.BaseTerm) bool { v, ok := term.(ast.Variable); return ok && vars[v] }
		mayBe := func(a, b ast.BaseTerm) bool {
			v, ok1 := a.(ast.Variable)
			w, ok2 := b.(ast.Variable)
			return ok1 && maybeVars[v] || ok2 && maybeVars[w]
		}
		for i, premise := range clause.Premises {
			switch p := premise.(type) {
			case ast.Eq:
				if is(p.Left) || is(p.Right) {
					clause.Premises[i] = ast.Eq{Left: lower(p.Left), Right: lower(p.Right)}
				} else if mayBe(p.Left, p.Right) {
					clause.Premises[i] = ast.Eq{Left: lowerRepository(p.Left), Right: lowerRepository(p.Right)}
				}
			case ast.Ineq:
				if is(p.Left) || is(p.Right) {
					clause.Premises[i] = ast.Ineq{Left: lower(p.Left), Right: lower(p.Right)}
				} else if mayBe(p.Left, p.Right) {
					clause.Premises[i] = ast.Ineq{Left: lowerRepository(p.Left), Right: lowerRepository(p.Right)}
				}
			}
		}
	}
	return nil
}

// lowerRepository is for an argument that is a repository in some requests, and in others a
// host, a method or a secret, which keep their case. Only a repository has a slash.
func lowerRepository(term ast.BaseTerm) ast.BaseTerm {
	if text, _ := words(term); strings.Contains(text, "/") {
		return lower(term)
	}
	return term
}

func lower(term ast.BaseTerm) ast.BaseTerm {
	if c, ok := term.(ast.Constant); ok && c.Type == ast.StringType {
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
	return slices.DeleteFunc(atoms, func(a ast.Atom) bool { return strings.HasPrefix(a.Predicate.Symbol, ":") })
}

func isGiven(atom ast.Atom) bool {
	decls, err := inputs()
	if err != nil {
		return true
	}
	_, given := decls[atom.Predicate]
	return given
}

// isName reports whether an argument of a fact of Baxter is a name in lower case.
func isName(atom ast.Atom, i int) bool {
	switch atom.Predicate.Symbol {
	case "workspace", "created":
		return isGiven(atom) && i == 0
	case "used":
		return isGiven(atom) && i == 1
	case "request":
		name, ok := argumentOf(atom, i)
		return ok && lowerCase[name]
	}
	return false
}

// isOther reports whether an argument of a request is a name that keeps its case.
func isOther(atom ast.Atom, i int) bool {
	name, ok := argumentOf(atom, i)
	return ok && !lowerCase[name]
}

var lowerCase = map[string]bool{"Repository": true, "Project": true, "Zone": true, "Record": true}

// isMaybe reports whether an argument is a repository in some requests: the first one, if
// the rule does not name the operation.
func isMaybe(atom ast.Atom, i int) bool {
	if atom.Predicate.Symbol != "request" || i != 1 {
		return false
	}
	_, named := words(atom.Args[0])
	return !named
}

// argumentOf returns what an argument of a request is, if the rule names the operation.
func argumentOf(atom ast.Atom, i int) (string, bool) {
	if atom.Predicate.Symbol != "request" || i == 0 {
		return "", false
	}
	op, _ := words(atom.Args[0])
	args := operationByName[op].Args
	if i > len(args) {
		return "", false
	}
	return args[i-1], true
}
