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
	"Secret": true, "Scope": true, "Service": true, "Region": true}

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
	case "used":
		switch i {
		case 0:
			return kindOp
		case 1:
			return kindFirst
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
			if k.has(lowerCase) && !lowerCase[kind] && kind != kindFirst {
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
				clause.Premises[i] = anyCase(p, vars)
			case ast.NegAtom:
				p.Atom = anyCase(p.Atom, vars)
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

// anyCase lets a pattern for a name in lower case have any.
func anyCase(atom ast.Atom, vars map[ast.Variable]kinds) ast.Atom {
	if atom.Predicate.Symbol != rawMatches {
		return atom
	}
	v, _ := atom.Args[0].(ast.Variable)
	if !ignoresCase(vars[v]) {
		return atom
	}
	pattern, _ := words(atom.Args[1])
	return ast.NewAtom(rawMatches, atom.Args[0], ast.String(`\A(?is:`+strings.TrimPrefix(pattern, anchored)))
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
	first := k[kindFirst] && !slices.Contains(methods, c.Symbol) && !strings.HasPrefix(c.Symbol, "bxref:")
	if k.has(lowerCase) || first {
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
