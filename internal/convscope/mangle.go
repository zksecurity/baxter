package convscope

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"codeberg.org/TauCeti/mangle-go/analysis"
	"codeberg.org/TauCeti/mangle-go/ast"
	"codeberg.org/TauCeti/mangle-go/engine"
	"codeberg.org/TauCeti/mangle-go/factstore"
	"codeberg.org/TauCeti/mangle-go/parse"
	"codeberg.org/TauCeti/mangle-go/symbols"

	"github.com/zksecurity/baxter/internal/decider"
)

// Datalog policies run on Mangle, https://codeberg.org/TauCeti/mangle-go. The
// request is allowed if the program derives allow() and not deny().

// maxFacts limits what a program can derive.
const maxFacts = 10000

func init() {
	// Mangle v0.7.0 forgot the type of this one, so the check refuses every use.
	symbols.BuiltinRelations[symbols.StringMatches] = symbols.NewRelType(ast.StringBound, ast.StringBound)
}

// inputs declares what Baxter gives to a policy.
var inputs = sync.OnceValues(func() (map[ast.PredicateSym]ast.Decl, error) {
	unit, err := parse.Unit(strings.NewReader(`
		Decl request(Op) bound [/string].
		Decl request(Op, A) bound [/string, /string].
		Decl request(Op, A, B) bound [/string, /string, /string].
		Decl request(Op, A, B, C) bound [/string, /string, /string, /string].
		Decl request(Op, A, B, C, D) bound [/string, /string, /string, /string, /string].
		Decl operation(Name) bound [/string].
		Decl workspace(Repo) bound [/string].
		Decl created(Repo, Number, Base) bound [/string, /string, /string].
		Decl used(Op, A, B, Turn, Id) bound [/string, /string, /string, /number, /number].
		Decl turns(N) bound [/number].
	`))
	if err != nil {
		return nil, err
	}
	decls := map[ast.PredicateSym]ast.Decl{}
	for _, d := range unit.Decls {
		if len(d.Bounds) > 0 { // the parser adds one for the package
			decls[d.DeclaredAtom.Predicate] = d
		}
	}
	return decls, nil
})

// program is a policy that was read and checked, ready to run.
type program struct {
	clauses []ast.Clause
	info    *analysis.ProgramInfo
}

func compile(source string) (program, error) {
	decls, err := inputs()
	if err != nil {
		return program{}, err
	}
	unit, err := parse.Unit(strings.NewReader(source))
	if err != nil {
		return program{}, err
	}
	// With the clock, the same inputs would not always give the same answer.
	for _, clause := range unit.Clauses {
		if strings.Contains(clause.String(), "fn:time:now") {
			return program{}, errors.New("a policy cannot use fn:time:now")
		}
	}
	if err := prepare(unit.Clauses, decls); err != nil {
		return program{}, err
	}
	info, err := analysis.AnalyzeAndCheckBounds([]parse.SourceUnit{unit}, decls, analysis.ErrorForBoundsMismatch)
	return program{unit.Clauses, info}, err
}

func runDatalog(ctx context.Context, yes, source string, turns int, facts Facts, req decider.RequestInfo) (allow, deny, deniesSome bool, err error) {
	policy, err := compile(source)
	if err != nil {
		return false, false, false, err
	}
	asked, err := callOf(req)
	if err != nil {
		return false, false, false, err
	}
	run := func(c call) (allow, deny bool, err error) {
		return evalDatalog(ctx, yes, policy.info, turns, facts, c)
	}
	if allow, deny, err = permits(asked, policy.clauses, run); err != nil {
		return false, false, false, err
	}
	deniesSome, err = deniesPart(asked, policy.clauses, run)
	return allow, deny, deniesSome, err
}

// evalDatalog runs a program on one call. yes is the predicate that allows it.
func evalDatalog(ctx context.Context, yes string, info *analysis.ProgramInfo, turns int, facts Facts, asked call) (allow, deny bool, err error) {
	store := boundedStore{factstore.NewSimpleInMemoryStore(), ctx}
	add := func(predicate string, args ...any) {
		terms := make([]ast.BaseTerm, len(args))
		for i, arg := range args {
			switch arg := arg.(type) {
			case string:
				terms[i] = ast.String(arg)
			case int:
				terms[i] = ast.Number(int64(arg))
			}
		}
		store.Add(ast.NewAtom(predicate, terms...))
	}
	terms := []any{asked.op}
	add("request", terms...)
	for _, arg := range asked.args {
		terms = append(terms, arg)
		add("request", terms...)
	}
	add("operation", asked.exact)
	for _, repo := range facts.Repos {
		add("workspace", repo)
	}
	for item, base := range facts.Created {
		repo, number, _ := strings.Cut(item, "#")
		add("created", repo, number, base)
	}
	for i, u := range facts.Used {
		add("used", u.Op, u.Repo, u.Ref, u.Turn, i)
	}
	add("turns", turns)

	err = engine.EvalProgram(info, store, engine.WithCreatedFactLimit(maxFacts))
	if ctx.Err() != nil {
		return false, false, errTimeout
	}
	if err != nil {
		return false, false, err
	}
	return store.FactStore.Contains(ast.NewAtom(yes)), store.FactStore.Contains(ast.NewAtom("deny")), nil
}

// boundedStore stops an evaluation when ctx ends. Mangle itself does not look
// at a context, but it asks the store at each step.
type boundedStore struct {
	factstore.FactStore
	ctx context.Context
}

func (s boundedStore) GetFacts(query ast.Atom, found func(ast.Atom) error) error {
	if s.ctx.Err() != nil {
		return errTimeout
	}
	return s.FactStore.GetFacts(query, func(fact ast.Atom) error {
		if s.ctx.Err() != nil {
			return errTimeout
		}
		return found(fact)
	})
}

// Contains and Add claim that nothing is new after the end, so that rules that
// only feed each other end too.
func (s boundedStore) Contains(fact ast.Atom) bool {
	return s.ctx.Err() != nil || s.FactStore.Contains(fact)
}

func (s boundedStore) Add(fact ast.Atom) bool {
	return s.ctx.Err() == nil && s.FactStore.Add(fact)
}

const rawMatches = ":string:matches"

// prepare refuses what Mangle accepts but does not do as one would expect, and
// turns matches(X, "regex") into Mangle's own predicate.
func prepare(clauses []ast.Clause, decls map[ast.PredicateSym]ast.Decl) error {
	for _, clause := range clauses {
		switch head := clause.Head.Predicate; {
		case clause.HeadTime != nil:
			return fmt.Errorf("%s: rules with a time are not supported", clause)
		case head.Symbol == "block": // it would do nothing
			return errors.New("write deny() instead of block()")
		case head.Symbol == "matches":
			return errors.New("matches is given by Baxter and cannot be defined")
		case (head.Symbol == "allow" || head.Symbol == "auto" || head.Symbol == "deny") && head.Arity != 0:
			return fmt.Errorf("%s takes no arguments", head.Symbol)
		}
		for i, premise := range clause.Premises {
			if atom, ok := premise.(ast.Atom); ok && clause.Head.Predicate.Symbol != "deny" {
				if err := namesOperation(atom); err != nil {
					return err
				}
			}
			var err error
			switch p := premise.(type) {
			case ast.Atom:
				clause.Premises[i], err = prepareAtom(anyLast(p), decls)
			case ast.NegAtom:
				for _, arg := range p.Atom.Args {
					if v, ok := arg.(ast.Variable); ok && v.Symbol == "_" {
						return fmt.Errorf("%s: no _ after !: define a predicate without that argument first", p)
					}
				}
				p.Atom, err = prepareAtom(p.Atom, decls)
				clause.Premises[i] = p
			case ast.Eq, ast.Ineq:
			default:
				err = fmt.Errorf("%s: not supported", premise)
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// anyLast leaves out each _ at the end of a request: any label is the same as no label.
// With it, the rule would only be about requests that name one.
func anyLast(atom ast.Atom) ast.Atom {
	if atom.Predicate.Symbol != "request" || len(atom.Args) > 5 {
		return atom
	}
	args := atom.Args
	for len(args) > 1 {
		if v, ok := args[len(args)-1].(ast.Variable); !ok || v.Symbol != "_" {
			break
		}
		args = args[:len(args)-1]
	}
	return ast.NewAtom("request", args...)
}

// namesOperation refuses request(_, "staging"): it would be about a host, a project and a
// secret with that name. Only a repository has a slash.
func namesOperation(atom ast.Atom) error {
	if atom.Predicate.Symbol != "request" || len(atom.Args) < 2 {
		return nil
	}
	_, named := words(atom.Args[0])
	if target, ok := words(atom.Args[1]); ok && !named && !strings.Contains(target, "/") {
		return fmt.Errorf("%s: name the operation, as different things can be called %s", atom, target)
	}
	return nil
}

// lowered writes the names that Baxter has in lower case that way. Otherwise a rule for
// Acme/Widgets, or a deny, would never match.
func lowered(atom ast.Atom) ast.Atom {
	atom.Args = slices.Clone(atom.Args)
	lower := func(i int) {
		if c, ok := atom.Args[i].(ast.Constant); ok && c.Type == ast.StringType {
			atom.Args[i] = ast.String(strings.ToLower(c.Symbol))
		}
	}
	switch atom.Predicate.Symbol {
	case "workspace", "created":
		lower(0)
	case "used":
		lower(1)
	case "request":
		op, _ := words(atom.Args[0])
		names := operationByName[op].Args
		if op == "" {
			names = []string{"Repository"}
		}
		for i, name := range names[:min(len(names), len(atom.Args)-1)] {
			switch name {
			case "Repository", "Project", "Zone", "Record":
				lower(i + 1)
			}
		}
	}
	return atom
}

func prepareAtom(atom ast.Atom, decls map[ast.PredicateSym]ast.Decl) (ast.Atom, error) {
	if decl, ok := decls[atom.Predicate]; ok {
		// Otherwise a number in quotes would only never be equal.
		for i, arg := range atom.Args {
			c, constant := arg.(ast.Constant)
			if want := decl.Bounds[0].Bounds[i]; constant && (want == ast.NumberBound) != (c.Type == ast.NumberType) {
				return atom, fmt.Errorf("%s: argument %d must be a %s, and only strings have quotes", atom, i+1, strings.TrimPrefix(want.String(), "/"))
			}
		}
	}
	if _, given := decls[atom.Predicate]; given {
		atom = lowered(atom)
	}
	switch atom.Predicate.Symbol {
	case rawMatches:
		return atom, errors.New(`use matches(X, "regex") instead of ` + rawMatches)
	case "matches":
	default:
		return atom, nil
	}
	if len(atom.Args) != 2 {
		return atom, errors.New("matches takes a value and a regular expression")
	}
	pattern, ok := atom.Args[1].(ast.Constant)
	if !ok || pattern.Type != ast.StringType {
		return atom, errors.New("the regular expression of matches must be a string")
	}
	// Alone first: a)|(b would escape from the group.
	if _, err := regexp.Compile(pattern.Symbol); err != nil {
		return atom, fmt.Errorf("matches: %w", err)
	}
	// Mangle looks for the pattern anywhere, so main would also match not-main. And a
	// dot has to match a line end too, or !matches would hold for a text with one.
	return ast.NewAtom(rawMatches, atom.Args[0], ast.String(`\A(?s:`+pattern.Symbol+`)\z`)), nil
}
