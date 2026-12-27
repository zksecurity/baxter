package convscope

import (
	"context"
	"errors"
	"fmt"
	"maps"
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

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

// Datalog policies run on Mangle, https://codeberg.org/TauCeti/mangle-go. The
// request is allowed if the program derives allow() and not deny().

// maxRequestArgs is what inputs declares for request, with the operation.
const maxRequestArgs = 6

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
		Decl request(Op, A, B, C, D, E) bound [/string, /string, /string, /string, /string, /string].
		Decl named_request(Op) bound [/string].
		Decl named_request(Op, A) bound [/string, /string].
		Decl named_request(Op, A, B) bound [/string, /string, /string].
		Decl named_request(Op, A, B, C) bound [/string, /string, /string, /string].
		Decl named_request(Op, A, B, C, D) bound [/string, /string, /string, /string, /string].
		Decl named_request(Op, A, B, C, D, E) bound [/string, /string, /string, /string, /string, /string].
		Decl resource(Name) bound [/string].
		Decl label(Key, Value) bound [/string, /string].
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

// compile reads a policy for an agent. A pattern can have {agent} for its name.
func compile(source, agent string) (program, error) {
	decls, err := inputs()
	if err != nil {
		return program{}, err
	}
	unit, err := parse.Unit(strings.NewReader(source))
	if err != nil {
		return program{}, err
	}
	// The parser adds an empty package. In another one, deny() would be another predicate.
	if len(unit.Decls) != 1 || len(unit.Decls[0].Descr) != 1 || unit.Decls[0].Descr[0].String() != `name("")` {
		return program{}, errors.New("a policy cannot use Package, Use or Decl")
	}
	for _, clause := range unit.Clauses {
		if len(clause.Premises) > maxPremises {
			return program{}, fmt.Errorf("a rule has more than %d conditions", maxPremises)
		}
		if err := checkFunctions(clause); err != nil {
			return program{}, err
		}
		nameOperation(clause)
	}
	if err := prepare(unit.Clauses, decls, agent); err != nil {
		return program{}, err
	}
	info, err := analysis.AnalyzeAndCheckBounds([]parse.SourceUnit{unit}, decls, analysis.ErrorForBoundsMismatch)
	return program{unit.Clauses, info}, err
}

func runDatalog(ctx context.Context, yes, source string, turns int, facts Facts, req requestinfo.RequestInfo) (allow, deny, deniesSome bool, err error) {
	policy, err := compile(source, facts.Agent)
	if err != nil {
		return false, false, false, err
	}
	asked, err := callOf(req)
	if err != nil {
		return false, false, false, err
	}
	// Both passes below ask about the same calls.
	type answer struct{ allow, deny bool }
	known := map[string]answer{}
	run := func(c call) (allow, deny bool, err error) {
		key := fmt.Sprintf("%q %q", c.op, append([]string{c.exact}, c.args...))
		if a, ok := known[key]; ok {
			return a.allow, a.deny, nil
		}
		if allow, deny, err = evalDatalog(ctx, yes, policy.info, turns, facts, c); err == nil {
			known[key] = answer{allow, deny}
		}
		return allow, deny, err
	}
	if allow, deny, err = permits(asked, policy.clauses, run); err != nil {
		return false, false, false, err
	}
	deniesSome, err = deniesPart(asked, policy.clauses, run)
	return allow, deny, deniesSome, err
}

// functions are those a policy can use. They count and calculate. Others would make it
// depend on the clock or on the order of facts, which changes from run to run, or make
// ever longer strings and lists, which no limit on the number of facts stops.
var functions = map[string]bool{
	"fn:group_by": true, "fn:count": true, "fn:sum": true, "fn:min": true, "fn:max": true,
	"fn:plus": true, "fn:minus": true, "fn:mult": true,
}

func checkFunctions(clause ast.Clause) error {
	var check func(terms ...ast.BaseTerm) error
	check = func(terms ...ast.BaseTerm) error {
		for _, term := range terms {
			fn, ok := term.(ast.ApplyFn)
			if !ok {
				continue
			}
			if !functions[fn.Function.Symbol] {
				return fmt.Errorf("a policy cannot use %s", fn.Function.Symbol)
			}
			if err := check(fn.Args...); err != nil {
				return err
			}
		}
		return nil
	}
	err := check(clause.Head.Args...)
	for _, premise := range clause.Premises {
		if err != nil {
			return err
		}
		switch p := premise.(type) {
		case ast.Atom:
			err = check(p.Args...)
		case ast.NegAtom:
			err = check(p.Atom.Args...)
		case ast.Eq:
			err = check(p.Left, p.Right)
		case ast.Ineq:
			err = check(p.Left, p.Right)
		}
	}
	for t := clause.Transform; t != nil; t = t.Next {
		for _, statement := range t.Statements {
			if err == nil {
				err = check(statement.Fn)
			}
		}
	}
	return err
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
	request := func(predicate, op string, args []string) {
		terms := []any{op}
		add(predicate, terms...)
		for _, arg := range args {
			terms = append(terms, arg)
			add(predicate, terms...)
		}
	}
	if isNamed(asked.op) { // a rule by itself, see contradiction
		request(namedRequest, asked.op, asked.args)
	} else {
		request("request", asked.op, asked.args)
	}
	if op, args, ok := asked.name(); ok {
		request(namedRequest, op, args)
	}
	if asked.resource.name != "" {
		add("resource", asked.resource.name)
	}
	for key, value := range asked.resource.labels {
		add("label", key, value)
	}
	add("operation", asked.exact)
	for _, repo := range facts.Repos {
		add("workspace", strings.ToLower(repo))
	}
	for _, item := range slices.Sorted(maps.Keys(facts.Created)) {
		base := facts.Created[item]
		repo, number, _ := strings.Cut(item, "#")
		add("created", strings.ToLower(repo), number, base)
	}
	for i, u := range facts.Used {
		add("used", u.Op, strings.ToLower(u.Repo), u.Ref, u.Turn, i)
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

// agentName stands for the name of the agent, as in the access rules of Baxter.
const agentName = "{agent}"

const rawMatches = ":string:matches"

// anchored starts each pattern.
const anchored = `\A(?s:`

var comparisons = map[string]bool{":lt": true, ":le": true, ":gt": true, ":ge": true}

// prepare refuses what Mangle accepts but does not do as one would expect, and
// turns matches(X, "regex") into Mangle's own predicate.
func prepare(clauses []ast.Clause, decls map[ast.PredicateSym]ast.Decl, agent string) error {
	for _, clause := range clauses {
		switch head := clause.Head.Predicate; {
		case clause.HeadTime != nil:
			return fmt.Errorf("%s: rules with a time are not supported", clause)
		case head.Symbol == "block": // it would do nothing
			return errors.New("write deny() instead of block()")
		case head.Symbol == namedRequest:
			return errors.New("write request instead of " + namedRequest)
		case head.Symbol == "matches":
			return errors.New("matches is given by Baxter and cannot be defined")
		case (head.Symbol == "allow" || head.Symbol == "auto" || head.Symbol == "decide" || head.Symbol == "deny") && head.Arity != 0:
			return fmt.Errorf("%s takes no arguments", head.Symbol)
		}
		if err := noAgentName(clause, clause.Head.Args...); err != nil {
			return err
		}
		if err := namesInPlace(clause); err != nil {
			return err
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
				clause.Premises[i], err = prepareAtom(anyLast(p), decls, agent)
			case ast.NegAtom:
				for _, arg := range p.Atom.Args {
					if v, ok := arg.(ast.Variable); ok && v.Symbol == "_" {
						return fmt.Errorf("%s: no _ after !: define a predicate without that argument first", p)
					}
				}
				p.Atom, err = prepareAtom(p.Atom, decls, agent)
				clause.Premises[i] = p
			case ast.Eq:
				err = noAgentName(clause, p.Left, p.Right)
			case ast.Ineq:
				err = noAgentName(clause, p.Left, p.Right)
			default:
				err = fmt.Errorf("%s: not supported", premise)
			}
			if err != nil {
				return err
			}
		}
	}
	return lowerNames(clauses)
}

// noAgentName refuses {agent} where it would stand for itself.
func noAgentName(where fmt.Stringer, terms ...ast.BaseTerm) error {
	for _, term := range terms {
		if text, _ := words(term); strings.Contains(text, agentName) {
			return fmt.Errorf("%s: %s is only for matches", where, agentName)
		}
	}
	return nil
}

// nameOperation writes request(Op, R), Op = "read" as request("read", R), Op = "read". So
// the rest knows what the arguments are.
func nameOperation(clause ast.Clause) {
	names := map[ast.Variable]ast.BaseTerm{}
	for _, premise := range clause.Premises {
		if eq, ok := premise.(ast.Eq); ok {
			for _, side := range [][2]ast.BaseTerm{{eq.Left, eq.Right}, {eq.Right, eq.Left}} {
				if v, ok := side[0].(ast.Variable); ok {
					if _, constant := words(side[1]); constant {
						names[v] = side[1]
					}
				}
			}
		}
	}
	for i, premise := range clause.Premises {
		atom, ok := premise.(ast.Atom)
		if !ok || atom.Predicate.Symbol != "request" || len(atom.Args) == 0 {
			continue
		}
		if v, ok := atom.Args[0].(ast.Variable); ok && names[v] != nil {
			atom.Args = slices.Clone(atom.Args)
			atom.Args[0] = names[v]
			clause.Premises[i] = atom
		}
	}
}

// anyLast leaves out each _ at the end of a request: any label is the same as no label.
// With it, the rule would only be about requests that name one.
func anyLast(atom ast.Atom) ast.Atom {
	if atom.Predicate.Symbol != "request" || len(atom.Args) > maxRequestArgs {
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

func prepareAtom(atom ast.Atom, decls map[ast.PredicateSym]ast.Decl, agent string) (ast.Atom, error) {
	if atom.Predicate.Symbol != "matches" {
		if err := noAgentName(atom, atom.Args...); err != nil {
			return atom, err
		}
	}
	if decl, ok := decls[atom.Predicate]; ok {
		// Otherwise a number in quotes would only never be equal.
		for i, arg := range atom.Args {
			c, constant := arg.(ast.Constant)
			if want := decl.Bounds[0].Bounds[i]; constant && (want == ast.NumberBound) != (c.Type == ast.NumberType) {
				return atom, fmt.Errorf("%s: argument %d must be a %s, and only strings have quotes", atom, i+1, strings.TrimPrefix(want.String(), "/"))
			}
		}
	}
	switch atom.Predicate.Symbol {
	case namedRequest:
		return atom, errors.New("write request instead of " + namedRequest)
	case "request":
		if len(atom.Args) > 0 {
			if op, _ := words(atom.Args[0]); isNamed(op) {
				atom.Predicate.Symbol = namedRequest
			}
		}
		return atom, nil
	case rawMatches:
		return atom, errors.New(`use matches(X, "regex") instead of ` + rawMatches)
	case "matches":
	default:
		if name := atom.Predicate.Symbol; strings.HasPrefix(name, ":") && !comparisons[name] {
			return atom, fmt.Errorf("a policy cannot use %s", name)
		}
		return atom, nil
	}
	if len(atom.Args) != 2 {
		return atom, errors.New("matches takes a value and a regular expression")
	}
	pattern, ok := atom.Args[1].(ast.Constant)
	if !ok || pattern.Type != ast.StringType {
		return atom, errors.New("the regular expression of matches must be a string")
	}
	if strings.Contains(pattern.Symbol, agentName) {
		if agent == "" {
			return atom, fmt.Errorf("%s: the agent has no name", atom)
		}
		pattern.Symbol = strings.ReplaceAll(pattern.Symbol, agentName, regexp.QuoteMeta(agent))
	}
	// Alone first: a)|(b would escape from the group.
	if _, err := regexp.Compile(pattern.Symbol); err != nil {
		return atom, fmt.Errorf("matches: %w", err)
	}
	// Mangle looks for the pattern anywhere, so main would also match not-main. And a
	// dot has to match a line end too, or !matches would hold for a text with one.
	return ast.NewAtom(rawMatches, atom.Args[0], ast.String(anchored+pattern.Symbol+`)\z`)), nil
}
