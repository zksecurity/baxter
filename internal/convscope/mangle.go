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
		Decl operation(Name) bound [/string].
		Decl graphql_arg(Path, Name, Value) bound [/string, /string, /string].
		Decl graphql_string(Path, Name, Value) bound [/string, /string, /string].
		Decl mcp_arg(Path, Value) bound [/string, /string].
		Decl mcp_string(Path, Value) bound [/string, /string].
		Decl mcp_int(Path, Value) bound [/string, /number].
		Decl gh_owner(Repo, Owner) bound [/string, /string].
		Decl public_repo(Repo) bound [/string].
		Decl workspace(Repo) bound [/string].
		Decl created(Repo, Number, Base) bound [/string, /string, /string].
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

func runDatalog(ctx context.Context, yes ast.Atom, source string, facts Facts, req requestinfo.RequestInfo) (allow, deny, deniesSome bool, refusedField string, err error) {
	asked, err := callOf(req)
	if err != nil {
		return false, false, false, "", err
	}
	policy, err := compile(source, facts.Agent)
	if err != nil {
		return false, false, false, "", err
	}
	// Both passes below ask about the same calls.
	type answer struct{ allow, deny bool }
	known := map[string]answer{}
	run := func(c call) (allow, deny bool, err error) {
		key := fmt.Sprintf("%q %q %q", c.op, append([]string{c.exact}, c.args...), c.arguments)
		if a, ok := known[key]; ok {
			return a.allow, a.deny, nil
		}
		if allow, deny, err = evalDatalog(ctx, yes, policy.info, facts, c); err == nil {
			known[key] = answer{allow, deny}
		}
		return allow, deny, err
	}
	allow = true
	for _, check := range asked.checks() {
		ok, no, err := permits(check, policy.clauses, run)
		if err != nil {
			return false, false, false, "", err
		}
		some, err := deniesPart(check, policy.clauses, run)
		if err != nil {
			return false, false, false, "", err
		}
		if refusedField == "" && check.op == "gh.graphql" && (!ok || some) {
			refusedField = check.arg(1)
		}
		allow = allow && ok
		deny = deny || no
		deniesSome = deniesSome || some
	}
	return allow, deny, deniesSome, refusedField, nil
}

// checkFunctions refuses all functions, and so everything that counts or calculates. A request
// is allowed or not, and that does not change with how often. Functions could also make a policy
// depend on the clock or on the order of facts, or make ever longer strings and lists.
func checkFunctions(clause ast.Clause) error {
	calls := func(terms ...ast.BaseTerm) bool {
		return slices.ContainsFunc(terms, func(term ast.BaseTerm) bool { _, ok := term.(ast.ApplyFn); return ok })
	}
	found := clause.Transform != nil || calls(clause.Head.Args...)
	for _, premise := range clause.Premises {
		switch p := premise.(type) {
		case ast.Atom:
			found = found || calls(p.Args...)
		case ast.NegAtom:
			found = found || calls(p.Atom.Args...)
		case ast.Eq:
			found = found || calls(p.Left, p.Right)
		case ast.Ineq:
			found = found || calls(p.Left, p.Right)
		}
	}
	if found {
		return errors.New("a policy cannot use functions or lists: it cannot count or calculate")
	}
	return nil
}

// evalDatalog runs a program on one call. yes is the fact that allows it.
func evalDatalog(ctx context.Context, yes ast.Atom, info *analysis.ProgramInfo, facts Facts, asked call, options ...engine.EvalOption) (allow, deny bool, err error) {
	store := boundedStore{factstore.NewSimpleInMemoryStore(), ctx}
	add := func(predicate string, args ...any) {
		terms := make([]ast.BaseTerm, len(args))
		for i, arg := range args {
			switch arg := arg.(type) {
			case string:
				terms[i] = ast.String(arg)
			case int64:
				terms[i] = ast.Number(arg)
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
	for _, arg := range asked.arguments {
		add("graphql_arg", arg.Path, arg.Name, arg.Value)
		if value, ok := arg.StringValue(); ok {
			add("graphql_string", arg.Path, arg.Name, value)
		}
	}
	for _, arg := range asked.mcp {
		add("mcp_arg", arg.Path, arg.JSON)
		switch value := arg.Value.(type) {
		case string:
			add("mcp_string", arg.Path, value)
		case int64:
			add("mcp_int", arg.Path, value)
		}
	}
	if repo, owner, ok := asked.ghOwner(); ok {
		add("gh_owner", repo, owner)
	}
	if asked.publicRepo {
		add("public_repo", asked.arg(0))
	}
	for _, repo := range facts.Repos {
		add("workspace", strings.ToLower(repo))
	}
	for _, item := range slices.Sorted(maps.Keys(facts.Created)) {
		base := facts.Created[item]
		repo, number, _ := strings.Cut(item, "#")
		add("created", strings.ToLower(repo), number, base)
	}

	err = engine.EvalProgram(info, store, append(options, engine.WithCreatedFactLimit(maxFacts))...)
	if ctx.Err() != nil {
		return false, false, errTimeout
	}
	if err != nil {
		return false, false, err
	}
	return store.FactStore.Contains(yes), store.FactStore.Contains(ast.NewAtom("deny")), nil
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
		case slices.Contains([]string{"matches", "public_repo", "mcp_arg", "mcp_string", "mcp_int"}, head.Symbol):
			return fmt.Errorf("%s is given by Baxter and cannot be defined", head.Symbol)
		case (head.Symbol == "allow" || head.Symbol == "deny" || head.Symbol == "auto" || head.Symbol == "approval") && head.Arity != 0:
			return fmt.Errorf("%s takes no arguments", head.Symbol)
		case head.Symbol == "intent":
			return errors.New("write auto() and configure the sources of user messages on the policy agent")
		}
		if err := noAgentName(clause, clause.Head.Args...); err != nil {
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

// nameOperation writes request(Op, R), Op = "gh.read" as request("gh.read", R), Op = "gh.read". So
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

// ghOwner is only a fact about a GitHub repository operation. Git paths
// include the host and never imply ownership on GitHub.
func (c call) ghOwner() (repo, owner string, ok bool) {
	op := operationByName[c.op]
	if len(op.Args) == 0 || op.Args[0] != "Repository" {
		return "", "", false
	}
	repo = c.arg(0)
	owner, _, ok = strings.Cut(repo, "/")
	return repo, owner, ok
}
