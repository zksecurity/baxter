package convscope

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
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
// request is allowed if the program derives allow() and not block().

// maxFacts limits what a program can derive.
const maxFacts = 10000

func init() {
	// Mangle v0.7.0 forgot the type of this one, so the check refuses every use.
	symbols.BuiltinRelations[symbols.StringMatches] = symbols.NewRelType(ast.StringBound, ast.StringBound)
}

// inputs declares what Baxter gives to a policy.
var inputs = sync.OnceValues(func() (map[ast.PredicateSym]ast.Decl, error) {
	unit, err := parse.Unit(strings.NewReader(`
		Decl request(Op, Repo) bound [/string, /string].
		Decl request(Op, Repo, Ref) bound [/string, /string, /string].
		Decl request_number(Op, Repo, Number) bound [/string, /string, /number].
		Decl request(Op, Repo, Head, Base) bound [/string, /string, /string, /string].
		Decl operation(Name) bound [/string].
		Decl workspace(Repo) bound [/string].
		Decl created(Repo, Number, Base) bound [/string, /number, /string].
		Decl used(Op, Repo, Ref, Turn, Id) bound [/string, /string, /string, /number, /number].
		Decl turns(N) bound [/number].
		Decl covers(Text) descr [external(), mode("+")] bound [/string].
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

// A nil covers means that no model is configured. Then the predicate does not
// exist, and a program that uses it fails the type check.
func runDatalog(ctx context.Context, source string, turns int, facts Facts, req decider.RequestInfo, covers func(string) (bool, error)) (allow, block bool, err error) {
	decls, err := inputs()
	if err != nil {
		return false, false, err
	}
	if covers == nil {
		decls = maps.Clone(decls)
		delete(decls, coversSym)
	}
	unit, err := parse.Unit(strings.NewReader(source))
	if err != nil {
		return false, false, err
	}
	// With the clock, the same inputs would not always give the same answer.
	for _, clause := range unit.Clauses {
		if strings.Contains(clause.String(), "fn:time:now") {
			return false, false, errors.New("a policy cannot use fn:time:now")
		}
	}
	if err := prepare(unit.Clauses, decls); err != nil {
		return false, false, err
	}
	info, err := analysis.AnalyzeAndCheckBounds([]parse.SourceUnit{unit}, decls, analysis.ErrorForBoundsMismatch)
	if err != nil {
		return false, false, err
	}

	return settle(func(answer func(string) bool) (outcome, error) {
		return evalDatalog(ctx, info, turns, facts, req, answer)
	}, covers)
}

var coversSym = ast.PredicateSym{Symbol: "covers", Arity: 1}

type outcome struct{ allow, block bool }

// settle asks the model only what can change the outcome. It runs the program
// with both answers to a question first, which costs far less than the model.
func settle(eval func(answer func(string) bool) (outcome, error), covers func(string) (bool, error)) (allow, block bool, err error) {
	known := map[string]bool{}
	// try returns the first open question, if its answer matters.
	var try func(depth int) (outcome, string, error)
	try = func(depth int) (outcome, string, error) {
		open := map[string]bool{}
		out, err := eval(func(text string) bool {
			text = strings.TrimSpace(text)
			holds, ok := known[text]
			if !ok {
				open[text] = true
			}
			return holds
		})
		if err != nil || len(open) == 0 {
			return out, "", err
		}
		text := slices.Min(slices.Collect(maps.Keys(open))) // the same one in a replay
		if depth == maxModelCalls {
			return out, text, nil
		}
		defer delete(known, text)
		var outs [2]outcome
		for i, holds := range []bool{false, true} {
			known[text] = holds
			var matters string
			if outs[i], matters, err = try(depth + 1); err != nil {
				return out, "", err
			}
			if matters != "" {
				return out, text, nil
			}
		}
		if outs[0] != outs[1] {
			return out, text, nil
		}
		return outs[0], "", nil
	}
	for {
		out, text, err := try(len(known))
		if err != nil {
			return false, false, err
		}
		if text == "" {
			return out.allow, out.block, nil
		}
		holds, err := covers(text)
		if err != nil {
			return false, false, err
		}
		known[text] = holds
	}
}

func evalDatalog(ctx context.Context, info *analysis.ProgramInfo, turns int, facts Facts, req decider.RequestInfo, answer func(string) bool) (outcome, error) {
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
	op := ruleOp(req)
	add("request", op, req.Target)
	add("operation", req.Operation)
	if ref := req.Branch + req.Tag; ref != "" {
		add("request", op, req.Target, ref)
	}
	if n, err := strconv.Atoi(req.Number); err == nil {
		add("request_number", op, req.Target, n)
	}
	if req.Base != "" {
		add("request", op, req.Target, req.Head, req.Base)
	}
	for _, repo := range facts.Repos {
		add("workspace", repo)
	}
	for item, base := range facts.Created {
		repo, number, _ := strings.Cut(item, "#")
		if n, err := strconv.Atoi(number); err == nil {
			add("created", repo, n, base)
		}
	}
	for i, u := range facts.Used {
		add("used", u.Op, u.Repo, u.Ref, u.Turn, i)
	}
	add("turns", turns)

	external := map[ast.PredicateSym]engine.ExternalPredicateCallback{}
	if decl, ok := info.Decls[coversSym]; ok && decl.IsExternal() {
		external[coversSym] = coversCallback(answer)
	}
	err := engine.EvalProgram(info, store, engine.WithCreatedFactLimit(maxFacts), engine.WithExternalPredicates(external))
	if ctx.Err() != nil {
		return outcome{}, errTimeout
	}
	if err != nil {
		return outcome{}, err
	}
	block := store.FactStore.Contains(ast.NewAtom("block"))
	return outcome{store.FactStore.Contains(ast.NewAtom("allow")) && !block, block}, nil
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

// coversCallback answers covers(Text) in a rule.
type coversCallback func(string) bool

func (coversCallback) ShouldPushdown() bool { return false }

func (coversCallback) ShouldQuery([]ast.Constant, []ast.BaseTerm, []ast.Term) bool { return true }

func (c coversCallback) ExecuteQuery(inputs []ast.Constant, _ []ast.BaseTerm, _ []ast.Term, found func([]ast.BaseTerm)) error {
	text, err := inputs[0].StringValue()
	if err != nil {
		return err
	}
	if c(text) {
		found(nil)
	}
	return nil
}

const rawMatches = ":string:matches"

// prepare refuses what Mangle accepts but does not do as one would expect, and
// turns matches(X, "regex") into Mangle's own predicate.
func prepare(clauses []ast.Clause, decls map[ast.PredicateSym]ast.Decl) error {
	for _, clause := range clauses {
		switch head := clause.Head.Predicate; {
		case clause.HeadTime != nil:
			return fmt.Errorf("%s: rules with a time are not supported", clause)
		case head.Symbol == "matches":
			return errors.New("matches is given by Baxter and cannot be defined")
		case (head.Symbol == "allow" || head.Symbol == "block") && head.Arity != 0:
			return fmt.Errorf("%s takes no arguments", head.Symbol)
		}
		for i, premise := range clause.Premises {
			var err error
			switch p := premise.(type) {
			case ast.Atom:
				clause.Premises[i], err = prepareAtom(p, decls)
			case ast.NegAtom:
				// Mangle would take this as true, without asking the model.
				if _, ok := decls[coversSym]; ok && p.Atom.Predicate == coversSym {
					return errors.New("covers cannot come after !: define a predicate with it first")
				}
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

func prepareAtom(atom ast.Atom, decls map[ast.PredicateSym]ast.Decl) (ast.Atom, error) {
	if decl, ok := decls[atom.Predicate]; ok {
		// Otherwise a number in quotes would only never be equal.
		for i, arg := range atom.Args {
			c, constant := arg.(ast.Constant)
			if want := decl.Bounds[0].Bounds[i]; constant && (want == ast.NumberBound) != (c.Type == ast.NumberType) {
				return atom, fmt.Errorf("%s: argument %d must be a %s", atom, i+1, strings.TrimPrefix(want.String(), "/"))
			}
		}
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
	// Mangle looks for the pattern anywhere, so main would also match not-main.
	return ast.NewAtom(rawMatches, atom.Args[0], ast.String(`\A(?:`+pattern.Symbol+`)\z`)), nil
}
