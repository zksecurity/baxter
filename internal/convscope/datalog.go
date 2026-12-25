package convscope

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"text/scanner"
	"unicode"

	"github.com/zksecurity/baxter/internal/decider"
)

// A small Datalog: facts and rules over strings, "not", = and !=, and the
// built-in starts_with(X, Prefix) and covers("text"). The request is allowed if
// the program derives allow. It has no functions, so it always ends.

type dTerm struct {
	name  string // of a variable, or the value
	isVar bool
}

type dLiteral struct {
	pred string // or "=" and "!="
	args []dTerm
	not  bool
}

type dRule struct {
	head dLiteral
	body []dLiteral
	line int
}

var builtins = map[string]int{"=": 2, "!=": 2, "starts_with": 2, "covers": 1}

// inputs are the predicates Baxter fills in, with their number of arguments.
var inputs = map[string]int{
	"op": 1, "operation": 1, "repo": 1, "ref": 1, "base": 1, "number": 1,
	"workspace": 1, "own_prefix": 1, "created": 3, "used": 4, "turns": 1,
}

func runDatalog(ctx context.Context, source string, turns int, facts Facts, req decider.RequestInfo, covers func(string) (bool, error)) (bool, error) {
	rules, err := parseDatalog(source)
	if err != nil {
		return false, err
	}
	strata, err := stratify(rules)
	if err != nil {
		return false, err
	}
	db := map[string][][]string{}
	add := func(pred string, args ...string) {
		if !slices.ContainsFunc(db[pred], func(row []string) bool { return slices.Equal(row, args) }) {
			db[pred] = append(db[pred], args)
		}
	}
	for pred, value := range map[string]string{
		"op": ruleOp(req), "operation": req.Operation, "repo": req.Target,
		"ref": req.Branch + req.Tag + req.Head, "base": req.Base, "number": req.Number, "own_prefix": facts.Prefix,
	} {
		if value != "" {
			add(pred, value)
		}
	}
	for _, repo := range facts.Repos {
		add("workspace", repo)
	}
	for item, base := range facts.Created {
		repo, number, _ := strings.Cut(item, "#")
		add("created", repo, number, base)
	}
	for _, u := range facts.Used {
		add("used", u.Op, u.Repo, u.Ref, strconv.Itoa(u.Turn))
	}
	add("turns", strconv.Itoa(turns))

	for _, stratum := range strata {
		for changed := true; changed; {
			changed = false
			for _, r := range stratum {
				if ctx.Err() != nil {
					return false, errTimeout
				}
				err := solve(ctx, db, r.body, map[string]string{}, covers, func(env map[string]string) {
					row := make([]string, len(r.head.args))
					for i, a := range r.head.args {
						row[i] = value(a, env)
					}
					before := len(db[r.head.pred])
					add(r.head.pred, row...)
					changed = changed || len(db[r.head.pred]) != before
				})
				if err != nil {
					return false, err
				}
			}
		}
	}
	return len(db["allow"]) != 0, nil
}

func value(t dTerm, env map[string]string) string {
	if t.isVar {
		return env[t.name]
	}
	return t.name
}

// solve calls found for every way to satisfy the body, from left to right. So
// covers is asked only if everything before it holds.
func solve(ctx context.Context, db map[string][][]string, body []dLiteral, env map[string]string, covers func(string) (bool, error), found func(map[string]string)) error {
	if ctx.Err() != nil {
		return errTimeout
	}
	if len(body) == 0 {
		found(env)
		return nil
	}
	lit, rest := body[0], body[1:]
	next := func(env map[string]string) error { return solve(ctx, db, rest, env, covers, found) }
	if _, builtin := builtins[lit.pred]; builtin {
		if lit.pred == "=" {
			for i, t := range lit.args {
				if _, bound := env[t.name]; t.isVar && !bound {
					env = with(env, t.name, value(lit.args[1-i], env))
					return next(env)
				}
			}
		}
		holds := false
		switch a := value(lit.args[0], env); lit.pred {
		case "covers":
			var err error
			if holds, err = covers(a); err != nil {
				return err
			}
		case "=":
			holds = a == value(lit.args[1], env)
		case "!=":
			holds = a != value(lit.args[1], env)
		case "starts_with":
			holds = strings.HasPrefix(a, value(lit.args[1], env))
		}
		if holds != lit.not {
			return next(env)
		}
		return nil
	}
	matched := false
	for _, row := range slices.Clone(db[lit.pred]) {
		e, ok := env, true
		for i, t := range lit.args {
			if t.name == "_" && t.isVar {
				continue
			}
			if _, bound := e[t.name]; t.isVar && !bound {
				if !lit.not {
					e = with(e, t.name, row[i])
				}
				continue
			}
			ok = ok && value(t, e) == row[i]
		}
		if !ok {
			continue
		}
		matched = true
		if lit.not {
			break
		}
		if err := next(e); err != nil {
			return err
		}
	}
	if lit.not && !matched {
		return next(env)
	}
	return nil
}

func with(env map[string]string, name, val string) map[string]string {
	out := make(map[string]string, len(env)+1)
	for k, v := range env {
		out[k] = v
	}
	out[name] = val
	return out
}

// stratify orders the rules so that a predicate is complete before "not" asks
// for it.
func stratify(rules []dRule) ([][]dRule, error) {
	level := map[string]int{}
	for round := 0; ; round++ {
		changed := false
		for _, r := range rules {
			for _, l := range r.body {
				need := level[l.pred]
				if l.not {
					need++
				}
				if _, derived := level[r.head.pred]; !derived || level[r.head.pred] < need {
					level[r.head.pred] = max(need, level[r.head.pred])
					changed = true
				}
			}
		}
		if !changed {
			break
		}
		if round > len(rules)+1 {
			return nil, errors.New("a predicate depends on its own negation")
		}
	}
	var strata [][]dRule
	for _, r := range rules {
		for len(strata) <= level[r.head.pred] {
			strata = append(strata, nil)
		}
		strata[level[r.head.pred]] = append(strata[level[r.head.pred]], r)
	}
	return strata, nil
}

type dParser struct {
	scan scanner.Scanner
	tok  rune
	err  error
}

func parseDatalog(source string) ([]dRule, error) {
	p := &dParser{}
	// Datalog comments start with %.
	var clean strings.Builder
	inString := false
	for i := 0; i < len(source); i++ {
		c := source[i]
		if c == '"' && (i == 0 || source[i-1] != '\\') {
			inString = !inString
		}
		if c == '%' && !inString {
			for i < len(source) && source[i] != '\n' {
				i++
			}
			c = '\n'
		}
		if c != '\n' || i < len(source) {
			clean.WriteByte(c)
		}
	}
	p.scan.Init(strings.NewReader(clean.String()))
	p.scan.Mode = scanner.ScanIdents | scanner.ScanStrings | scanner.ScanInts
	p.scan.Error = func(_ *scanner.Scanner, msg string) { p.fail("%s", msg) }
	p.next()
	var rules []dRule
	for p.tok != scanner.EOF && p.err == nil {
		r := dRule{line: p.scan.Position.Line}
		r.head = p.atom()
		if p.tok == ':' {
			p.next()
			p.expect('-', ":-")
			for {
				r.body = append(r.body, p.literal())
				if p.tok != ',' {
					break
				}
				p.next()
			}
		}
		p.expect('.', "a full stop after the rule")
		rules = append(rules, r)
	}
	if p.err != nil {
		return nil, p.err
	}
	return rules, checkRules(rules)
}

func (p *dParser) fail(format string, args ...any) {
	if p.err == nil {
		p.err = fmt.Errorf("line %d: %s", p.scan.Position.Line, fmt.Sprintf(format, args...))
	}
	p.tok = scanner.EOF
}

func (p *dParser) next() {
	if p.err == nil {
		p.tok = p.scan.Scan()
	}
}

func (p *dParser) expect(tok rune, what string) {
	if p.tok != tok {
		p.fail("expected %s, found %q", what, p.scan.TokenText())
		return
	}
	p.next()
}

func (p *dParser) atom() dLiteral {
	if p.tok != scanner.Ident {
		p.fail("expected a predicate, found %q", p.scan.TokenText())
		return dLiteral{}
	}
	l := dLiteral{pred: p.scan.TokenText()}
	p.next()
	if p.tok != '(' {
		return l
	}
	for {
		p.next()
		l.args = append(l.args, p.term())
		if p.tok != ',' {
			break
		}
	}
	p.expect(')', "a closing parenthesis")
	return l
}

func (p *dParser) term() dTerm {
	text := p.scan.TokenText()
	switch p.tok {
	case scanner.Ident:
		p.next()
		first := rune(text[0])
		return dTerm{text, first == '_' || unicode.IsUpper(first)}
	case scanner.Int:
		p.next()
		return dTerm{name: text}
	case scanner.String:
		p.next()
		s, err := strconv.Unquote(text)
		if err != nil {
			p.fail("bad string %s", text)
		}
		return dTerm{name: s}
	}
	p.fail("expected a value or a variable, found %q", text)
	return dTerm{}
}

func (p *dParser) literal() dLiteral {
	if p.tok == scanner.Ident && p.scan.TokenText() == "not" {
		p.next()
		l := p.literal()
		if l.not {
			p.fail("not not")
		}
		l.not = true
		return l
	}
	isTerm := p.tok != scanner.Ident || unicode.IsUpper(rune(p.scan.TokenText()[0]))
	if !isTerm {
		return p.atom()
	}
	left := p.term()
	op := ""
	switch p.tok {
	case '=':
		op = "="
	case '!':
		p.next()
		op = "!="
	}
	if op == "" || p.tok != '=' {
		p.fail("expected = or != after %s", left.name)
		return dLiteral{}
	}
	p.next()
	return dLiteral{pred: op, args: []dTerm{left, p.term()}}
}

// checkRules finds mistakes that would otherwise only make a rule never hold.
func checkRules(rules []dRule) error {
	arity := map[string]int{"allow": 0}
	for pred, n := range inputs {
		arity[pred] = n
	}
	for pred, n := range builtins {
		arity[pred] = n
	}
	for _, r := range rules {
		_, builtin := builtins[r.head.pred]
		if _, input := inputs[r.head.pred]; input || builtin {
			return fmt.Errorf("line %d: %s is given by Baxter and cannot be defined", r.line, r.head.pred)
		}
		if n, ok := arity[r.head.pred]; ok && n != len(r.head.args) {
			return fmt.Errorf("line %d: %s takes %d arguments", r.line, r.head.pred, n)
		}
		arity[r.head.pred] = len(r.head.args)
	}
	for _, r := range rules {
		bound := map[string]bool{"_": false}
		for _, l := range r.body {
			n, ok := arity[l.pred]
			if !ok {
				return fmt.Errorf("line %d: unknown predicate %s", r.line, l.pred)
			}
			if n != len(l.args) {
				return fmt.Errorf("line %d: %s takes %d arguments", r.line, l.pred, n)
			}
			_, builtin := builtins[l.pred]
			binds := !l.not && (!builtin || l.pred == "=" && slices.ContainsFunc(l.args, func(t dTerm) bool { return !t.isVar || bound[t.name] }))
			for _, t := range l.args {
				if t.isVar && binds {
					bound[t.name] = t.name != "_"
				} else if t.isVar && !bound[t.name] && !(t.name == "_" && !builtin) {
					return fmt.Errorf("line %d: %s has no value yet in %s. Put a positive literal with it first", r.line, t.name, l.pred)
				}
			}
		}
		for _, t := range r.head.args {
			if t.isVar && !bound[t.name] {
				return fmt.Errorf("line %d: %s in the head has no value", r.line, t.name)
			}
		}
	}
	return nil
}
