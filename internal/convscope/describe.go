package convscope

import (
	"cmp"
	"fmt"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"

	"codeberg.org/TauCeti/mangle-go/ast"
	"codeberg.org/TauCeti/mangle-go/parse"
)

// Line is one rule of a Datalog policy in words. A rule that Describe does not
// fully understand has only Rule: a wrong description is worse than none.
type Line struct {
	Block  bool   // it refuses; otherwise it allows
	Repo   string // empty for any repository
	Action string // such as "Push"
	Object string // what it applies to, such as a branch; empty for all
	If     string // what the model has to agree to
	Risky  bool   // hard to undo, and not only on the agent's own branches
	Rule   string
}

// Known reports whether the line has words.
func (l Line) Known() bool { return l.Action != "" }

// Describe lists the rules that allow or block, in the order of the program.
// Helper rules are not listed; a rule that uses one is not Known.
func Describe(policy, prefix string) ([]Line, error) {
	unit, err := parse.Unit(strings.NewReader(policy))
	if err != nil {
		return nil, err
	}
	var lines []Line
	for _, clause := range unit.Clauses {
		head := clause.Head.Predicate.Symbol
		if head != "allow" && head != "block" {
			continue
		}
		line, ok := describe(clause, prefix)
		if !ok {
			line = Line{}
		}
		line.Block, line.Rule = head == "block", clause.String()
		lines = append(lines, line)
	}
	return lines, nil
}

// limits is what a rule says about one variable.
type limits struct {
	is, matches string
	not         []string // in words
	own         bool     // created by the agent
	uses        int      // in the request and created facts
}

func describe(clause ast.Clause, prefix string) (Line, bool) {
	var line Line
	if clause.Transform != nil || clause.HeadTime != nil {
		return line, false
	}
	var request *ast.Atom
	vars := map[string]*limits{}
	of := func(t ast.BaseTerm) *limits {
		v, ok := t.(ast.Variable)
		if !ok || v.Symbol == "_" {
			return nil
		}
		if vars[v.Symbol] == nil {
			vars[v.Symbol] = &limits{}
		}
		return vars[v.Symbol]
	}
	var made []ast.Atom
	var base string
	for _, premise := range clause.Premises {
		switch p := premise.(type) {
		case ast.Atom:
			switch p.Predicate.Symbol {
			case "request", "request_number":
				if request != nil {
					return line, false
				}
				request = &p
				for _, arg := range p.Args {
					if l := of(arg); l != nil {
						l.uses++
					}
				}
			case "matches":
				l, re, ok := pair(p.Args, of)
				if !ok || l.matches != "" {
					return line, false
				}
				l.matches = re
			case "covers":
				text, ok := words(p.Args[0])
				if !ok || line.If != "" {
					return line, false
				}
				line.If = text
			case "created":
				made = append(made, p)
			default:
				return line, false
			}
		case ast.NegAtom:
			l, re, ok := pair(p.Atom.Args, of)
			if p.Atom.Predicate.Symbol != "matches" || !ok {
				return line, false
			}
			l.not = append(l.not, glob(re))
		case ast.Eq:
			l, value, ok := pair([]ast.BaseTerm{p.Left, p.Right}, of)
			if !ok || l.is != "" {
				return line, false
			}
			l.is = value
		case ast.Ineq:
			l, value, ok := pair([]ast.BaseTerm{p.Left, p.Right}, of)
			if !ok {
				return line, false
			}
			l.not = append(l.not, value)
		default:
			return line, false
		}
	}
	if request == nil {
		// allow(). and block(). apply to everything.
		if len(clause.Premises) == 0 {
			line.Action, line.Risky = "Everything", true
			return line, true
		}
		return line, false
	}
	// created(Repo, Number, _) with the same repository and number: its own.
	if len(made) > 1 {
		return line, false
	}
	if len(made) == 1 {
		a := made[0].Args
		if len(a) != 3 || request.Predicate.Symbol != "request_number" || !same(a[0], request.Args[1]) || !same(a[1], request.Args[2]) {
			return line, false
		}
		number := of(a[1])
		if number == nil {
			return line, false
		}
		number.own = true
		if v, ok := a[2].(ast.Variable); !ok {
			base, _ = words(a[2])
		} else if v.Symbol != "_" {
			return line, false
		}
	}
	say := func(t ast.BaseTerm) (string, bool) {
		if text, ok := words(t); ok {
			return text, true
		}
		l := of(t)
		if l == nil {
			return "", true
		}
		return l.String(), l.uses == 1 // the same variable twice means equal
	}
	for _, l := range vars {
		if l.uses == 0 {
			return line, false // it limits something else
		}
	}

	op, ok := words(request.Args[0])
	if !ok {
		// request(_, Repo) is every operation on it.
		if v, _ := request.Args[0].(ast.Variable); v.Symbol != "_" || len(request.Args) != 2 {
			return line, false
		}
		line.Action, line.Risky = "Everything", true
		line.Repo, ok = say(request.Args[1])
		return line, ok
	}
	action, known := actions[op]
	if !known {
		return line, false
	}
	line.Action = action.name
	if line.Repo, ok = say(request.Args[1]); !ok {
		return line, false
	}
	rest := request.Args[2:]
	var parts []string
	for _, t := range rest {
		text, ok := say(t)
		if !ok {
			return line, false
		}
		parts = append(parts, text)
	}
	switch {
	case len(rest) == 0:
	case request.Predicate.Symbol == "request_number":
		if action.takes != "number" {
			return line, false // never true
		}
		line.Object = parts[0]
		if _, err := strconv.Atoi(parts[0]); err == nil {
			line.Object = "#" + parts[0]
		}
		if base != "" {
			line.Object += " → " + base
		}
	case len(rest) == 1 && action.takes == "ref":
		line.Object = parts[0]
	case len(rest) == 2 && action.takes == "branches":
		if parts[0] != "" || parts[1] != "" {
			line.Object = cmp.Or(parts[0], "Any Branch") + " → " + cmp.Or(parts[1], "Any Branch")
		}
	default:
		return line, false
	}
	line.Risky = action.risky && (prefix == "" || !strings.HasPrefix(line.Object, prefix))
	return line, true
}

func (l *limits) String() string {
	var out []string
	if l.own {
		out = append(out, "Its Own")
	}
	if l.is != "" {
		out = append(out, l.is)
	}
	if l.matches != "" {
		out = append(out, glob(l.matches))
	}
	text := strings.Join(out, ", ")
	if len(l.not) > 0 {
		text = cmp.Or(text, "All") + " Except " + strings.Join(l.not, " and ")
	}
	return text
}

type action struct {
	name, takes string
	risky       bool
}

var actions = map[string]action{
	"read":              {"Read", "", false},
	"git.push":          {"Push", "ref", true},
	"git.create_tag":    {"Create Tag", "ref", true},
	"git.move_tag":      {"Move Tag", "ref", true},
	"git.delete_tag":    {"Delete Tag", "ref", true},
	"git.delete_branch": {"Delete Branch", "ref", true},
	"pr.create":         {"Open PR", "branches", false},
	"pr.comment":        {"Comment on PR", "number", false},
	"pr.edit":           {"Edit PR", "number", false},
	"issue.create":      {"Open Issue", "", false},
	"issue.comment":     {"Comment on Issue", "number", false},
	"run.rerun":         {"Rerun Workflow", "number", false},
	"workflow.dispatch": {"Start Workflow", "", true},
}

func words(t ast.BaseTerm) (string, bool) {
	c, ok := t.(ast.Constant)
	if !ok {
		return "", false
	}
	if s, err := c.StringValue(); err == nil {
		return s, s != ""
	}
	if n, err := c.NumberValue(); err == nil {
		return fmt.Sprint(n), true
	}
	return "", false
}

// pair takes a variable and a constant, in any order for = and !=.
func pair(args []ast.BaseTerm, of func(ast.BaseTerm) *limits) (*limits, string, bool) {
	if len(args) != 2 {
		return nil, "", false
	}
	if _, ok := args[0].(ast.Constant); ok {
		args = []ast.BaseTerm{args[1], args[0]}
	}
	l := of(args[0])
	text, ok := words(args[1])
	return l, text, ok && l != nil
}

func same(a, b ast.BaseTerm) bool {
	v, ok := a.(ast.Variable)
	return a.Equals(b) && (!ok || v.Symbol != "_")
}

// glob writes a pattern of plain text and .* as text with *, and "a|b" as
// "a or b". Any other pattern stays between slashes.
func glob(pattern string) string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return "/" + pattern + "/"
	}
	options := []*syntax.Regexp{re}
	if re.Op == syntax.OpCapture {
		options = re.Sub
	}
	if options[0].Op == syntax.OpAlternate {
		options = options[0].Sub
	}
	var out []string
	for _, option := range options {
		text, ok := simple(option)
		if !ok {
			return "/" + pattern + "/"
		}
		out = append(out, text)
	}
	slices.Sort(out)
	return strings.Join(out, " or ")
}

func simple(re *syntax.Regexp) (string, bool) {
	parts := []*syntax.Regexp{re}
	if re.Op == syntax.OpConcat {
		parts = re.Sub
	}
	var b strings.Builder
	for _, p := range parts {
		switch {
		case p.Op == syntax.OpLiteral && p.Flags&syntax.FoldCase == 0 && !strings.ContainsAny(string(p.Rune), "* "):
			b.WriteString(string(p.Rune))
		case p.Op == syntax.OpStar && p.Sub[0].Op == syntax.OpAnyCharNotNL:
			b.WriteString("*")
		default:
			return "", false
		}
	}
	return b.String(), b.Len() > 0
}
