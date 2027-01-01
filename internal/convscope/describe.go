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
	Deny bool // it refuses; otherwise it allows
	// Service and Target are where, such as GitHub and acme/widgets. An empty Target
	// is any, and Any says any what, such as "Any Repository".
	Service, Target, Any string
	Action               string // such as "Push"
	Object               string // what it applies to, such as a branch; empty for all
	Risky                bool   // hard to undo, and not only on the agent's own branches
	Rule                 string
}

// Known reports whether the line has words.
func (l Line) Known() bool { return l.Action != "" }

// Describe lists the rules that allow or deny, in the order of the program.
// Helper rules are not listed; a rule that uses one is not Known.
func Describe(policy, prefix string) ([]Line, error) {
	unit, err := parse.Unit(strings.NewReader(policy))
	if err != nil {
		return nil, err
	}
	var lines []Line
	for _, clause := range unit.Clauses {
		head := clause.Head.Predicate.Symbol
		if head != "allow" && head != "deny" {
			continue
		}
		line, ok := describe(clause, prefix)
		if !ok {
			line = Line{}
		}
		line.Deny, line.Rule = head == "deny", clause.String()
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
	for _, premise := range clause.Premises {
		if atom, ok := premise.(ast.Atom); ok && atom.Predicate.Symbol == "request" && len(atom.Args) == 0 {
			return Line{}, false
		}
	}
	var line Line
	if clause.Transform != nil || clause.HeadTime != nil {
		return line, false
	}
	var request, public *ast.Atom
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
			case "request":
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
			case "created":
				made = append(made, p)
			case "public_repo":
				if public != nil || len(p.Args) != 1 {
					return line, false
				}
				public = &p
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
		// allow(). and deny(). apply to everything.
		if len(clause.Premises) == 0 {
			line.Action, line.Risky = "Everything", true
			return line, true
		}
		return line, false
	}
	// created(Repository, Number, _) with the same repository and number: its own.
	if len(made) > 1 {
		return line, false
	}
	if len(made) == 1 {
		a := made[0].Args
		if len(a) != 3 || len(request.Args) != 3 || !takesNumber(request.Args[0]) || !same(a[0], request.Args[1]) || !same(a[1], request.Args[2]) {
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

	name, ok := words(request.Args[0])
	if public != nil {
		if len(request.Args) != 2 || !same(public.Args[0], request.Args[1]) ||
			name != "git.fetch" && name != "gh.read" {
			return line, false
		}
	}
	if !ok {
		// request(_, Target) is every operation on it.
		if v, _ := request.Args[0].(ast.Variable); v.Symbol != "_" || len(request.Args) > 3 {
			return line, false
		}
		line.Action, line.Risky = "Everything", true
		if len(request.Args) > 1 {
			line.Service = "GitHub" // see namesOperation
			if value, ok := words(request.Args[1]); ok && strings.Count(value, "/") >= 2 {
				line.Service = "Git"
			}
		}
		if len(request.Args) == 2 {
			line.Target, ok = say(request.Args[1])
			return line, ok
		}
		// request(_, "a/b", "main") is all that names main there: push, delete, tag.
		if len(request.Args) == 3 {
			line.Target, ok = say(request.Args[1])
			object, known := say(request.Args[2])
			line.Object = object
			return line, ok && known && line.Target != "" && object != ""
		}
		return line, true
	}
	op, known := operationByName[name]
	args := request.Args[1:]
	if !known || len(args) > len(op.Args) {
		return line, false // never true
	}
	line.Action, line.Service = op.Title, op.Service
	if len(op.Args) > 0 {
		line.Any = "Any " + op.Args[0]
		if op.Args[0] == "GitRepository" {
			line.Any = "Any Repository"
		}
		if op.Op == "baxter.logs" {
			line.Any = "Entire Gateway"
		}
	}
	var parts []string
	for i, t := range args {
		text, ok := say(t)
		if !ok {
			return line, false
		}
		if _, err := strconv.Atoi(text); err == nil && op.Args[i] == "Number" {
			text = "#" + text
		}
		parts = append(parts, text)
	}
	if len(parts) > 0 {
		line.Target, parts = parts[0], parts[1:]
	}
	if public != nil {
		if line.Target == "" {
			line.Any = "Any Public Repository"
		} else {
			line.Action += " if Public"
		}
	}
	for len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if op.Op == "gh.pr.create" && len(parts) == 1 {
		parts = append(parts, "")
	}
	for i := range parts {
		parts[i] = cmp.Or(parts[i], "Any "+op.Args[i+1])
	}
	between := " / "
	if op.Op == "gh.pr.create" {
		between = " → "
	}
	line.Object = strings.Join(parts, between)
	if base != "" {
		line.Object += " → " + base
	}
	own := prefix != "" && strings.HasPrefix(op.Op, "git.") && strings.HasPrefix(line.Object, prefix) &&
		!strings.Contains(line.Object, " or ") // the others could be any branch
	line.Risky = op.Risky && !own
	return line, true
}

func takesNumber(op ast.BaseTerm) bool {
	name, _ := words(op)
	o := operationByName[name]
	return len(o.Args) > 1 && o.Args[1] == "Number"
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

// maxForms limits how many texts a pattern is written out as.
const maxForms = 6

// glob writes a pattern in an easier form: * for any text, <number> for digits
// and <name> for text without a slash. Choices are written out, as in "dev or main".
// Any other pattern stays between slashes.
func glob(pattern string) string {
	raw := "/" + pattern + "/"
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return raw
	}
	// The whole text has to match anyway.
	if re.Op == syntax.OpConcat {
		if re.Sub[0].Op == syntax.OpBeginText {
			re.Sub = re.Sub[1:]
		}
		if n := len(re.Sub); n > 0 && re.Sub[n-1].Op == syntax.OpEndText {
			re.Sub = re.Sub[:n-1]
		}
	}
	out, ok := forms(re)
	if !ok || slices.Contains(out, "") {
		return raw
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), " or ")
}

func forms(re *syntax.Regexp) ([]string, bool) {
	switch re.Op {
	case syntax.OpEmptyMatch:
		return []string{""}, true
	case syntax.OpLiteral:
		text := string(re.Rune)
		return []string{text}, re.Flags&syntax.FoldCase == 0 && !strings.ContainsAny(text, "*<> \t\n")
	case syntax.OpCapture:
		return forms(re.Sub[0])
	case syntax.OpStar:
		return []string{"*"}, re.Sub[0].Op == syntax.OpAnyCharNotNL
	case syntax.OpPlus:
		if re.Sub[0].Op != syntax.OpCharClass {
			return nil, false
		}
		switch re.Sub[0].String() {
		case "[0-9]":
			return []string{"<number>"}, true
		case "[^/]":
			return []string{"<name>"}, true
		}
	case syntax.OpQuest:
		out, ok := forms(re.Sub[0])
		return append([]string{""}, out...), ok && len(out) < maxForms
	case syntax.OpCharClass: // also from (a|b)
		var out []string
		for i := 0; i < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				if len(out) == maxForms || strings.ContainsRune("*<> \t\n", r) {
					return nil, false
				}
				out = append(out, string(r))
			}
		}
		return out, true
	case syntax.OpAlternate:
		var out []string
		for _, sub := range re.Sub {
			more, ok := forms(sub)
			if out = append(out, more...); !ok || len(out) > maxForms {
				return nil, false
			}
		}
		return out, true
	case syntax.OpConcat:
		out := []string{""}
		for _, sub := range re.Sub {
			more, ok := forms(sub)
			if !ok || len(out)*len(more) > maxForms {
				return nil, false
			}
			var next []string
			for _, a := range out {
				for _, b := range more {
					next = append(next, a+b)
				}
			}
			out = next
		}
		return out, true
	}
	return nil, false
}
