package convscope

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"

	"codeberg.org/TauCeti/mangle-go/ast"

	"github.com/zksecurity/baxter/internal/aws"
	"github.com/zksecurity/baxter/internal/kube"
)

// checkRule refuses a rule with something that no request can have. found is what the
// predicates of the policy are for, see findKinds. The names have to be as lowerNames writes
// them, since Baxter compares them that way. It does not find every rule that can never match.
func checkRule(clause ast.Clause, found map[place]kinds) error {
	vars := kindsOfVariables(clause, found)
	is, asked, err := settle(clause)
	if err != nil {
		return err
	}
	if err := ambiguous(clause); err != nil {
		return err
	}
	if err := checkAtom(is.put(clause.Head), found); err != nil {
		return err
	}
	for _, premise := range clause.Premises {
		switch p := premise.(type) {
		case ast.Eq: // see settle
		case ast.Ineq:
			if is.of(p.Left).Equals(is.of(p.Right)) {
				return fmt.Errorf("%s is never true", p)
			}
			for _, side := range [][2]ast.BaseTerm{{p.Left, p.Right}, {p.Right, p.Left}} {
				if v, ok := side[0].(ast.Variable); ok {
					if err := checkConstant(is.of(side[1]), vars[v]); err != nil {
						return err
					}
				}
			}
		case ast.Atom:
			atom := is.put(p)
			if atom.Predicate.Symbol == "request" && len(atom.Args) <= len(asked) {
				for i := range atom.Args { // also in the place of a _
					if c, ok := is.of(asked[i]).(ast.Constant); ok {
						atom.Args[i] = c
					}
				}
			}
			if err := checkAtom(atom, found); err != nil {
				return err
			}
			if holds, known := compare(p, is, vars); known && !holds {
				return fmt.Errorf("%s is never true, as it is about %s", p, is.of(p.Args[0]))
			}
			if err := checkPattern(p, vars, is, asked); err != nil {
				return err
			}
		case ast.NegAtom:
			if err := checkAtom(is.put(p.Atom), found); err != nil {
				return err
			}
			if holds, known := compare(p.Atom, is, vars); known && holds {
				return fmt.Errorf("%s is never true, as it is about %s", p, is.of(p.Atom.Args[0]))
			}
			// Without the service: this one is true for an action of another.
			if err := checkPattern(p.Atom, vars, nil, [maxRequestArgs]ast.BaseTerm{}); err != nil {
				return err
			}
		}
	}
	return nil
}

// ambiguous refuses what namesOperation does, also if a variable has the name:
// request(_, Name), Name = "staging". A deny() may be about all of them, as in prepare.
func ambiguous(clause ast.Clause) error {
	if clause.Head.Predicate.Symbol == "deny" {
		return nil
	}
	is, asked, err := settle(clause)
	if err != nil {
		return nil // it can never match
	}
	for _, premise := range clause.Premises {
		atom, ok := premise.(ast.Atom)
		if !ok || atom.Predicate.Symbol != "request" || len(atom.Args) > len(asked) {
			continue
		}
		atom = is.put(atom)
		for i := range atom.Args {
			if c, ok := is.of(asked[i]).(ast.Constant); ok {
				atom.Args[i] = c
			}
		}
		if err := namesOperation(atom); err != nil {
			return err
		}
	}
	return nil
}

// checkAtom looks at the constants in the places of a predicate.
func checkAtom(atom ast.Atom, found map[place]kinds) error {
	if name := atom.Predicate.Symbol; name == "matches" || strings.HasPrefix(name, ":") {
		return nil
	}
	if atom.Predicate.Symbol == "request" && len(atom.Args) > 0 {
		if err := checkRequest(atom); err != nil {
			return err
		}
	}
	for i, arg := range atom.Args {
		k := kinds{kindOf(atom, i): true}
		if !isGiven(atom) {
			k = found[place{atom.Predicate, i}]
		}
		if err := checkConstant(arg, k); err != nil {
			return err
		}
	}
	return nil
}

// bindings are what the variables of a rule are equal to: a constant or another variable.
type bindings map[ast.Variable]ast.BaseTerm

// of returns the constant that a term has to be, or else one variable for all that are equal.
func (is bindings) of(term ast.BaseTerm) ast.BaseTerm {
	for {
		v, _ := term.(ast.Variable)
		next, ok := is[v]
		if !ok {
			return term
		}
		term = next
	}
}

// equal notes that two terms are equal. It is false if they cannot be.
func (is bindings) equal(a, b ast.BaseTerm) bool {
	a, b = is.of(a), is.of(b)
	for _, term := range []ast.BaseTerm{a, b} {
		switch t := term.(type) {
		case ast.Variable:
			if t.Symbol == "_" {
				return true
			}
		case ast.Constant:
		default: // it is calculated
			return true
		}
	}
	if a.Equals(b) {
		return true
	}
	if v, ok := a.(ast.Variable); ok {
		is[v] = b
		return true
	}
	if v, ok := b.(ast.Variable); ok {
		is[v] = a
		return true
	}
	return false
}

// put writes the constants in the places of the variables that have to be equal to them.
func (is bindings) put(atom ast.Atom) ast.Atom {
	atom.Args = slices.Clone(atom.Args)
	for i, arg := range atom.Args {
		if c, ok := is.of(arg).(ast.Constant); ok {
			atom.Args[i] = c
		}
	}
	return atom
}

// settle finds what has to be equal in a rule, and refuses one where that cannot be. There is
// only one request, so all request(...) in a rule are about the same arguments: asked.
func settle(clause ast.Clause) (is bindings, asked [maxRequestArgs]ast.BaseTerm, err error) {
	is = bindings{}
	for _, premise := range clause.Premises {
		switch p := premise.(type) {
		case ast.Eq:
			a, b := is.of(p.Left), is.of(p.Right)
			if is.equal(p.Left, p.Right) {
				continue
			}
			for _, side := range []ast.BaseTerm{p.Left, p.Right} {
				if v, ok := side.(ast.Variable); ok {
					return nil, asked, fmt.Errorf("%s cannot be both %s and %s: write two rules", v, a, b)
				}
			}
			return nil, asked, fmt.Errorf("%s is never true", p)
		case ast.Atom:
			if p.Predicate.Symbol != "request" || len(p.Args) > len(asked) {
				continue
			}
			for i, arg := range p.Args {
				if v, ok := arg.(ast.Variable); ok && v.Symbol == "_" {
					continue
				}
				if asked[i] == nil {
					asked[i] = arg
				}
				if !is.equal(asked[i], arg) {
					return nil, asked, fmt.Errorf("a request cannot be for both %s and %s: write two rules", is.of(asked[i]), is.of(arg))
				}
			}
		}
	}
	return is, asked, nil
}

// compare evaluates matches and the comparisons of numbers, if the values are known.
func compare(atom ast.Atom, is bindings, vars map[ast.Variable]kinds) (holds, known bool) {
	if len(atom.Args) != 2 {
		return false, false
	}
	a, ok1 := is.of(atom.Args[0]).(ast.Constant)
	b, ok2 := is.of(atom.Args[1]).(ast.Constant)
	if !ok1 || !ok2 || a.Type != b.Type {
		return false, false
	}
	if a.Type == ast.NumberType {
		switch atom.Predicate.Symbol {
		case ":lt":
			return a.NumValue < b.NumValue, true
		case ":le":
			return a.NumValue <= b.NumValue, true
		case ":gt":
			return a.NumValue > b.NumValue, true
		case ":ge":
			return a.NumValue >= b.NumValue, true
		}
	}
	if atom.Predicate.Symbol != "matches" || a.Type != ast.StringType {
		return false, false
	}
	flags := "s"
	if v, _ := atom.Args[0].(ast.Variable); ignoresCase(vars[v]) {
		flags = "is"
	}
	// An agent can have any name.
	pattern := strings.ReplaceAll(b.Symbol, agentName, ".*")
	re, err := regexp.Compile(`\A(?` + flags + `:` + pattern + `)\z`)
	if err != nil {
		return false, false // see compile
	}
	holds = re.MatchString(a.Symbol)
	return holds, !holds || pattern == b.Symbol
}

// checkRequest looks at the arguments of a request together.
func checkRequest(atom ast.Atom) error {
	op, named := words(atom.Args[0])
	known, ok := operationByName[op]
	if !named || !ok { // see checkConstant
		return nil
	}
	if n := len(atom.Args) - 1; n > len(known.Args) {
		plural := "s"
		if len(known.Args) == 1 {
			plural = ""
		}
		return fmt.Errorf("%s takes %d argument%s, not %d", op, len(known.Args), plural, n)
	}
	for i, name := range known.Args[:len(atom.Args)-1] {
		// The path of gh.api starts with the host.
		if value, ok := words(atom.Args[i+1]); ok && name == "Path" && op != "gh.api" && op != "git.https" && !strings.HasPrefix(value, "/") {
			return fmt.Errorf("a path starts with a slash: %q", "/"+value)
		}
	}
	if op == "aws" && len(atom.Args) > 2 {
		service, ok1 := words(atom.Args[1])
		action, ok2 := words(atom.Args[2])
		if ok1 && ok2 && !aws.IsPermission("aws:"+strings.ToLower(service)+":"+action) {
			return fmt.Errorf("there is no AWS action %s:%s", service, action)
		}
	}
	return nil
}

// one returns the kind, if there is only one. A value that can be several things is not checked.
func (k kinds) one() string {
	if len(k) == 1 {
		for kind := range k {
			return kind
		}
	}
	return ""
}

func checkConstant(term ast.BaseTerm, k kinds) error {
	value, ok := words(term)
	if !ok {
		return nil
	}
	kind := k.one()
	if c, _ := term.(ast.Constant); kind != "" && c.Type == ast.NumberType {
		return fmt.Errorf("%s is a string: write %q", strings.ToLower(kind), value)
	}
	switch kind {
	case kindOp:
		if _, ok := operationByName[value]; !ok {
			return fmt.Errorf("there is no operation %q", value)
		}
	case kindReadOp:
		if _, ok := operationByName[value]; !ok && !slices.Contains(readOperations, value) {
			return fmt.Errorf("there is no operation %q", value)
		}
	case "Kind":
		if value != "query" && value != "mutation" {
			return fmt.Errorf("a GraphQL operation is a query or a mutation, got %q", value)
		}
	case "GitRepository":
		if !validGitRepository(value) {
			return errGitRepository
		}
	case "Repository":
		if strings.Count(value, "/") != 1 {
			return fmt.Errorf("a GitHub repository is written as owner/repo, got %q", value)
		}
	case "Method":
		if !slices.Contains(methods, value) {
			return fmt.Errorf("there is no method %q: they are in upper case, such as %q", value, methods[0])
		}
	case "AWSService":
		if known, scoped := aws.IsService(value); !known {
			return fmt.Errorf("there is no AWS service %q in the AWS CLI", value)
		} else if scoped {
			return fmt.Errorf("%s has actions of its own: write request(\"aws\", %q, Action, Region, Resource)", value, value)
		}
	case "Service":
		if !slices.ContainsFunc(aws.Permissions(), func(p string) bool { return strings.HasPrefix(p, "aws:"+strings.ToLower(value)+":") }) {
			return fmt.Errorf("there is no AWS service %q", value)
		}
	case "Action":
		if !slices.ContainsFunc(aws.Permissions(), func(p string) bool { return actionOf(p) == value }) {
			return fmt.Errorf("there is no AWS action %q", value)
		}
	case "KubeVerb":
		if !slices.Contains(kube.Verbs, strings.ToLower(value)) {
			return fmt.Errorf("there is no Kubernetes verb %q: they are %s", value, strings.Join(kube.Verbs, ", "))
		}
	case "KubeResource":
		whole, _, _ := strings.Cut(strings.ToLower(value), "/")
		if !strings.Contains(whole, ".") && !slices.Contains(kube.CoreResources, whole) {
			return fmt.Errorf("%q is not a core resource of Kubernetes: write the plural with its API group, such as deployments.apps", value)
		}
		if what := kube.Unsupported(strings.ToLower(value)); what != "" {
			return fmt.Errorf("the Kubernetes proxy does not support %s", what)
		}
	case "Branch", "Tag", "Head", "Base":
		if strings.HasPrefix(value, "refs/") {
			return fmt.Errorf("write the name of the %s without refs/: %q", strings.ToLower(kind), value)
		}
	}
	return nil
}

func actionOf(permission string) string { return permission[strings.LastIndex(permission, ":")+1:] }

// checkPattern refuses a pattern that matches none of the values that there are.
func checkPattern(atom ast.Atom, vars map[ast.Variable]kinds, is bindings, asked [maxRequestArgs]ast.BaseTerm) error {
	if atom.Predicate.Symbol != "matches" || len(atom.Args) != 2 {
		return nil
	}
	v, _ := atom.Args[0].(ast.Variable)
	pattern, _ := words(atom.Args[1])
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil // see compile
	}
	kind := vars[v].one()
	var values []string
	switch kind {
	case kindOp:
		for _, op := range operations {
			values = append(values, op.Op)
		}
	case kindReadOp:
		values = readOperations
	case "Method":
		if needsCase(parsed, unicode.IsLower, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			return fmt.Errorf("a method is in upper case, so %q or a part of it matches none", pattern)
		}
		values = methods
	case "KubeVerb":
		values = kube.Verbs
	case "Service":
		for _, p := range aws.Permissions() {
			values = append(values, strings.Split(p, ":")[1])
		}
	case "Action":
		prefix := "aws:"
		if asked[1] != nil && asked[2] != nil && is.of(asked[2]).Equals(is.of(v)) {
			if service, ok := words(is.of(asked[1])); ok {
				prefix += strings.ToLower(service) + ":"
			}
		}
		for _, p := range aws.Permissions() {
			if strings.HasPrefix(p, prefix) {
				values = append(values, actionOf(p))
			}
		}
	default:
		return nil
	}
	flags := "s"
	if kind == "KubeVerb" { // see anyCase
		flags = "is"
	}
	re, err := regexp.Compile(`\A(?` + flags + `:` + pattern + `)\z`)
	if err == nil && !slices.ContainsFunc(values, re.MatchString) {
		return fmt.Errorf("no %s matches %q", strings.ToLower(kind), pattern)
	}
	return nil
}

// needsCase reports whether a part of a pattern needs a letter that is, or a character that
// is none of possible.
func needsCase(re *syntax.Regexp, is func(rune) bool, possible string) bool {
	switch re.Op {
	case syntax.OpLiteral:
		return re.Flags&syntax.FoldCase == 0 && slices.ContainsFunc(re.Rune, is)
	case syntax.OpCharClass:
		return !strings.ContainsFunc(possible, func(r rune) bool {
			for i := 0; i < len(re.Rune); i += 2 {
				if re.Rune[i] <= r && r <= re.Rune[i+1] {
					return true
				}
			}
			return false
		})
	}
	return slices.ContainsFunc(re.Sub, func(sub *syntax.Regexp) bool { return needsCase(sub, is, possible) })
}
