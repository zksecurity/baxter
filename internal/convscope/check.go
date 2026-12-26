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
)

// checkRule refuses a rule with something that no request can have. found is what the
// predicates of the policy are for, see findKinds.
func checkRule(clause ast.Clause, found map[place]kinds) error {
	if err := checkOneRequest(clause); err != nil {
		return err
	}
	for _, atom := range atomsOf(clause) {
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
	}
	vars := kindsOfVariables(clause, found)
	is := map[ast.Variable]string{}
	for _, premise := range clause.Premises {
		var a, b ast.BaseTerm
		equal := false
		switch p := premise.(type) {
		case ast.Eq:
			a, b, equal = p.Left, p.Right, true
		case ast.Ineq:
			a, b = p.Left, p.Right
		case ast.Atom:
			if err := checkPattern(p, vars); err != nil {
				return err
			}
			continue
		case ast.NegAtom:
			if err := checkPattern(p.Atom, vars); err != nil {
				return err
			}
			continue
		default:
			continue
		}
		for _, side := range [][2]ast.BaseTerm{{a, b}, {b, a}} {
			v, ok := side[0].(ast.Variable)
			value, constant := words(side[1])
			if !ok || !constant {
				continue
			}
			if err := checkConstant(side[1], vars[v]); err != nil {
				return err
			}
			if before, known := is[v]; equal && known && !strings.EqualFold(before, value) {
				return fmt.Errorf("%s cannot be both %q and %q: write two rules", v, before, value)
			}
			if equal {
				is[v] = value
			}
		}
	}
	return nil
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
		// The path of github.api starts with the host.
		if value, ok := words(atom.Args[i+1]); ok && name == "Path" && op != "github.api" && !strings.HasPrefix(value, "/") {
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

// checkOneRequest refuses a rule about two different requests, as there is only one.
func checkOneRequest(clause ast.Clause) error {
	var seen [maxRequestArgs]string
	for _, premise := range clause.Premises {
		atom, ok := premise.(ast.Atom)
		if !ok || atom.Predicate.Symbol != "request" || len(atom.Args) > len(seen) {
			continue
		}
		for i, arg := range atom.Args {
			value, ok := words(arg)
			if ok && seen[i] != "" && !strings.EqualFold(seen[i], value) {
				return fmt.Errorf("a request cannot be for both %q and %q: write two rules", seen[i], value)
			}
			if ok {
				seen[i] = value
			}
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
	case "Method":
		if !slices.Contains(methods, value) {
			return fmt.Errorf("there is no method %q: they are in upper case, such as %q", value, methods[0])
		}
	case "Service":
		if !slices.ContainsFunc(aws.Permissions(), func(p string) bool { return strings.HasPrefix(p, "aws:"+strings.ToLower(value)+":") }) {
			return fmt.Errorf("there is no AWS service %q", value)
		}
	case "Action":
		if !slices.ContainsFunc(aws.Permissions(), func(p string) bool { return actionOf(p) == value }) {
			return fmt.Errorf("there is no AWS action %q", value)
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
func checkPattern(atom ast.Atom, vars map[ast.Variable]kinds) error {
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
	if lowerCase[kind] || kind == kindFirst && strings.Contains(pattern, "/") {
		if needsCase(parsed, unicode.IsUpper, "abcdefghijklmnopqrstuvwxyz0123456789-_./") {
			return fmt.Errorf("names like this are in lower case, so %q or a part of it matches none", pattern)
		}
	}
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
	case "Service":
		for _, p := range aws.Permissions() {
			values = append(values, strings.Split(p, ":")[1])
		}
	case "Action":
		for _, p := range aws.Permissions() {
			values = append(values, actionOf(p))
		}
	default:
		return nil
	}
	re, err := regexp.Compile(`\A(?s:` + pattern + `)\z`)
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
