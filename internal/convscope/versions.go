package convscope

import (
	"regexp/syntax"
	"strings"

	"codeberg.org/TauCeti/mangle-go/ast"
)

// A Lambda function has versions and aliases: arn:aws:lambda:region:account:function:name:7. A
// request for the function reaches them all, so a deny() for one of them counts for it.

// hasVersions reports whether an argument of c is a function without a version.
func (c call) hasVersions(arg string) bool {
	parts := strings.Split(arg, ":")
	return c.op == "aws" && c.arg(0) == "lambda" && len(parts) == 7 && parts[5] == "function"
}

// canBeVersion reports whether term can be a version of function.
func canBeVersion(term ast.BaseTerm, function string) bool {
	text, ok := words(term)
	if !ok {
		v, _ := term.(ast.Variable)
		return v.Symbol != "_"
	}
	return strings.HasPrefix(text, function+":")
}

// matchesVersion reports whether a pattern matches function with any version after it. It
// goes through the program of the pattern, once for all versions together.
func matchesVersion(pattern, function string) bool {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return true // it cannot be ruled out
	}
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return true
	}
	// at has the places of the program that are waiting for a character.
	var reach func(at map[uint32]bool, pc uint32)
	matched := false
	reach = func(at map[uint32]bool, pc uint32) {
		if at[pc] {
			return
		}
		at[pc] = true
		switch in := prog.Inst[pc]; in.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			reach(at, in.Out)
			reach(at, in.Arg)
		case syntax.InstCapture, syntax.InstNop, syntax.InstEmptyWidth: // \z and \b count as true
			reach(at, in.Out)
		}
	}
	step := func(at map[uint32]bool, r rune) map[uint32]bool {
		next := map[uint32]bool{}
		for pc := range at {
			switch in := prog.Inst[pc]; in.Op {
			case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
				if in.MatchRune(r) {
					reach(next, in.Out)
				}
			}
		}
		return next
	}
	at := map[uint32]bool{}
	reach(at, uint32(prog.Start))
	for _, r := range function + ":" {
		at = step(at, r)
	}
	const characters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_$"
	for grown := true; grown && !matched; {
		grown = false
		for _, r := range characters {
			for pc := range step(at, r) {
				matched = matched || prog.Inst[pc].Op == syntax.InstMatch
				if !at[pc] {
					at[pc], grown = true, true
				}
			}
		}
	}
	return matched
}
