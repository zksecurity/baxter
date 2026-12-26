package convscope

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"codeberg.org/TauCeti/mangle-go/ast"
)

// shortQuote is the length from which a part of a message can be quoted. A
// shorter quote has to be a whole message, such as "yes".
const shortQuote = 12

// checkQuotes makes sure that each rule that allows more than reading has a
// said("...") with words that the parent really wrote. A permission agent that was
// deceived about who wrote something then gets an error instead of a permission.
// It returns the clauses without said, which has done its work.
func checkQuotes(clauses []ast.Clause, said []string) ([]ast.Clause, error) {
	out := slices.Clone(clauses)
	for i, clause := range out {
		quoted, read := false, false
		var rest []ast.Term
		for _, premise := range clause.Premises {
			if not, ok := premise.(ast.NegAtom); ok && not.Atom.Predicate.Symbol == "said" {
				return nil, errors.New("said cannot be negated")
			}
			atom, ok := premise.(ast.Atom)
			if !ok || atom.Predicate.Symbol != "said" {
				if ok && strings.HasPrefix(atom.Predicate.Symbol, "request") && len(atom.Args) > 0 {
					op, _ := words(atom.Args[0])
					read = read || op == "read"
				}
				rest = append(rest, premise)
				continue
			}
			if len(atom.Args) != 1 {
				return nil, errors.New("said takes one text")
			}
			quote, ok := words(atom.Args[0])
			if !ok || !wrote(said, quote) {
				return nil, fmt.Errorf("%s: the parent did not write this. Quote the exact words, %d characters or more, or a whole message", atom, shortQuote)
			}
			quoted = true
		}
		head := clause.Head.Predicate.Symbol
		if head == "said" {
			return nil, errors.New("said is given by Baxter and cannot be defined")
		}
		if head == "allow" && !quoted && !read {
			return nil, fmt.Errorf("%s: a rule that allows more than reading needs said(\"...\") with the words of the parent that ask for it", clause)
		}
		out[i].Premises = rest
	}
	return out, nil
}

func wrote(said []string, quote string) bool {
	quote = strings.Join(strings.Fields(quote), " ")
	return quote != "" && slices.ContainsFunc(said, func(text string) bool {
		text = strings.Join(strings.Fields(text), " ")
		return text == quote || utf8.RuneCountInString(quote) >= shortQuote && strings.Contains(text, quote)
	})
}
