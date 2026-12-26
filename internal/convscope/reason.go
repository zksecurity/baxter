package convscope

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"codeberg.org/TauCeti/mangle-go/ast"
	"codeberg.org/TauCeti/mangle-go/parse"
)

// Verdict is the permission agent's answer to a request that its policy did not
// settle: a new Policy, or none to refuse this time. A policy can also derive
// block(): then the permission agent is not asked about any request that matches,
// until the parent writes. That is for an agent that keeps trying to go beyond its
// task. Goal is its own summary of what the parent wants now, and its memory.
type Verdict struct {
	Goal   string
	Policy string // see Evaluate
}

// ParseVerdict reads an answer: a whole policy, with "# @goal: ..." in it, or the
// word refuse.
func ParseVerdict(answer string) Verdict {
	answer = strings.TrimSpace(answer)
	if inner, ok := strings.CutPrefix(answer, "```"); ok {
		if _, rest, ok := strings.Cut(inner, "\n"); ok {
			answer = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "```"))
		}
	}
	if strings.EqualFold(strings.Trim(answer, ".`\"' "), "refuse") {
		return Verdict{}
	}
	v := Verdict{Policy: answer}
	for line := range strings.Lines(answer) {
		if goal, ok := comment(line, "@goal:"); ok {
			v.Goal = goal
			break
		}
	}
	return v
}

func comment(line, label string) (string, bool) {
	text, ok := strings.CutPrefix(strings.TrimSpace(line), "#")
	if !ok {
		return "", false
	}
	text, ok = strings.CutPrefix(strings.TrimSpace(text), label)
	return strings.TrimSpace(text), ok
}

// Quote is words from the conversation that a policy gives as the reason for a rule.
type Quote struct {
	Agent bool // of the agent, and not of the user
	Text  string
}

// quote reads "# @quote user: yes" and "# @quote agent: Shall I merge it?".
func quote(line string) (Quote, bool) {
	if text, ok := comment(line, "@quote user:"); ok {
		return Quote{Text: text}, true
	}
	text, ok := comment(line, "@quote agent:")
	return Quote{Agent: true, Text: text}, ok
}

// rule is a clause with the reasons given for it.
type rule struct {
	clause ast.Clause
	quotes []Quote
}

// splitProgram connects each clause with the "# @quote ..." lines above it. They
// hold for all rules up to a blank line or the next reason. Mangle drops comments, so
// this has its own idea of where a clause ends. If Mangle does not agree, that is an
// error.
func splitProgram(source string, clauses []ast.Clause) ([]rule, error) {
	var out []rule
	var quotes []Quote
	used := false // a rule has followed the reasons
	text, depth := "", 0
	for _, t := range tokens(source) {
		if text == "" {
			switch {
			case t.Kind == "comment":
				if reason, ok := quote(t.Text); ok {
					if used {
						quotes, used = nil, false
					}
					quotes = append(quotes, reason)
				}
				continue
			case strings.TrimSpace(t.Text) == "":
				if strings.Count(t.Text, "\n") > 1 {
					quotes, used = nil, false
				}
				continue
			}
		}
		text += t.Text
		if t.Kind != "" {
			continue
		}
		switch t.Text {
		case "(", "[":
			depth++
		case ")", "]":
			depth--
		case ".":
			if depth == 0 {
				unit, err := parse.Unit(strings.NewReader(text))
				if err != nil {
					return nil, err
				}
				for _, clause := range unit.Clauses {
					out = append(out, rule{clause, quotes})
				}
				text, used = "", true
			}
		}
	}
	same := func(r rule, clause ast.Clause) bool { return r.clause.String() == clause.String() }
	if text != "" || !slices.EqualFunc(out, clauses, same) {
		return nil, errors.New("cannot tell where each rule ends: write one rule after the other, with strings in double quotes")
	}
	return out, nil
}

// shortQuote is the length from which a part of a message can be quoted. A
// shorter quote has to be a whole message, such as "yes".
const shortQuote = 12

// withReasons leaves out each rule that allows more than reading without words that
// the parent really wrote as its reason. So a permission agent that was deceived
// about who wrote something gives no permission. The other rules stay: without the
// rule, less is allowed. A rule that blocks needs no reason.
//
// It also returns what it left out, and why.
func withReasons(source string, clauses []ast.Clause, said []Said) ([]ast.Clause, []string, error) {
	rules, err := splitProgram(source, clauses)
	if err != nil {
		return nil, nil, err
	}
	var kept []ast.Clause
	var dropped []string
	for _, r := range rules {
		if problem := unproven(r, said); problem != "" {
			dropped = append(dropped, r.clause.String()+" "+problem)
			continue
		}
		kept = append(kept, r.clause)
	}
	return kept, dropped, nil
}

// onlyAgrees reports whether a message, such as "yes" or "ok, continue", says nothing
// without what the agent wrote before it. "now main too" is short but does. A message
// of less than 12 characters never says enough, in any language.
func onlyAgrees(text string) bool {
	if utf8.RuneCountInString(strings.TrimSpace(text)) < shortQuote {
		return true
	}
	return !slices.ContainsFunc(strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) && r != '\'' }),
		func(word string) bool { return !agreement[word] })
}

var agreement = func() map[string]bool {
	words := map[string]bool{}
	for _, word := range strings.Fields(`yes yep yeah yup ok okay k sure fine good great nice cool perfect thanks thank you
		please go ahead continue proceed do it that this all both everything of course agreed approved sounds looks lgtm
		right correct exactly absolutely definitely keep going carry on let's just then and so i agree with me to is the`) {
		words[word] = true
	}
	return words
}()

// unproven says what is wrong with the reasons of a rule, if anything.
func unproven(r rule, said []Said) string {
	if r.clause.Head.Predicate.Symbol != "allow" || onlyReads(r.clause) {
		return ""
	}
	var sources []Said // the messages of the user that are quoted
	enough := false
	for _, q := range r.quotes {
		if q.Agent {
			continue
		}
		found := false
		for _, s := range said {
			if !contains(s.Text, q.Text) {
				continue
			}
			found = true
			sources = append(sources, s)
			enough = enough || !onlyAgrees(s.Text) || len(s.After) == 0
		}
		if !found {
			return fmt.Sprintf("has a quote that the user did not write: %q. Give the exact words, %d characters or more, or a whole message", q.Text, shortQuote)
		}
	}
	if len(sources) == 0 {
		return "has no reason: it needs a line above it without a blank line between, # @quote user: the words of the user that ask for it"
	}
	// If the user only agreed, it has to be to what the agent wrote right before.
	// Otherwise a quote of the agent is extra, and only has to be real.
	from := sources
	if enough {
		from = said
	}
	for _, q := range r.quotes {
		if !q.Agent {
			continue
		}
		if !slices.ContainsFunc(from, func(s Said) bool {
			return slices.ContainsFunc(s.After, func(text string) bool { return contains(text, q.Text) })
		}) {
			return fmt.Sprintf("has a quote that the agent did not write right before an answer of the user: %q", q.Text)
		}
		enough = true
	}
	if !enough {
		return "quotes only an agreement: it also needs # @quote agent: with what the agent proposed right before it"
	}
	return ""
}

func onlyReads(clause ast.Clause) bool {
	given, err := inputs()
	if err != nil {
		return false
	}
	return slices.ContainsFunc(clause.Premises, func(premise ast.Term) bool {
		atom, ok := premise.(ast.Atom)
		if !ok || !strings.HasPrefix(atom.Predicate.Symbol, "request") {
			return false
		}
		// A policy can define request_mine("read") or request("read") itself.
		if _, ok := given[atom.Predicate]; !ok {
			return false
		}
		op, _ := words(atom.Args[0])
		return op == "read"
	})
}

// contains reports whether quote is in text, or all of it if it is short.
func contains(text, quote string) bool {
	quote = strings.Join(strings.Fields(quote), " ")
	if n := len(quote); n > 1 && quote[0] == '"' && quote[n-1] == '"' {
		quote = strings.TrimSpace(quote[1 : n-1])
	}
	text = strings.Join(strings.Fields(text), " ")
	return quote != "" && (text == quote || utf8.RuneCountInString(quote) >= shortQuote && strings.Contains(text, quote))
}
