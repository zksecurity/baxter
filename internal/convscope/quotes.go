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
	clause     ast.Clause
	start, end int // in the source
	quotes     []Quote
}

// splitProgram connects each clause with the "# @quote ..." lines above it. They
// hold for all rules up to a blank line or the next reason. Mangle drops comments, so
// this has its own idea of where a clause ends. If Mangle does not agree, that is an
// error.
func splitProgram(source string, clauses []ast.Clause) ([]rule, error) {
	var out []rule
	var quotes []Quote
	used := false // a rule has followed the reasons
	text, depth, at := "", 0, 0
	for _, t := range tokens(source) {
		at += len(t.Text)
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
				if blankLine(t.Text) {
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
					out = append(out, rule{clause, at - len(text), at, quotes})
				}
				text, used = "", true
			}
		}
	}
	same := func(r rule, clause ast.Clause) bool { return r.clause.String() == clause.String() }
	if text != "" || at != len(source) || !slices.EqualFunc(out, clauses, same) {
		return nil, errors.New("cannot tell where each rule ends: write one rule after the other, with strings in double quotes")
	}
	return out, nil
}

// blankLine reports whether white space has an empty line. Mangle takes every kind of it, and
// so do the programs that show a policy.
func blankLine(space string) bool {
	return strings.Count(strings.NewReplacer("\r\n", "\n", "\r", "\n", "\f", "\n", "\v", "\n").Replace(space), "\n") > 1
}

// shortQuote is the length from which a part of a message can be quoted. A
// shorter quote has to be a whole message, such as "yes".
const shortQuote = 12

// CheckQuotes returns the policy without each rule that allows more than reading and
// does not quote words that the parent really wrote, and without rules that can mean things
// of several services. So a permission agent that was
// deceived about who wrote something gives no permission. The other rules stay: without
// the rule, less is allowed. A rule that denies needs no quote.
//
// This is about who asked, and not about what a policy means. So it is done once, when
// the permission agent writes a policy, and running one knows nothing of it. It also
// returns what it left out, and why.
func CheckQuotes(policy string, said []Said) (checked string, dropped []string, err error) {
	return (*Library)(nil).checkQuotes(policy, said)
}

func (l *Library) checkQuotes(policy string, said []Said) (checked string, dropped []string, err error) {
	helpers := l.effective().helpers
	unit, err := parse.Unit(strings.NewReader(policy))
	if err != nil {
		return "", nil, err
	}
	rules, err := splitProgram(policy, unit.Clauses)
	if err != nil {
		return "", nil, err
	}
	var kept []ast.Clause
	at := 0
	for _, r := range rules {
		// A helper can derive an allow rule, including through other helpers.
		// Demand evidence on the enabling rule before linking trusted code.
		_, helper := helpers[r.clause.Head.Predicate.Symbol]
		problem := unproven(r, said, helper)
		if err := ambiguous(r.clause); err != nil {
			problem = "is not clear: " + err.Error()
		}
		if problem != "" {
			dropped = append(dropped, r.clause.String()+" "+problem)
			checked += policy[at:r.start]
			at = r.end
			continue
		}
		kept = append(kept, r.clause)
	}
	checked += policy[at:]
	// Make sure that what is left is what was checked.
	if unit, err = parse.Unit(strings.NewReader(checked)); err != nil {
		return "", nil, err
	}
	if !slices.EqualFunc(unit.Clauses, kept, func(a, b ast.Clause) bool { return a.String() == b.String() }) {
		return "", nil, errors.New("cannot tell the rules apart: write one rule on each line")
	}
	return checked, dropped, nil
}

// readAnswer tells what a message of the user is good for. One that says something of its own,
// such as "now main too", can be the reason for a rule. One that only agrees, such as "yes" or
// "ok, continue", can be that together with what the agent wrote before it. All others, such as
// "no", "yes?" or "1", are no reason: what is unclear is no agreement. A message of less than
// 12 characters never says enough alone.
func readAnswer(text string) (says, agrees bool) {
	text = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(text)), "\u2019", "'")
	unclear, unknown := strings.Contains(text, "?"), false
	for _, r := range text {
		if unicode.Is(unicode.So, r) { // such as a thumb, up or down
			good := strings.ContainsRune("👍👌✅✔☑🙏🎉🚀💯❤🙂😀😄😊", r)
			agrees, unclear = agrees || good, unclear || !good
		}
	}
	words := strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && r != '\'' })
	phrases := strings.NewReplacer(" keep going ", " continue ", " fair enough ", " agreed ").Replace(" " + strings.Join(words, " ") + " ")
	for _, word := range strings.Fields(phrases) {
		switch {
		case agreement[word]:
			agrees = true
		case refusal[word]:
			unclear = true
		case !filler[word]:
			unknown = true
		}
	}
	if unknown {
		return utf8.RuneCountInString(text) >= shortQuote, false
	}
	return false, agrees && !unclear
}

var (
	agreement = wordSet(`yes yep yeah yup ok okay k sure fine good great nice cool perfect please go continue proceed
		do all both everything course agree agreed approved lgtm right correct exactly absolutely definitely carry works
		sense awesome excellent alright indeed lovely super merge push ship ja jo jep oui si sí claro klar gerne`)
	// refusal makes an answer a refusal, or at least leaves open what it agrees to.
	refusal = wordSet(`no nope nah not don't dont doesn't isn't can't won't shouldn't never none nothing neither stop
		wait hold cancel abort enough keep leave alone way skip but later nein nicht nej ikke non pas`)
	// filler says nothing either way.
	filler = wordSet(`thanks thank you ahead it that that's this of on sounds looks going let's just then and so i with
		me to is the for now makes should be`)
)

func wordSet(text string) map[string]bool {
	words := map[string]bool{}
	for _, word := range strings.Fields(text) {
		words[word] = true
	}
	return words
}

// unproven says what is wrong with the reasons of a rule, if anything.
func unproven(r rule, said []Said, helper bool) string {
	if !helper && (r.clause.Head.Predicate.Symbol != "allow" || onlyReads(r.clause)) {
		return ""
	}
	var sources []Said // the messages of the user that are quoted and give a reason
	enough, unclear := false, ""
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
			says, agrees := readAnswer(s.Text)
			if !says && !agrees {
				unclear = s.Text
				continue
			}
			sources = append(sources, s)
			enough = enough || says
		}
		if !found {
			return fmt.Sprintf("has a quote that the user did not write: %q. Give the exact words, %d characters or more, or a whole message", q.Text, shortQuote)
		}
	}
	if len(sources) == 0 && unclear != "" {
		return fmt.Sprintf("quotes only %q, which is not clearly an agreement", unclear)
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
		// A policy can define request_mine("gh.read") or request("gh.read") itself.
		if _, ok := given[atom.Predicate]; !ok {
			return false
		}
		op, _ := words(atom.Args[0])
		return op == "gh.read" || op == "git.fetch"
	})
}

// contains reports whether quote is in text, or all of it if it is short.
func contains(text, quote string) bool {
	quote = strings.Join(strings.Fields(quote), " ")
	if n := len(quote); n > 1 && quote[0] == '"' && quote[n-1] == '"' {
		quote = strings.TrimSpace(quote[1 : n-1])
	}
	text = strings.Join(strings.Fields(text), " ")
	return quote != "" && (text == quote || utf8.RuneCountInString(quote) >= shortQuote && containsWords(text, quote))
}

// containsWords reports whether quote is in text and does not begin or end inside a word or a
// name: "push to acme/widgets" is not in "push to acme/widgets-old", nor "now we can" in "now
// we can't".
func containsWords(text, quote string) bool {
	for at := 0; ; {
		i := strings.Index(text[at:], quote)
		if i < 0 {
			return false
		}
		start, end := at+i, at+i+len(quote)
		if !joined(text[:start], text[start:]) && !joined(text[:end], text[end:]) {
			return true
		}
		_, size := utf8.DecodeRuneInString(text[start:])
		at = start + size
	}
}

// joined reports whether a word or name goes on from before to after.
func joined(before, after string) bool {
	const joints = "-_/.:@'\u2019"
	last, n := utf8.DecodeLastRuneInString(before)
	next, m := utf8.DecodeRuneInString(after)
	if strings.ContainsRune(joints, last) && n > 0 {
		last, _ = utf8.DecodeLastRuneInString(before[:len(before)-n])
	} else if strings.ContainsRune(joints, next) && m > 0 {
		next, _ = utf8.DecodeRuneInString(after[m:])
	}
	word := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '*' }
	return word(last) && word(next)
}
