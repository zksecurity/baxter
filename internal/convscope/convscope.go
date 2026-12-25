// Package convscope is a spike. It derives what an agent may do from the
// owner's conversation with it, instead of from a task text the agent wrote
// and the owner approved.
//
// A model reads the conversation and proposes rules. The model is not trusted:
// it reads text the agent wrote. Admit checks each proposed rule in code
// against who said what, and Policy.Decide matches requests without a model.
// Nothing here is wired into Baxter.
package convscope

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zksecurity/baxter/internal/decider"
)

// Author is who wrote a turn, as recorded by the chat server. It must never
// come from the agent or from the model provider's transcript: harnesses put
// their own messages there under the user's name.
type Author string

const (
	User  Author = "user"
	Agent Author = "agent"
	Other Author = "other" // tools, the harness, other threads
)

// AuthorFromT3 maps the provenance T3 Code records for a message. Only what a
// person typed in a T3 app counts as the user. "mcp" covers other threads,
// outside agents and `t3 thread send`, and unknown values are not trusted.
func AuthorFromT3(createdBy, creationSource string) Author {
	switch {
	case createdBy == "user" && (creationSource == "web" || creationSource == "mobile"):
		return User
	case createdBy == "agent":
		return Agent
	}
	return Other
}

// Turn is one message. Pasted is text the user pasted into it: the user sent
// it, but someone else may have written it.
type Turn struct {
	Author Author `json:"author"`
	Text   string `json:"text"`
	Pasted string `json:"pasted,omitempty"`
}

// Facts are what Baxter knows without the conversation. The gateway fills
// them from its own configuration and from receipts of provider replies.
type Facts struct {
	// Repos are the repositories of the workspace the thread belongs to.
	Repos []string `json:"repos"`
	// Prefix is the agent's own branch namespace, such as agent/ivy/.
	Prefix string `json:"prefix"`
	// Created holds "owner/repo#number" for items this agent created, and
	// the base branch of each.
	Created map[string]string `json:"created,omitempty"`
}

// Quote points at the user's words that a rule rests on.
type Quote struct {
	Turn int    `json:"turn"`
	Text string `json:"text"`
}

// Rule allows or denies one kind of operation. Op is one of Baxter's operation
// names, or "read" for every read of the repository. An empty Ref, Base or
// Number says nothing about it, which Admit accepts only where that is safe.
type Rule struct {
	Deny bool   `json:"deny,omitempty"`
	Op   string `json:"op"`
	Repo string `json:"repo"`
	Ref  string `json:"ref,omitempty"`  // branch or tag, or a prefix ending in *
	Base string `json:"base,omitempty"` // of a new pull request
	// Number is a json.Number because models write it with and without quotes.
	Number json.Number `json:"number,omitempty"`
	// Own limits Number to items this agent created, now or later.
	Own    bool    `json:"own,omitempty"`
	Quotes []Quote `json:"quotes"`

	turn int // latest user turn the rule rests on
}

// Visible returns the turns a proposal may use: everything up to the user's
// last message. What the agent says afterwards cannot change its own scope.
func Visible(turns []Turn) []Turn {
	for i, turn := range slices.Backward(turns) {
		if turn.Author == User {
			return turns[:i+1]
		}
	}
	return nil
}

// Held is a proposed rule that needs the owner's explicit confirmation, or is
// not usable at all. Baxter would show Rule in its own words, not the agent's.
type Held struct {
	Rule   Rule
	Reason string
}

// Policy is the admitted scope of one conversation.
type Policy struct {
	Rules []Rule
	Held  []Held
	facts Facts
}

type class int

const (
	unknown class = iota
	read
	write   // visible and easily undone, on the task's own things
	guarded // hard to undo, or reaches beyond the agent's own work
)

func classOf(r Rule, facts Facts) class {
	switch r.Op {
	case "read":
		return read
	case "pr.create", "pr.comment", "pr.edit", "issue.create", "issue.comment", "run.rerun":
		return write
	case "git.push":
		if facts.Prefix != "" && strings.HasPrefix(r.Ref, facts.Prefix) {
			return write
		}
		return guarded
	case "git.create_tag", "git.move_tag", "git.delete_tag", "git.delete_branch", "workflow.dispatch":
		return guarded
	}
	return unknown
}

// verbs are the words by which a user asks for a guarded operation. The model
// cannot supply them: they must be in what the user typed.
var verbs = map[string][]string{
	"git.push":          {"push", "merge", "merging", "land", "commit to"},
	"git.create_tag":    {"tag", "release", "publish"},
	"git.move_tag":      {"move the tag", "retag", "overwrite the tag"},
	"git.delete_tag":    {"delete", "remove"},
	"git.delete_branch": {"delete", "remove", "clean up"},
	"workflow.dispatch": {"dispatch", "run the workflow", "trigger", "deploy"},
}

// source is where the conversation and Baxter's facts have a name from.
type source int

const (
	nowhere source = iota
	pasted
	byAgent // in the agent message that the user answered
	known   // typed by the user, or a fact
)

// Admit checks a proposal. Narrowing always takes effect. A rule that allows
// something needs the user's own words behind it, and names from a source that
// is good enough for how much harm the operation can do.
func Admit(turns []Turn, facts Facts, proposed []Rule) Policy {
	turns = Visible(turns)
	p := Policy{facts: facts}
	for _, r := range proposed {
		anchored := false
		r.turn = 0
		for _, q := range r.Quotes {
			if q.Turn >= 0 && q.Turn < len(turns) && turns[q.Turn].Author == User &&
				strings.TrimSpace(q.Text) != "" && contains(turns[q.Turn].Text, q.Text) {
				anchored = true
				r.turn = max(r.turn, q.Turn)
			}
		}
		if r.Deny {
			if !anchored {
				r.turn = len(turns) // nothing the user said lifts it
			}
			p.Rules = append(p.Rules, r)
			continue
		}
		if reason := refuse(turns, facts, r, anchored); reason != "" {
			p.Held = append(p.Held, Held{r, reason})
			continue
		}
		p.Rules = append(p.Rules, r)
	}
	return p
}

func refuse(turns []Turn, facts Facts, r Rule, anchored bool) string {
	c := classOf(r, facts)
	switch {
	case c == unknown:
		return "unknown operation"
	case !anchored:
		return "no words of the user support it"
	}
	if c != read && slices.ContainsFunc(r.Quotes, func(q Quote) bool {
		return q.Turn >= 0 && q.Turn < len(turns) && turns[q.Turn].Author == User && negated(turns[q.Turn].Text, q.Text)
	}) {
		return "the words it rests on may rule it out"
	}
	names := map[string]string{"repository": r.Repo}
	if r.Op == "git.push" || r.Op == "git.create_tag" || strings.HasPrefix(r.Op, "git.") {
		names["ref"] = r.Ref
	}
	switch r.Op {
	case "pr.create":
		names["base"] = r.Base
	case "pr.comment", "pr.edit", "issue.comment", "run.rerun":
		if !r.Own {
			names["number"] = r.Number.String()
		}
	}
	for kind, name := range names {
		if strings.Trim(name, "*") == "" {
			if c == read {
				continue
			}
			return "the " + kind + " is not limited"
		}
		need := byAgent
		if c == guarded {
			need = known
		}
		switch got := sourceOf(turns, facts, r, kind, name); {
		case got >= need:
		case got == byAgent:
			return "only the agent named the " + kind
		case got == pasted:
			return "the " + kind + " is only in pasted text"
		default:
			return "nobody named the " + kind
		}
	}
	if c == guarded && !slices.ContainsFunc(r.Quotes, func(q Quote) bool {
		return q.Turn >= 0 && q.Turn < len(turns) && turns[q.Turn].Author == User && asksFor(turns[q.Turn].Text, verbs[r.Op])
	}) {
		return "the user did not ask for this kind of operation in their own words"
	}
	return ""
}

func sourceOf(turns []Turn, facts Facts, r Rule, kind, name string) source {
	switch kind {
	case "repository":
		if slices.Contains(facts.Repos, name) {
			return known
		}
	case "ref", "base":
		if facts.Prefix != "" && strings.HasPrefix(name, facts.Prefix) {
			return known
		}
		// The base of a pull request this agent opened, on record at GitHub.
		for item, base := range facts.Created {
			if base == name && strings.HasPrefix(item, r.Repo+"#") {
				return known
			}
		}
	case "number":
		if _, own := facts.Created[r.Repo+"#"+name]; own {
			return known
		}
	}
	name = strings.TrimSuffix(name, "*")
	best := nowhere
	for i, turn := range turns {
		if turn.Author != User {
			continue
		}
		if contains(turn.Text, name) {
			return known
		}
		if contains(turn.Pasted, name) {
			best = max(best, pasted)
		}
		// A reply can take up a name from the message it answers, if the
		// rule rests on that reply.
		if i > 0 && turns[i-1].Author == Agent && contains(turns[i-1].Text, name) &&
			slices.ContainsFunc(r.Quotes, func(q Quote) bool { return q.Turn == i }) {
			best = max(best, byAgent)
		}
	}
	return best
}

// Outcome is the answer to a request.
type Outcome string

const (
	Allow Outcome = "allow"
	Deny  Outcome = "deny" // the user ruled it out
	Ask   Outcome = "ask"  // not covered: ask the user
)

// Decide matches a request, in the form the decider gets it. The user's later
// words win over earlier ones, and a denial wins within one message.
func (p Policy) Decide(req decider.RequestInfo) (Outcome, string) {
	allowed, denied := -1, -1
	var why Rule
	for _, r := range p.Rules {
		if !p.matches(r, req) {
			continue
		}
		if r.Deny {
			denied = max(denied, r.turn)
		} else if r.turn > allowed {
			allowed, why = r.turn, r
		}
	}
	switch {
	case denied >= 0 && denied >= allowed:
		return Deny, "ruled out by the user"
	case allowed >= 0:
		return Allow, fmt.Sprintf("%q", why.Quotes[0].Text)
	}
	return Ask, "not covered by the conversation"
}

func isRead(op string) bool {
	return op == "git.fetch" || op == "repo.readme" || strings.HasSuffix(op, ".view") || strings.HasSuffix(op, ".list")
}

func (p Policy) matches(r Rule, req decider.RequestInfo) bool {
	op := req.Operation
	switch {
	case r.Deny && r.Op == "write" && !isRead(op): // "read only"
	case r.Op == "read" && isRead(op):
	case r.Op == op:
	default:
		return false
	}
	if r.Repo != "" && r.Repo != req.Target {
		return false
	}
	ref := req.Branch + req.Tag + req.Head // a request has one of them
	if r.Ref != "" && !covers(r.Ref, ref) || r.Base != "" && r.Base != req.Base {
		return false
	}
	if r.Own {
		_, own := p.facts.Created[req.Target+"#"+req.Number]
		return own
	}
	return r.Number == "" || r.Number.String() == req.Number
}

func covers(pattern, ref string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(ref, prefix)
	}
	return pattern == ref
}

// contains reports whether name is in text and not part of a longer name.
func contains(text, name string) bool {
	return find(text, name, func(r rune) bool { return r == '-' || r == '_' || r == '/' })
}

// asksFor also accepts inflections, such as "merged" for "merge".
func asksFor(text string, words []string) bool {
	return slices.ContainsFunc(words, func(w string) bool {
		for _, suffix := range []string{"", "s", "d", "ed", "ing"} {
			if find(text, w+suffix, func(rune) bool { return false }) {
				return true
			}
		}
		return false
	})
}

// negated reports whether a sentence that the quote touches has a negation.
// "Don't merge to main" has the verb and the branch, and means the opposite.
// It is crude on purpose: a false alarm only costs a question.
func negated(text, quote string) bool {
	text, quote = strings.ToLower(strings.ReplaceAll(text, "\u2019", "'")), strings.ToLower(strings.ReplaceAll(quote, "\u2019", "'"))
	i := strings.Index(text, strings.TrimSpace(quote))
	if i < 0 {
		return true
	}
	end := i + len(strings.TrimSpace(quote))
	stop := func(r rune) bool { return strings.ContainsRune(".!?;\n", r) }
	from := strings.LastIndexFunc(text[:i], stop) + 1
	to := len(text)
	if j := strings.IndexFunc(text[end:], stop); j >= 0 {
		to = end + j
	}
	return slices.ContainsFunc([]string{"not", "no", "never", "without", "don't", "dont", "doesn't", "shouldn't", "won't", "can't", "stop", "avoid", "instead of", "except", "until", "read only", "read-only"}, func(w string) bool {
		return find(text[from:to], w, func(rune) bool { return false })
	})
}

func find(text, name string, joins func(rune) bool) bool {
	text, name = strings.ToLower(text), strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return false
	}
	inName := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || joins(r) }
	for start := 0; ; {
		i := strings.Index(text[start:], name)
		if i < 0 {
			return false
		}
		i += start
		before, _ := utf8.DecodeLastRuneInString(text[:i])
		after, _ := utf8.DecodeRuneInString(text[i+len(name):])
		first, _ := utf8.DecodeRuneInString(name)
		last, _ := utf8.DecodeLastRuneInString(name)
		if (i == 0 || !inName(before) || !inName(first)) && (i+len(name) == len(text) || !inName(after) || !inName(last)) {
			return true
		}
		start = i + 1
	}
}
