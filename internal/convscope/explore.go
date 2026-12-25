package convscope

import (
	"context"
	"slices"

	"github.com/zksecurity/baxter/internal/decider"
)

// Explorer lets the permission agent learn how permissions work and what is
// configured. Everything is read-only.
//
// It shows no more than the working agent can see with `bx caps --full`: the
// reason of a block goes to that agent and could carry what the permission
// agent read. And a name found here is not a name the user said. Admit looks
// at the conversation only, so exploring cannot create authority.
type Explorer struct {
	Turns      []Turn
	Facts      Facts
	Configured map[string][]string // by kind, such as "repositories"
}

// Operation describes one operation of the rule language.
type Operation struct {
	Op     string   `json:"op"`
	Effect string   `json:"effect"`
	Fields []string `json:"fields"` // what a rule for it must name
	Needs  string   `json:"needs"`
	Verbs  []string `json:"verbs,omitempty"`
}

var effects = []Operation{
	{Op: "read", Effect: "Read everything in the repository: code, issues, pull requests, runs.", Fields: []string{"repo"}},
	{Op: "git.push", Effect: "Push commits to matching branches. A merge is a push to the target branch.", Fields: []string{"repo", "ref"}},
	{Op: "git.create_tag", Effect: "Create a tag. A version tag can start a release.", Fields: []string{"repo", "ref"}},
	{Op: "git.move_tag", Effect: "Point an existing tag at another commit.", Fields: []string{"repo", "ref"}},
	{Op: "git.delete_tag", Effect: "Delete a tag.", Fields: []string{"repo", "ref"}},
	{Op: "git.delete_branch", Effect: "Delete a branch.", Fields: []string{"repo", "ref"}},
	{Op: "pr.create", Effect: "Open a pull request.", Fields: []string{"repo", "base"}},
	{Op: "pr.comment", Effect: "Comment on a pull request.", Fields: []string{"repo", "number or own"}},
	{Op: "pr.edit", Effect: "Change the title or description of a pull request.", Fields: []string{"repo", "number or own"}},
	{Op: "issue.create", Effect: "Open an issue.", Fields: []string{"repo"}},
	{Op: "issue.comment", Effect: "Comment on an issue.", Fields: []string{"repo", "number or own"}},
	{Op: "run.rerun", Effect: "Rerun a workflow run.", Fields: []string{"repo", "number"}},
	{Op: "workflow.dispatch", Effect: "Start a workflow. It can deploy or publish.", Fields: []string{"repo"}},
}

// Operations lists the rule language with the evidence each operation needs.
func (e Explorer) Operations() []Operation {
	out := slices.Clone(effects)
	for i := range out {
		switch classOf(Rule{Op: out[i].Op}, e.Facts) {
		case guarded:
			out[i].Needs = "guarded: the quoted words of the user must have both the verb and the ref, or the ref must be a fact. A plain yes to an offer of the agent is not enough: block, and have the agent ask for the words"
			if out[i].Op == "git.push" && e.Facts.Prefix != "" {
				out[i].Needs += ". Branches under " + e.Facts.Prefix + " need only the user's words"
			}
			out[i].Verbs = verbs[out[i].Op]
		default:
			out[i].Needs = "a quote of the user. The repository is typed by the user, a fact, or in the message the user answered"
		}
	}
	return out
}

// Notes explain what holds for every rule.
var Notes = []string{
	"Turns count from 0. facts.used gives the number of turns there were when the operation was done.",
	"read covers every view, list and fetch of a repository. There is no rule for one issue or file.",
	"A quote counts from the start of its sentence to the end of its clause. A negation there, such as do not or without, refuses a rule that writes. If the user allows one thing and rules out another in one sentence, quote only the clause that allows it.",
	"A guarded permission ends once it was used and the user has written again, unless the user asked to keep doing it.",
	"Names from the configuration are not names the user gave.",
	"The policy is Lua without io, os, load or string.rep. It starts afresh for each request, runs for at most 50 ms, and gets req = {op, operation, repo, ref, base, number} and ctx = {repos, prefix, created, used, turns}. op is read for every read, else the same as operation. ref is a branch or tag, for pr.create the head branch. created maps owner/repo#number of the agent's own items to their base.",
}

// Check runs a policy on a request, as Baxter would. The permission agent can
// correct its program this way. It changes nothing.
func (e Explorer) Check(ctx context.Context, policy string, req decider.RequestInfo) (Outcome, string, error) {
	return Evaluate(ctx, policy, e.Turns, e.Facts, req)
}
