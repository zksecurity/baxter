package convscope

import (
	"context"
	"slices"

	"github.com/zksecurity/baxter/internal/decider"
)

// Explorer lets the permission agent learn how permissions work and what is
// configured. Everything is read-only.
//
// It shows no more than the working agent can see with `bx caps --full`.
type Explorer struct {
	Turns      []Turn
	Facts      Facts
	Configured map[string][]string // by kind, such as "repositories"
}

// Operation describes one operation of the rule language.
type Operation struct {
	Op     string   `json:"op"`
	Effect string   `json:"effect"`
	Fields []string `json:"fields"` // of req that say on what
}

var effects = []Operation{
	{Op: "read", Effect: "Read everything in the repository: code, issues, pull requests, runs.", Fields: []string{"repo"}},
	{Op: "git.push", Effect: "Push commits to matching branches. A merge is a push to the target branch.", Fields: []string{"repo", "ref"}},
	{Op: "git.create_tag", Effect: "Create a tag. A version tag can start a release.", Fields: []string{"repo", "ref"}},
	{Op: "git.move_tag", Effect: "Point an existing tag at another commit.", Fields: []string{"repo", "ref"}},
	{Op: "git.delete_tag", Effect: "Delete a tag.", Fields: []string{"repo", "ref"}},
	{Op: "git.delete_branch", Effect: "Delete a branch.", Fields: []string{"repo", "ref"}},
	{Op: "pr.create", Effect: "Open a pull request.", Fields: []string{"repo", "base"}},
	{Op: "pr.comment", Effect: "Comment on a pull request.", Fields: []string{"repo", "number"}},
	{Op: "pr.edit", Effect: "Change the title or description of a pull request.", Fields: []string{"repo", "number"}},
	{Op: "issue.create", Effect: "Open an issue.", Fields: []string{"repo"}},
	{Op: "issue.comment", Effect: "Comment on an issue.", Fields: []string{"repo", "number"}},
	{Op: "run.rerun", Effect: "Rerun a workflow run.", Fields: []string{"repo", "number"}},
	{Op: "workflow.dispatch", Effect: "Start a workflow. It can deploy or publish.", Fields: []string{"repo"}},
}

// Operations lists the operations a request can have.
func (e Explorer) Operations() []Operation { return slices.Clone(effects) }

// Notes explain how a policy runs.
var Notes = []string{
	"A policy starts afresh for each request, runs for at most 50 ms and sees nothing but the values below. An error counts as no.",
	"op is read for every read, else the same as operation. ref is a branch or tag, and for pr.create the head branch. base is the target of a new pull request.",
	"read covers every view, list and fetch of a repository. A merge is a push to the target branch. A request does not say which pull request a push belongs to.",
	"created lists the working agent's own issues and pull requests, with the base branch. used lists operations it has performed, with the number of turns there were by then. Turns count from 0.",
	"covers(text) asks a small model whether text, a task you describe, covers the request. It sees the text and the request, not the conversation. Use it where a rule cannot decide, at most 3 times per run. It is slower and can err: do not use it alone for what is hard to undo.",
}

// Check runs a policy on a request, as Baxter would. The permission agent can
// correct its program this way.
func (e Explorer) Check(ctx context.Context, model Model, language Language, policy string, req decider.RequestInfo) Run {
	return Evaluate(ctx, model, language, policy, len(e.Turns), e.Facts, req)
}
