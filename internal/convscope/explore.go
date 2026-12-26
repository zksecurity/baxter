package convscope

import (
	"context"
	_ "embed"
	"slices"
	"strings"
	"text/template"

	"github.com/zksecurity/baxter/internal/decider"
)

// Explorer lets the permission agent learn how permissions work and what is
// configured. Everything is read-only.
//
// It shows no more than the working agent can see with `bx caps --full`.
type Explorer struct {
	Turns      []Turn // see Compact
	Latest     []Turn // what the agent wrote after them
	Total      int    // turns in the whole conversation
	Facts      Facts
	Configured map[string][]string // by kind, such as "repositories"
	Decisions  bool                // whether a policy can use covers(text)
	Key        string              // see Session
	Problem    string              // what was wrong with the last answer, if this is a second try
}

// Operation describes one operation of the rule language.
type Operation struct {
	Op      string `json:"op"`
	Effect  string `json:"effect"`
	Request string `json:"request"` // the fact that says on what
}

var effects = []Operation{
	{Op: "read", Effect: "Read everything in the repository: code, issues, pull requests, runs.", Request: "request(Op, Repo)"},
	{Op: "git.push", Effect: "Push commits to matching branches. A merge is a push to the target branch.", Request: "request(Op, Repo, Ref)"},
	{Op: "git.create_tag", Effect: "Create a tag. A version tag can start a release.", Request: "request(Op, Repo, Ref)"},
	{Op: "git.move_tag", Effect: "Point an existing tag at another commit.", Request: "request(Op, Repo, Ref)"},
	{Op: "git.delete_tag", Effect: "Delete a tag.", Request: "request(Op, Repo, Ref)"},
	{Op: "git.delete_branch", Effect: "Delete a branch.", Request: "request(Op, Repo, Ref)"},
	{Op: "pr.create", Effect: "Open a pull request.", Request: "request(Op, Repo, Head, Base)"},
	{Op: "pr.comment", Effect: "Comment on a pull request.", Request: "request_number(Op, Repo, Number)"},
	{Op: "pr.edit", Effect: "Change the title or description of a pull request.", Request: "request_number(Op, Repo, Number)"},
	{Op: "issue.create", Effect: "Open an issue.", Request: "request(Op, Repo)"},
	{Op: "issue.comment", Effect: "Comment on an issue.", Request: "request_number(Op, Repo, Number)"},
	{Op: "run.rerun", Effect: "Rerun a workflow run.", Request: "request_number(Op, Repo, Number)"},
	{Op: "workflow.dispatch", Effect: "Start a workflow. It can deploy or publish.", Request: "request(Op, Repo)"},
}

// Operations lists the operations a request can have.
func (e Explorer) Operations() []Operation { return slices.Clone(effects) }

//go:embed prompt.md
var prompt string

var instructions = template.Must(template.New("prompt").Parse(prompt))

// Instructions are the prompt of the permission agent.
func (e Explorer) Instructions() (string, error) {
	var out strings.Builder
	err := instructions.Execute(&out, e)
	return out.String(), err
}

// Notes explain how a policy runs.
func (e Explorer) Notes() []string {
	if e.Decisions {
		return append(slices.Clone(notes), coversNote)
	}
	return slices.Clone(notes)
}

var notes = []string{
	"A policy starts afresh for each request, runs for at most 50 ms and sees nothing but the facts below. An error counts as no.",
	"Every request also gives request(Op, Repo). Op is read for every read, and operation(Name) then has the exact name, such as issue.view.",
	"block() wins over allow(). A request that is neither allowed nor blocked comes to you. One that is blocked does not, until the parent writes again.",
	"read covers every view, list and fetch of a repository. A merge is a push to the target branch. A request does not say which pull request a push belongs to.",
	"created lists the working agent's own issues and pull requests, with the base branch. used lists operations it has performed, with the number of turns there were by then. Turns count from 0.",
}

const coversNote = "covers(text) asks a small model whether text, a task you describe, covers the request. It sees the text and the request, not the conversation. Use it where a rule cannot decide, at most 3 times per run. It is slower and can err: do not use it alone for what is hard to undo."

// Check runs a policy on a request, as Baxter would. The permission agent can
// correct its program this way.
func (e Explorer) Check(ctx context.Context, model Model, policy string, req decider.RequestInfo) Run {
	return Evaluate(ctx, model, policy, e.Total, e.Facts, req)
}
