package convscope

import (
	"context"
	_ "embed"
	"fmt"
	"slices"
	"strings"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

// Explorer lets the permission agent learn how permissions work and what is
// configured. Everything is read-only.
//
// It shows no more than the agent can see with `bx caps --full`.
type Explorer struct {
	Library      *Library
	Summary      string // untrusted context for older exchanges, never quote evidence
	Turns        []Turn // original messages retained for the policy decision
	Latest       []Turn // what the agent wrote after them
	Facts        Facts
	Configured   map[string][]string // by kind, such as "repositories"
	Key          string              // see Session
	Whole        bool                // see Session
	Chat         bool                // whether there is a conversation, and not only intents
	command, api bool                // whether the request is to run a command or for an API, see Prompt
	Problem      string              // what was wrong with the last answer, if this is a second try
}

// Operations lists the operations a request can have, one on each line.
func (e Explorer) Operations() string {
	var out strings.Builder
	for _, op := range operations {
		fmt.Fprintf(&out, "- `%s`: %s\n", op, op.Effect)
	}
	return out.String()
}

//go:embed prompt.md
var prompt string

// Instructions are the prompt of the permission agent. Without a conversation it has only what
// there is to know about an intent.
func (e Explorer) Instructions() string {
	var out strings.Builder
	kind := ""
	for line := range strings.Lines(prompt) {
		switch strings.TrimSpace(line) {
		case "<!-- conversation -->":
			kind = "conversation"
		case "<!-- intent -->":
			kind = "intent"
		case "<!-- end -->":
			kind = ""
		default:
			if kind == "" || e.Chat == (kind == "conversation") {
				out.WriteString(line)
			}
		}
	}
	return out.String()
}

// Notes explain how a policy runs.
func (e Explorer) Notes() []string {
	out := slices.Clone(notes)
	switch {
	case e.Whole && e.api:
		out = append(out, apiNote)
	case e.Whole && e.command:
		out = append(out, commandNote)
	case e.Whole:
		out = append(out, wholeNote)
	}
	return out
}

// A request gets only the note that is for it, as what a model reads about one kind of access
// can change how strict it is with the others.
const wholeNote = "Here, Baxter gives access as a whole, and a request is the narrowest that it can give. So requests for ssh.exec, secret.use, hcloud and storage never have a command, method or path, and a rule that names one never matches: leave these arguments out. Only a request to read in a project of hcloud or storage has the method GET. Judge what kind of access it is, on what: reading, changing or running commands, on this host as this account, in this project or zone. Do not refuse because it reaches more than the task needs, such as all servers of a project for one of them. But a task that only reads does not get access that changes something, and secret.raw needs a task that says so."

// apiNote is wholeNote for one request to an API.
const apiNote = "Here, each request that the agent sends to an API is a request of its own, with its method and path. So write rules for the methods and paths that the work needs, and use what the user says about them, such as only reading or no deletions. Baxter checks that a request is for this project, or for this zone if it names one. A rule without a method allows every request there, such as DELETE and resetting a password. An ID in a path does not say what it stands for, and you do not see the body: if the user asked for this kind of change there, allow it with a pattern for the ID, such as matches(P, \"/v1/servers/[0-9]+\"), and do not refuse because you cannot tell which one it is. Work that changes something also needs to read there. Do not write deny() for all but some requests: what no rule allows comes to you."

// commandNote is wholeNote for a request to run a command.
const commandNote = "Here, Baxter gives access as a whole, and a request is the narrowest that it can give. So requests for secret.use, hcloud and storage never have a method or path, and a rule that names one never matches: leave these arguments out. Only ssh.exec is different: each command is a request of its own, so allow the commands that the work needs, and use what the user says about them, such as read-only. Without a command it asks for all commands, such as for a shell. Another command for the same work is fine too, such as with sudo or other flags. Do not write deny() for commands, unless the user forbids that very command: what no rule allows comes to you. Judge what kind of access it is, on what: reading, changing or running commands, on this host as this account, in this project or zone. Do not refuse because it reaches more than the task needs, such as all servers of a project for one of them. But a task that only reads does not get access that changes something, and secret.raw needs a task that says so."

var notes = []string{
	"A policy starts afresh for each request, runs for at most half a second and sees nothing but the facts below. An error counts as no.",
	"A request has the arguments of its operation, and the same fact is there with fewer: request(\"git.push\", \"github.com/acme/widgets\", \"dev\") also gives request(\"git.push\", \"github.com/acme/widgets\") and request(\"git.push\"). So a rule that leaves out the last arguments allows all of them.",
	"If a request leaves out its last arguments, it asks for all of them, such as an AWS role on every resource. A rule that names a resource does not match it.",
	"For a read, operation(Name) has the exact name, such as gh.issue.view.",
	"deny() wins over allow(). A request that is neither allowed nor denied comes to you. One that is denied does not, until the user writes again.",
	"gh.read covers GitHub API reads of owner/repo. For Git use host/owner/repo, including the host even on GitHub. Baxter uses lowercase Git paths on all hosts. git.fetch is needed to clone or fetch. A merge is a push to the target branch. A request does not say which pull request a push belongs to.",
}

// Check runs a policy on a request, as Baxter would. The permission agent can
// correct its program this way.
func (e Explorer) Check(ctx context.Context, policy string, req requestinfo.RequestInfo) Run {
	program, err := e.Library.Expand(policy)
	if err != nil {
		return Run{Error: err.Error()}
	}
	return Evaluate(ctx, program, e.Facts, req)
}
