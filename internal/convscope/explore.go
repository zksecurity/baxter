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
// It shows no more than the working agent can see with `bx caps --full`.
type Explorer struct {
	Turns        []Turn // see Compact
	Latest       []Turn // what the agent wrote after them
	Total        int    // turns in the whole conversation
	Facts        Facts
	Configured   map[string][]string // by kind, such as "repositories"
	Key          string              // see Session
	Whole        bool                // see Session
	command, api bool                // whether the request is to run a command or for an API, see Prompt
	named, known bool                // whether that request also has a name, and Baxter knows what its resource is called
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

// Names lists the names that requests to an API have besides their method and path.
func (e Explorer) Names() string { return namesForPolicies }

//go:embed prompt.md
var prompt string

// Instructions are the prompt of the permission agent.
func (e Explorer) Instructions() string { return prompt }

// Notes explain how a policy runs.
func (e Explorer) Notes() []string {
	out := slices.Clone(notes)
	switch {
	case e.Whole && e.api && e.named:
		out = append(out, apiNote, namedNote)
		if e.known {
			out = append(out, resourceNote)
		}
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
const wholeNote = "Here, Baxter gives access as a whole, and a request is the narrowest that it can give. So requests for ssh.exec, secret.use, cloudflare, hcloud and storage never have a command, method or path, and a rule that names one never matches: leave these arguments out. Only a request to read in a project of hcloud or storage has the method GET. Judge what kind of access it is, on what: reading, changing or running commands, on this host as this account, in this project or zone. Do not refuse because it reaches more than the task needs, such as all servers of a project for one of them. But a task that only reads does not get access that changes something, and secret.raw needs a task that says so."

// apiNote is wholeNote for one request to an API.
const apiNote = "Here, each request that the working agent sends to an API is a request of its own, with its method and path. So write rules for the methods and paths that the work needs, and use what the parent says about them, such as only reading or no deletions. Baxter checks that a request is for this project, or for this zone if it names one. A rule without a method allows every request there, such as DELETE and resetting a password. An ID in a path does not say what it stands for, and you do not see the body: if the parent asked for this kind of change there, allow it with a pattern for the ID, such as matches(P, \"/v1/servers/[0-9]+\"), and do not refuse because you cannot tell which one it is. Work that changes something also needs to read there. Do not write deny() for all but some requests: what no rule allows comes to you."

// namedNote comes after apiNote for a request that also has a name.
const namedNote = "This request also has a name, such as request(\"hcloud.server.delete\", \"ci\", \"7\"), as listed below. Both facts are the same request. Prefer rules with names, which say what is done, and leave out the ID if the work may be on any. For everything that reads in a project, use request(\"hcloud\", Project, \"GET\")."

// resourceNote comes after namedNote if Baxter looked up the resource.
const resourceNote = "resource(Name) and label(Key, Value) are what the API says about the resource with this ID. Baxter looked them up, so here you can tell which one it is. If the parent says which one the work is on, make its name a condition, such as allow() :- request(\"hcloud.server.delete\", \"ci\"), resource(\"web-1\"), and refuse the request if it is for another one. If the agent may also create or rename such resources, a name says little: use the ID then."

// commandNote is wholeNote for a request to run a command.
const commandNote = "Here, Baxter gives access as a whole, and a request is the narrowest that it can give. So requests for secret.use, cloudflare, hcloud and storage never have a method or path, and a rule that names one never matches: leave these arguments out. Only ssh.exec is different: each command is a request of its own, so allow the commands that the work needs, and use what the parent says about them, such as read-only. Without a command it asks for all commands, such as for a shell. Another command for the same work is fine too, such as with sudo or other flags. Do not write deny() for commands, unless the parent forbids that very command: what no rule allows comes to you. Judge what kind of access it is, on what: reading, changing or running commands, on this host as this account, in this project or zone. Do not refuse because it reaches more than the task needs, such as all servers of a project for one of them. But a task that only reads does not get access that changes something, and secret.raw needs a task that says so."

var notes = []string{
	"A policy starts afresh for each request, runs for at most half a second and sees nothing but the facts below. An error counts as no.",
	"A request has the arguments of its operation, and the same fact is there with fewer: request(\"git.push\", \"acme/widgets\", \"dev\") also gives request(\"git.push\", \"acme/widgets\") and request(\"git.push\"). So a rule that leaves out the last arguments allows all of them.",
	"If a request leaves out its last arguments, it asks for all of them, such as an AWS role on every resource. A rule that names a resource does not match it.",
	"For a read, operation(Name) has the exact name, such as issue.view.",
	"deny() wins over allow(). A request that is neither allowed nor denied comes to you. One that is denied does not, until the parent writes again.",
	"read covers every view, list and fetch of a repository. A merge is a push to the target branch. A request does not say which pull request a push belongs to.",
	"created lists the working agent's own issues and pull requests, with the base branch. used lists operations it has performed, with the number of turns there were by then. Turns count from 0.",
}

// Check runs a policy on a request, as Baxter would. The permission agent can
// correct its program this way.
func (e Explorer) Check(ctx context.Context, policy string, req requestinfo.RequestInfo) Run {
	return Evaluate(ctx, policy, e.Total, e.Facts, req)
}
