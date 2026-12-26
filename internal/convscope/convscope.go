// Package convscope is a spike. Every agent has a parent: a person, or the agent
// that started it. It may do what its conversation with the parent allows, and
// never more than the parent may.
//
// A permission agent reads that conversation and writes a policy in
// Datalog, which answers yes or no. A no goes back to the permission agent,
// which widens the policy or blocks. See README.md. Nothing here is wired into Baxter.
package convscope

import (
	"strings"
	"time"
)

// Author is who wrote a turn, as recorded by the chat server. It must never
// come from the agent or from the model provider's transcript: harnesses put
// their own messages there under the user's name.
type Author string

const (
	Parent Author = "parent" // who the agent works for: a person or another agent
	Child  Author = "child"  // the agent itself
	Other  Author = "other"  // tools, the harness, other threads
)

// AuthorFromT3 maps the provenance T3 Code records for a message in a thread
// that a person started. Only what a person typed in a T3 app counts. "mcp"
// covers other threads, outside agents and `t3 thread send`, and unknown values
// are not trusted. In the thread of a subagent, the messages of the thread that
// started it count instead.
func AuthorFromT3(createdBy, creationSource string) Author {
	switch {
	case createdBy == "user" && (creationSource == "web" || creationSource == "mobile"):
		return Parent
	case createdBy == "agent":
		return Child
	}
	return Other
}

// Turn is one message. Pasted is text the parent pasted into it: the parent
// sent it, but someone else may have written it.
type Turn struct {
	Author Author `json:"author"`
	Text   string `json:"text"`
	Pasted string `json:"pasted,omitempty"`
	// At is when the chat server got the message.
	At time.Time `json:"at,omitzero"`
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
	// Used are the operations the agent has performed that are hard to undo.
	Used []Use `json:"used,omitempty"`
}

// Use is one performed operation and the number of turns there were by then.
type Use struct {
	Op   string `json:"op"`
	Repo string `json:"repo"`
	Ref  string `json:"ref"`
	Turn int    `json:"turn"`
}

func isRead(op string) bool {
	return op == "git.fetch" || op == "repo.readme" || strings.HasSuffix(op, ".view") || strings.HasSuffix(op, ".list")
}
