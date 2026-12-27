// Package convscope is a spike. Every agent has a parent: a person, or the agent
// that started it. It may do what its conversation with the parent allows, and
// never more than the parent may.
//
// A permission agent reads that conversation and writes a policy in
// Datalog, which answers yes or no. A no goes back to the permission agent,
// which widens the policy or denies. See README.md. Baxter only tries it out, in internal/shadow.
package convscope

import (
	"context"
	"slices"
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

// Conversation is what an agent and its parent wrote to each other. Each chat
// program has its own way to get it: t3chat has that of T3 Code.
//
// It must come from the server of the chat program and not from the agent, which
// could otherwise write its own permission.
type Conversation interface {
	// Turns returns all messages, or an error if any is missing.
	Turns(ctx context.Context) ([]Turn, error)
	// Subagents returns the conversations with the agents that this one started.
	Subagents(ctx context.Context) ([]Conversation, error)
}

// Turn is one message. Pasted is text the parent pasted into it: the parent
// sent it, but someone else may have written it.
type Turn struct {
	Author Author `json:"author"`
	Text   string `json:"text"`
	Pasted string `json:"pasted,omitempty"`
	// Cited is text of the child that the parent selected, to say something about it. In
	// Text, "[quote 1]" is where the first one belongs, which starts with that here.
	Cited string `json:"cited,omitempty"`
	// At is when the chat server got the message.
	At time.Time `json:"at,omitzero"`
}

// Intent is a text that the agent wrote and the parent approved. It adds to the
// conversation, and does not replace it.
type Intent struct {
	Text string
	At   time.Time // of the approval
}

// withIntents puts each intent in the conversation where it was approved, as a message of
// the parent: by approving it, the parent said it. What the parent writes later can change
// what it allowed, and so can what it writes at the same moment.
func withIntents(turns []Turn, intents []Intent) []Turn {
	out := slices.Clone(turns)
	for _, intent := range slices.Backward(intents) { // so that equal times keep their order
		i := len(out)
		for i > 0 && !out[i-1].At.Before(intent.At) {
			i--
		}
		out = slices.Insert(out, i, Turn{Author: Parent, Text: intent.Text, At: intent.At})
	}
	return out
}

// Facts are what Baxter knows without the conversation. The gateway fills
// them from its own configuration and from receipts of provider replies.
type Facts struct {
	// Repos are the repositories of the workspace the thread belongs to.
	Repos []string `json:"repos"`
	// Agent is the name of the agent, which a policy can use as {agent}.
	Agent string `json:"agent,omitempty"`
	// Created holds "owner/repo#number" for items this agent created, and
	// the base branch of each.
	Created map[string]string `json:"created,omitempty"`
	// Used are the operations the agent has performed that are hard to undo.
	Used []Use `json:"used,omitempty"`
}

// Said is a message of the parent, and what of the child it can be an answer to: the
// message right before it, and what the parent quoted. See CheckQuotes.
type Said struct {
	Text  string
	After []string
}

// Use is one performed operation and the number of turns there were by then.
type Use struct {
	Op   string `json:"op"`
	Repo string `json:"repo"`
	Ref  string `json:"ref"`
	Turn int    `json:"turn"`
}
