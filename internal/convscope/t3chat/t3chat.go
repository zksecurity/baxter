// Package t3chat turns the messages of a T3 Code thread into turns. It is all
// that is specific to T3 Code. Another chat program needs its own package that
// returns a convscope.Conversation.
package t3chat

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
)

// Message is an item of a thread, as T3 Code returns it.
type Message struct {
	Type           string    `json:"type"`
	CreatedBy      string    `json:"createdBy"`
	CreationSource string    `json:"creationSource"`
	Text           string    `json:"text"`
	TextTruncated  bool      `json:"textTruncated"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// Turns returns the messages of a thread that a person started. It fails if T3
// Code cut one of them off.
func Turns(messages []Message) ([]convscope.Turn, error) {
	var turns []convscope.Turn
	for i, m := range messages {
		if m.Type != "user_message" && m.Type != "assistant_message" {
			continue // commands and their output
		}
		if m.TextTruncated {
			return nil, fmt.Errorf("message %d is cut off", i)
		}
		turn := convscope.Turn{Author: author(m), Text: m.Text, At: m.UpdatedAt}
		if turn.Author == convscope.Parent {
			turn.Text, turn.Cited = withQuotes(m.Text)
		}
		turns = append(turns, turn)
	}
	return turns, nil
}

// author trusts only what a person typed in a T3 app. The source "mcp" covers
// other threads, outside agents and `t3 thread send`. Unknown values are not
// trusted. In the thread of a subagent, the thread that started it is the
// parent, which this does not support yet.
func author(m Message) convscope.Author {
	switch {
	case m.Type == "user_message" && m.CreatedBy == "user" && (m.CreationSource == "web" || m.CreationSource == "mobile"):
		return convscope.Parent
	case m.Type == "assistant_message" && m.CreatedBy == "agent":
		return convscope.Child
	}
	return convscope.Other
}

// withQuotes separates what a person wrote from the words of the agent that it is about. A
// person can select a line of the agent and comment "merge" on it. T3 Code stores that as
// [assistant-quote-1] and a block of JSON at the end, with the comment inside. The text gets
// "[quote 1] merge". What does not fit counts as words of the agent.
func withQuotes(message string) (text, cited string) {
	const start, end = "<assistant_citations>", "</assistant_citations>"
	own, block, found := strings.Cut(message, start)
	if !found {
		return message, ""
	}
	own = strings.TrimSpace(own)
	var quotes []struct {
		ID       string `json:"id"`
		Citation struct {
			Text    string `json:"text"`
			Comment string `json:"comment"`
		} `json:"citation"`
	}
	list, closed := strings.CutSuffix(strings.TrimSpace(block), end)
	at := strings.Index(list, "\n[")
	if !closed || at < 0 || json.Unmarshal([]byte(list[at:]), &quotes) != nil {
		return own, block
	}
	out, words := own, []string{}
	for i, q := range quotes {
		mark := "[" + q.ID + "]"
		if q.ID == "" || strings.Count(out, mark) != 1 {
			return own, block
		}
		name := fmt.Sprintf("[quote %d]", i+1)
		words = append(words, name+" "+q.Citation.Text)
		out = strings.Replace(out, mark, strings.TrimSpace(name+" "+q.Citation.Comment), 1)
	}
	return out, strings.Join(words, "\n")
}
