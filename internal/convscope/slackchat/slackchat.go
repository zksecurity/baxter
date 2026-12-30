// Package slackchat turns one Slack thread into turns for the policy agent.
//
// Only what the owner typed in a Slack client counts. Nothing that anyone
// else wrote is passed on, not even as context: Slack does not mark a message
// that a bot changed later, so an agent could swap the question after the
// owner said yes to it.
package slackchat

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"reflect"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/slack"
	"github.com/zksecurity/baxter/internal/strictjson"
)

const (
	readTimeout = 30 * time.Second
	maxPages    = 25
	maxText     = 8 << 20
)

// Problem is why a thread cannot be used. It is safe to log.
type Problem string

func (p Problem) Error() string { return "Slack thread: " + string(p) }

const (
	Incomplete   Problem = "thread_incomplete"
	RootDeleted  Problem = "thread_root_deleted"
	WrongThread  Problem = "wrong_thread"
	EditedLate   Problem = "owner_message_edited_after_later_one"
	EditedByElse Problem = "owner_message_edited_by_another"
	Unrecognized Problem = "owner_message_not_recognized"
	WrongTeam    Problem = "owner_message_from_another_workspace"
	TwoSources   Problem = "two_conversation_sources"
)

// Code returns a reason for the log.
func Code(err error) string {
	var p Problem
	if errors.As(err, &p) {
		return string(p)
	}
	return slack.Code(err)
}

// Counts are of the last complete read. Relayed is how many messages an app
// posted under the account of the owner.
type Counts struct{ Owner, Relayed int }

// Source is one thread and the one person whose messages count in it. All of
// it comes from the operator, never from the agent.
type Source struct {
	Client                            *slack.Client
	Workspace, Owner, Channel, Thread string
	OnPage                            func(time.Duration)
	OnRead                            func(Counts, error)
}

// Turns reads the entire thread again each time. So a message that was edited
// or deleted no longer counts, and nothing is kept for when Slack fails.
func (s Source) Turns(ctx context.Context) ([]convscope.Turn, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	messages, err := s.read(ctx)
	var turns []convscope.Turn
	var counts Counts
	if err == nil {
		turns, counts, err = s.turns(messages)
	}
	if s.OnRead != nil {
		s.OnRead(counts, err)
	}
	if err != nil {
		return nil, err
	}
	return turns, nil
}

// Subagents is empty: no other thread can speak for the owner.
func (Source) Subagents(context.Context) ([]convscope.Conversation, error) { return nil, nil }

func (s Source) read(ctx context.Context) ([]slack.Message, error) {
	var out []slack.Message
	cursor, seen := "", map[string]bool{}
	for range maxPages {
		start := time.Now()
		page, err := s.Client.Replies(ctx, s.Channel, s.Thread, cursor)
		if s.OnPage != nil {
			s.OnPage(time.Since(start))
		}
		if err != nil {
			return nil, err
		}
		messages := page.Messages
		if len(out) > 0 && len(messages) > 0 && messages[0].TS == s.Thread {
			// A repeated parent must describe the same thread we started
			// reading. Its author, content and edit state may have changed.
			if !reflect.DeepEqual(messages[0], out[0]) {
				return nil, Incomplete
			}
			messages = messages[1:]
		}
		// Slack can include the parent in addition to the requested replies.
		limit := slack.PageSize
		if len(out) == 0 {
			limit++
		}
		if len(messages) == 0 || len(messages) > limit {
			return nil, Incomplete
		}
		for _, m := range messages {
			if !slack.ValidTimestamp(m.TS) || m.Type != "message" {
				return nil, Incomplete
			}
			if len(out) == 0 {
				if m.TS != s.Thread || m.ThreadTS != "" && m.ThreadTS != s.Thread {
					return nil, WrongThread
				}
				if m.Subtype == "tombstone" {
					return nil, RootDeleted
				}
			} else if m.ThreadTS != s.Thread {
				return nil, WrongThread
			} else if m.TS <= out[len(out)-1].TS { // both have the same length
				return nil, Incomplete
			}
			out = append(out, m)
		}
		next := page.Metadata.Next
		if page.HasMore != (next != "") || next != "" && seen[next] {
			return nil, Incomplete
		}
		if next == "" {
			if count := out[0].ReplyCount; count != nil && *count != len(out)-1 {
				return nil, Incomplete
			}
			if latest := out[0].LatestReply; latest != "" && out[len(out)-1].TS != latest {
				return nil, Incomplete
			}
			return out, nil
		}
		seen[next], cursor = true, next
	}
	return nil, Incomplete
}

// notRead stands for a message of anyone else. The policy agent can see that
// the owner may have answered something it does not know.
const notRead = "(Baxter does not read this message. The user did not write it.)"

func (s Source) turns(messages []slack.Message) ([]convscope.Turn, Counts, error) {
	var out []convscope.Turn
	var counts Counts
	var last time.Time // of the turns so far
	edited := ""       // when an earlier message of the owner was edited last, in seconds
	size := 0
	for _, m := range messages {
		at, _ := slack.Time(m.TS)
		if m.User != s.Owner || byApp(m) {
			if m.User == s.Owner {
				counts.Relayed++
			}
			if at.Before(last) {
				at = last
			}
			last = at
			out = append(out, convscope.Turn{Author: convscope.Other, Text: notRead, At: at})
			continue
		}
		counts.Owner++
		// What Baxter does not understand could be a withdrawal. So refuse the
		// thread and do not leave the message out.
		switch m.Subtype {
		case "", "thread_broadcast", "file_share":
		default:
			return nil, counts, Unrecognized
		}
		// Every Slack client sets an ID of its own. Slack does not promise that
		// an app cannot, so this finds an unmarked post but proves nothing.
		if m.Hidden || m.ClientID == "" {
			return nil, counts, Unrecognized
		}
		if m.Team != "" && m.Team != s.Workspace {
			return nil, counts, WrongTeam
		}
		// Slack gives only the last text. If the owner wrote something else in
		// between, neither order of the two is sure to be what the owner meant.
		if edited != "" && m.TS[:10] <= edited {
			return nil, counts, EditedLate
		}
		if e := m.Edited; e != nil {
			if e.User != s.Owner {
				return nil, counts, EditedByElse
			}
			when, ok := slack.Time(e.TS)
			if !ok || e.TS[:10] < m.TS[:10] {
				return nil, counts, Unrecognized
			}
			edited = e.TS[:10]
			// The edit can be later in its second than Slack says. It has to
			// come after an approved message that it may restrict.
			at = when.Truncate(time.Second).Add(time.Second)
		}
		if at.Before(last) {
			at = last
		}
		last = at
		text, pasted, ok := ownText(m)
		if !ok {
			return nil, counts, Unrecognized
		}
		size += len(text) + len(pasted)
		if size > maxText {
			return nil, counts, Incomplete
		}
		out = append(out, convscope.Turn{Author: convscope.Parent, Text: text, Pasted: pasted, At: at})
	}
	return out, counts, nil
}

// byApp reports whether an app posted the message. With a user token, it is
// under the account of a person.
func byApp(m slack.Message) bool {
	return m.BotID != "" || m.AppID != "" || m.DisplayAsBot || m.Subtype == "bot_message" ||
		len(m.BotProfile) > 0 && m.BotProfile.Kind() != 'n'
}

type element struct {
	Type      string         `json:"type"`
	Elements  []element      `json:"elements"`
	Text      string         `json:"text"`
	URL       string         `json:"url"`
	Name      string         `json:"name"`
	Range     string         `json:"range"`
	Fallback  string         `json:"fallback"`
	Value     string         `json:"value"`
	User      string         `json:"user_id"`
	Channel   string         `json:"channel_id"`
	UserGroup string         `json:"usergroup_id"`
	Style     jsontext.Value `json:"style"` // an object, or the kind of a list
}

// ownText separates what the owner typed from quotes, code blocks and what is
// attached, which someone else may have written. It fails for anything that it
// does not know. The blocks have the structure, unlike the text.
func ownText(m slack.Message) (own, pasted string, ok bool) {
	var typed, quoted strings.Builder
	if len(m.Blocks) == 0 && strings.TrimSpace(m.Text) != "" {
		return "", "", false
	}
	for _, raw := range m.Blocks {
		var block element
		if strictjson.Unmarshal(raw, &block) != nil || block.Type != "rich_text" {
			return "", "", false
		}
		for _, part := range block.Elements {
			out := &typed
			switch part.Type {
			case "rich_text_quote", "rich_text_preformatted":
				out = &quoted
			case "rich_text_section":
			case "rich_text_list":
				for _, item := range part.Elements {
					typed.WriteString("- ")
					if item.Type != "rich_text_section" || !inline(&typed, item.Elements) {
						return "", "", false
					}
					typed.WriteByte('\n')
				}
				continue
			default:
				return "", "", false
			}
			if !inline(out, part.Elements) {
				return "", "", false
			}
			out.WriteByte('\n')
		}
	}
	// A client can leave a quote mark as plain text.
	var lines []string
	for line := range strings.Lines(typed.String()) {
		if strings.HasPrefix(strings.TrimSpace(line), ">") {
			quoted.WriteString(line)
		} else {
			lines = append(lines, line)
		}
	}
	own = strings.TrimSpace(strings.Join(lines, ""))
	if len(m.Attachments) > 0 || len(m.Files) > 0 {
		quoted.WriteString("(Baxter did not read a file, a link preview or a shared message here.)")
	}
	return own, strings.TrimSpace(quoted.String()), true
}

func inline(out *strings.Builder, elements []element) bool {
	for _, e := range elements {
		var style struct {
			Strike bool `json:"strike"`
		}
		if len(e.Style) > 0 && strictjson.Unmarshal(e.Style, &style) != nil {
			return false
		}
		if style.Strike {
			out.WriteString("(struck out)") // the owner took it back
			continue
		}
		switch e.Type {
		case "text":
			out.WriteString(e.Text)
		case "link":
			// The label can name another address.
			if e.Text != "" && e.Text != e.URL {
				out.WriteString(e.Text + " (" + e.URL + ")")
			} else {
				out.WriteString(e.URL)
			}
		case "emoji":
			out.WriteString(":" + e.Name + ":")
		case "user":
			out.WriteString("@" + e.User)
		case "channel":
			out.WriteString("#" + e.Channel)
		case "usergroup":
			out.WriteString("@" + e.UserGroup)
		case "broadcast":
			out.WriteString("@" + e.Range)
		case "date":
			if e.Fallback == "" {
				return false
			}
			out.WriteString(e.Fallback)
		case "color":
			out.WriteString(e.Value)
		default:
			return false
		}
	}
	return true
}

// Unusable is a conversation that always fails, for a configuration that does
// not say clearly which conversation counts.
type Unusable struct {
	Problem Problem
	OnRead  func(Counts, error)
}

func (u Unusable) Turns(context.Context) ([]convscope.Turn, error) {
	if u.OnRead != nil {
		u.OnRead(Counts{}, u.Problem)
	}
	return nil, u.Problem
}

func (Unusable) Subagents(context.Context) ([]convscope.Conversation, error) { return nil, nil }
