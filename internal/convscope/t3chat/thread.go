package t3chat

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/zksecurity/baxter/internal/convscope"
)

var errIncomplete = errors.New("wrong, changing or incomplete T3 thread")

type threadPage struct {
	Thread struct {
		ID        string    `json:"threadId"`
		MovedTo   *struct{} `json:"movedTo"`
		Archived  bool      `json:"archived"`
		Settled   bool      `json:"settled"`
		UpdatedAt time.Time `json:"updatedAt"`
	} `json:"thread"`
	Items        []threadItem `json:"items"`
	HasMore      *bool        `json:"hasMore"`
	NextPosition *int         `json:"nextPosition"`
}

type threadItem struct {
	itemMetadata
	Position   *int    `json:"position"`
	Text       *string `json:"text"`
	Truncated  bool    `json:"textTruncated"`
	NextOffset *int    `json:"nextTextOffset"`
}

// All these fields must remain the same across text continuations.
type itemMetadata struct {
	ID           string    `json:"itemId"`
	MessageID    string    `json:"messageId"`
	Type         string    `json:"type"`
	CreatedBy    string    `json:"createdBy"`
	Source       string    `json:"creationSource"`
	Visibility   string    `json:"visibility"`
	SenderThread string    `json:"senderThreadId"`
	SourceThread string    `json:"sourceThreadId"`
	Subagent     string    `json:"subagentId"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

type pageReader func(context.Context, map[string]any) (threadPage, error)

// Cursor is the last fully checked sequence from a single T3 thread.
// Positions are T3 activity positions, not indexes into the message list.
// Stored items are immutable. Never advance on a partial or failed read.
type Cursor struct {
	Format   int
	ThreadID string
	Items    []cursorItem
}

// Earlier cursors erased the author when T3 reported the local thread as
// the source. Reload the full thread once, including messages before the overlap.
const cursorFormat = 1

func (c *Cursor) current(id string) bool {
	return c != nil && c.Format == cursorFormat && c.ThreadID == id
}

type cursorItem struct {
	ID            string
	Position      int
	Message       Message
	UnknownSource bool `json:",omitempty"`
}

// UserMessageCounts distinguishes an empty conversation from unexpected
// attribution. Only aggregate counts go to the log. They never affect policy.
func (c Cursor) UserMessageCounts() (total, direct, unknown int) {
	for _, item := range c.Items {
		if item.Message.Type != "user_message" {
			continue
		}
		total++
		if author(item.Message) == convscope.Parent {
			direct++
		}
		if item.UnknownSource {
			unknown++
		}
	}
	return
}

func (i itemMetadata) unknownSource() bool {
	return i.Type == "user_message" && (!slices.Contains([]string{"agent", "user", "system"}, i.CreatedBy) ||
		!slices.Contains([]string{"web", "mobile", "server", "mcp", "provider"}, i.Source) ||
		!slices.Contains([]string{"", "local", "inherited", "synthetic"}, i.Visibility))
}

// Refresh the tail in place while checking the saved message positions.
// T3 has no prefix version. Instructions older than this window are
// append-only: withdraw them with a new user message.
const overlap = 8

// A fixed reason can go in diagnostics without recording any message data.
type rewind string

func (r rewind) Error() string { return "T3 message cursor no longer matches: " + string(r) }

func readThread(ctx context.Context, id string, read pageReader, cursor *Cursor, onRewind func(string)) ([]convscope.Turn, error) {
	calls := 0
	get := func(args map[string]any) (threadPage, error) {
		calls++
		if calls > 512 || ctx.Err() != nil {
			return threadPage{}, errIncomplete
		}
		args["threadId"], args["view"], args["runLimit"], args["maxCharsPerItem"] = id, "messages", 1, 20000
		page, err := read(ctx, args)
		if err != nil {
			return threadPage{}, err
		}
		t := page.Thread
		if len(page.Items) > 100 || id == "" || t.ID != id || t.MovedTo != nil || t.Archived || t.Settled || page.Items == nil || page.HasMore == nil {
			return threadPage{}, errIncomplete
		}
		return page, nil
	}

	var prior Cursor
	if cursor.current(id) && len(cursor.Items) > overlap {
		prior = *cursor
	}
	items, changed, err := readSnapshot(get, prior)
	if reason, ok := err.(rewind); ok {
		if onRewind != nil {
			onRewind(string(reason))
		}
		prior = Cursor{}
		items, changed, err = readSnapshot(get, prior)
	}
	if err != nil {
		return nil, err
	}
	if changed {
		// Tool activity can advance thread.updatedAt without a new
		// message. Verify the entire sequence once more, with the same
		// deadline and total call budget. Never combine two versions.
		again, _, err := readSnapshot(get, prior)
		if err != nil || !slices.Equal(items, again) {
			return nil, errIncomplete
		}
	}
	messages := make([]Message, len(items))
	for i, item := range items {
		messages[i] = item.Message
	}
	turns, err := Turns(messages)
	if err == nil && cursor != nil && (!cursor.current(id) || !slices.Equal(cursor.Items, items)) {
		*cursor = Cursor{Format: cursorFormat, ThreadID: id, Items: items}
	}
	return turns, err
}

func readSnapshot(get func(map[string]any) (threadPage, error), prior Cursor) ([]cursorItem, bool, error) {
	// T3's default page is the newest one and may report hasMore=false
	// even if there are older messages. Positions include hidden tool work.
	position, size := -1, 0
	var started, previous time.Time
	var last itemMetadata
	var firstChunk string
	var multi bool
	seen := map[string]bool{}
	keep := max(0, len(prior.Items)-overlap)
	messages := slices.Clone(prior.Items[:keep])
	for _, item := range messages {
		seen[item.ID] = true
		previous = item.Message.UpdatedAt
		position = item.Position
		size += len(item.Message.Text)
	}
	for {
		page, err := get(map[string]any{"afterPosition": position, "limit": 100})
		if err != nil {
			return nil, false, err
		}
		if started.IsZero() {
			started = page.Thread.UpdatedAt
			if started.IsZero() {
				return nil, false, errIncomplete
			}
		}
		if len(page.Items) == 0 && !*page.HasMore && len(messages) < len(prior.Items) {
			return nil, false, rewind("message_missing")
		}
		if len(page.Items) == 0 && (*page.HasMore || position >= 0) {
			return nil, false, errIncomplete
		}
		for _, item := range page.Items {
			if item.ID == "" || seen[item.ID] || item.Position == nil || *item.Position <= position ||
				item.Type != "user_message" && item.Type != "assistant_message" || item.UpdatedAt.IsZero() ||
				item.CreatedBy == "" || item.Source == "" {
				return nil, false, errIncomplete
			}
			seen[item.ID] = true
			last = item.itemMetadata
			position = *item.Position
			var text strings.Builder
			offset := 0
			for {
				if item.Text == nil {
					return nil, false, errIncomplete
				}
				if offset == 0 {
					firstChunk = *item.Text
				}
				size += len(*item.Text)
				if size > maxThreadBytes {
					return nil, false, errIncomplete
				}
				text.WriteString(*item.Text)
				if !item.Truncated {
					if item.NextOffset != nil || offset > 0 && *item.Text == "" {
						return nil, false, errIncomplete
					}
					break
				}
				// T3 text offsets count JavaScript UTF-16 code units.
				for _, r := range *item.Text {
					offset += utf16.RuneLen(r)
				}
				if *item.Text == "" || item.NextOffset == nil || *item.NextOffset != offset {
					return nil, false, errIncomplete
				}
				multi = true
				more, err := get(map[string]any{"itemId": last.ID, "textOffset": offset})
				if err != nil {
					return nil, false, err
				}
				if *more.HasMore || len(more.Items) != 1 {
					return nil, false, errIncomplete
				}
				item = more.Items[0]
				if item.Position == nil || *item.Position != position || item.itemMetadata != last {
					return nil, false, errIncomplete
				}
			}
			m := Message{Type: item.Type, CreatedBy: item.CreatedBy, CreationSource: item.Source, Text: text.String(), UpdatedAt: item.UpdatedAt}
			// Provider replies can be timestamped slightly before the
			// message that prompted them. Never move a user instruction.
			if m.UpdatedAt.Before(previous) {
				if m.Type != "assistant_message" || m.CreatedBy != "agent" || m.CreationSource != "provider" || previous.Sub(m.UpdatedAt) > time.Second {
					if len(messages) < len(prior.Items) {
						return nil, false, rewind("time_order_changed")
					}
					return nil, false, errIncomplete
				}
				m.UpdatedAt = previous
			}
			previous = m.UpdatedAt
			// T3 can omit the source on local messages or name the thread
			// we just verified. A sender, subagent or nonlocal visibility
			// still marks a relayed message, even if the source matches.
			foreign := item.SourceThread != "" && item.SourceThread != page.Thread.ID
			if foreign || item.Visibility != "" && item.Visibility != "local" || item.SenderThread != "" || item.Subagent != "" {
				m.CreatedBy = "system"
			}
			next := cursorItem{ID: item.ID, Position: position, Message: m, UnknownSource: item.unknownSource()}
			// The overlap comes from this read, including changes to text or
			// attribution. Only a shifted boundary calls the prefix into question.
			// The thread item count also includes unrelated tool activity.
			if i := len(messages); i < len(prior.Items) {
				if old := prior.Items[i]; old.ID != next.ID || old.Position != next.Position {
					return nil, false, rewind("position_changed")
				}
			}
			messages = append(messages, next)
		}
		if page.NextPosition != nil && *page.NextPosition != position || *page.HasMore && page.NextPosition == nil {
			return nil, false, errIncomplete
		}
		if !*page.HasMore {
			if len(messages) < len(prior.Items) {
				return nil, false, rewind("message_missing")
			}
			break
		}
		multi = true
	}
	if multi {
		// Continuation pages carry only a thread ID. Check the full
		// metadata and tail again before using a multi-page snapshot.
		end, err := get(map[string]any{"limit": 1})
		if err != nil {
			return nil, false, err
		}
		if end.Thread.UpdatedAt.IsZero() || *end.HasMore || len(end.Items) != 1 ||
			end.Items[0].Text == nil || *end.Items[0].Text != firstChunk ||
			end.Items[0].Position == nil || *end.Items[0].Position != position || end.Items[0].itemMetadata != last {
			return nil, false, errIncomplete
		}
		return messages, !end.Thread.UpdatedAt.Equal(started), nil
	}
	return messages, false, nil
}
