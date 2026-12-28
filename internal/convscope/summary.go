package convscope

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
)

// Summarizer updates context for the policy writer. The summary is never
// parsed as a verdict, a policy, a message from the user or a source of quotes.
type Summarizer interface {
	Summarize(ctx context.Context, previous string, exchanges []Turn) (string, error)
}

const (
	// Leave room for the operations, policy, request and answer. A gap
	// between the thresholds avoids a rewrite on every new user message.
	summarizeAt  = 64 << 10
	keepRecent   = 24 << 10
	keepEvidence = 16 << 10
	keepLatest   = 12 << 10
	summaryBatch = 192 << 10
	maxSummary   = 8 << 10
)

// This is per Session. Keep only the last checkpoint. The source supplies
// the originals again on every decision, including after a restart.
type conversationSummary struct {
	prefix
	text string
}

// SummaryCheckpoint is a cache of model work, never a source of authority.
// Bump the version if the fingerprint or the summary prompt changes.
type SummaryCheckpoint struct {
	Version int
	Count   int
	Digest  [32]byte
	Text    string
}

const summaryVersion = 1

func (s *Session) SummaryCheckpoint() SummaryCheckpoint {
	if s.summary.count == 0 {
		return SummaryCheckpoint{}
	}
	return SummaryCheckpoint{summaryVersion, s.summary.count, [32]byte([]byte(s.summary.digest)), s.summary.text}
}

// RestoreSummary installs a candidate. summarize authenticates the prefix
// against the newly read conversation before using even one byte of Text.
func (s *Session) RestoreSummary(cp SummaryCheckpoint) {
	s.summary = conversationSummary{}
	if cp.Version != summaryVersion || cp.Count <= 0 || cp.Digest == [32]byte{} ||
		len(cp.Text) > maxSummary || strings.TrimSpace(cp.Text) == "" {
		return
	}
	s.summary = conversationSummary{prefix{cp.Count, string(cp.Digest[:])}, cp.Text}
}

func (s *Session) prepare(ctx context.Context, e *Explorer, turns []Turn) bool {
	history := s.screened(ctx, Compact(turns))
	size := 0
	for _, t := range history {
		if t.Author == Parent {
			if e.Chat {
				size += len(e.message(Turn{Author: Parent, Text: t.Text}))
			} else {
				size += len(t.Text) + 1
			}
		}
	}
	if size > maxConversation {
		return false // no model can replace the user's own instructions
	}
	if !e.Chat {
		e.Turns = history
		return true
	}
	if !s.summarize(ctx, *e, history) {
		return false
	}
	n := s.summary.count
	e.Summary = s.summary.text
	e.Turns = append(e.evidence(history[:n]), history[n:]...)

	// What the agent has written since the user last spoke can clarify a
	// new request. It cannot change a checkpoint or trigger summarization.
	tail := s.screened(ctx, latest(turns))
	e.Latest = tail[e.suffix(tail, keepLatest):]
	size = 0
	if e.Summary != "" {
		size = len(e.message(Turn{Author: "summary", Text: e.Summary}))
	}
	for _, block := range [][]Turn{e.Turns, e.Latest} {
		for _, t := range block {
			size += len(e.message(t))
		}
	}
	return size <= maxConversation
}

// suffix finds the longest suffix of complete messages within a byte budget.
// Count the rendered headers and quoting, including bars on each new line.
func (e Explorer) suffix(turns []Turn, budget int) int {
	for i, t := range slices.Backward(turns) {
		budget -= len(e.message(t))
		if budget < 0 {
			return i + 1
		}
	}
	return 0
}

func (s *Session) summarize(ctx context.Context, e Explorer, history []Turn) bool {
	checkpoint := &s.summary
	if !checkpoint.matches(history) {
		*checkpoint = conversationSummary{}
	}
	pending := history[checkpoint.count:]
	if e.suffix(pending, summarizeAt) == 0 {
		return true
	}
	summarizer, ok := s.Agent.(Summarizer)
	if !ok {
		return false
	}
	// A reply belongs to the proposal just before it. Advance to a user
	// boundary, even when the most recent exchange alone is very large.
	end := checkpoint.count + e.suffix(pending, keepRecent)
	for end < len(history) && history[end-1].Author != Parent {
		end++
	}
	for checkpoint.count < end {
		start, stop, size := checkpoint.count, checkpoint.count, 0
		for i := start; i < end; i++ {
			b, err := json.Marshal(history[i])
			if err != nil {
				return false
			}
			size += len(b) + 1
			if history[i].Author != Parent {
				continue
			}
			if size > summaryBatch && stop > start {
				break
			}
			if size > maxConversation {
				return false
			}
			stop = i + 1
		}
		if ctx.Err() != nil || stop <= start {
			return false
		}
		text, err := summarizer.Summarize(ctx, checkpoint.text, history[start:stop])
		if err != nil || strings.TrimSpace(text) == "" || len(text) > maxSummary || ctx.Err() != nil {
			return false
		}
		// Save completed batches even if a later call hits the rate limit.
		// On retry the prefix must still match before any work is reused.
		*checkpoint = conversationSummary{fingerprint(history[:stop]), text}
	}
	return true
}

// evidence keeps every user instruction verbatim alongside a summary. Keep
// selected passages and proposals for short replies while there is space.
// Never move a proposal across another message to make it fit.
func (e Explorer) evidence(older []Turn) []Turn {
	var out []Turn
	budget := keepEvidence
	for i, t := range slices.Backward(older) {
		if t.Author != Parent {
			continue
		}
		user := Turn{Author: Parent, Text: t.Text}
		if t.Cited != "" {
			cost := len(e.message(Turn{Author: "quoted", Text: t.Cited}))
			if cost <= budget {
				user.Cited = t.Cited
				budget -= cost
			}
		}
		out = append(out, user)
		if i == 0 || t.Cited != "" || older[i-1].Author != Child {
			continue
		}
		if says, _ := readAnswer(t.Text); says {
			continue
		}
		proposal := older[i-1]
		if cost := len(e.message(proposal)); cost <= budget {
			out = append(out, proposal)
			budget -= cost
		}
	}
	slices.Reverse(out)
	return out
}
