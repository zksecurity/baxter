package convscope

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	fewTurns        = 3       // messages kept before each of the parent
	maxOther        = 8000    // characters kept of a text the parent did not write
	maxConversation = 400_000 // hard ceiling, including the user's original words
)

// Compact bounds what an agent can contribute between user messages. Every
// user message stays word for word, with the last few messages it may answer.
// Session summarizes older exchanges separately, after screening them.
//
// What the parent has not answered yet is not part of it. So the result only
// grows when the parent writes, and the cache of the provider stays valid.
func Compact(turns []Turn) []Turn {
	var out []Turn
	start := 0 // after the last message of the parent
	for i, turn := range turns {
		if turn.Author != Parent {
			continue
		}
		out = append(out, latest(turns[start:i])...)
		turn.Pasted, turn.Cited, turn.At = ending(turn.Pasted), ending(turn.Cited), time.Time{}
		out = append(out, turn)
		start = i + 1
	}
	return out
}

// latest returns the last few messages since the parent wrote.
func latest(turns []Turn) []Turn {
	var out []Turn
	for _, turn := range slices.Backward(turns) {
		if turn.Author == Parent || len(out) == fewTurns {
			break
		}
		out = append(out, Turn{Author: turn.Author, Text: ending(turn.Text), Pasted: ending(turn.Pasted)})
	}
	slices.Reverse(out)
	return out
}

// ending keeps the end of a text, where questions usually are.
func ending(text string) string {
	r := []rune(text)
	if len(r) <= maxOther {
		return text
	}
	return fmt.Sprintf("[%d characters left out] %s", len(r)-maxOther, string(r[len(r)-maxOther:]))
}

// Saids returns the messages of the parent, without what it pasted or quoted, each with
// what it can be an answer to. It is never nil.
//
// That is only the last message before it: with one in between, a "yes" would be for that
// one. If a message was taken out there, it is for nothing.
func Saids(turns []Turn) []Said {
	out := []Said{}
	for i, turn := range turns {
		if turn.Author != Parent {
			continue
		}
		said := Said{Text: strings.TrimSpace(citeMark.ReplaceAllString(turn.Text, ""))}
		// When answering a selection, never fall back to an unrelated
		// proposal if the selection was screened or compacted away.
		if turn.Cited != "" || citeMark.MatchString(turn.Text) {
			if turn.Cited != "" && turn.Cited != removed {
				said.After = append(said.After, turn.Cited)
			}
		} else if i > 0 && turns[i-1].Author == Child && turns[i-1].Text != removed {
			said.After = append(said.After, turns[i-1].Text)
		}
		// What was left out can turn the rest around, such as "Do not". So an answer to a
		// message that is not whole is no agreement: the parent has to say it in its own words.
		said.After = slices.DeleteFunc(said.After, leftOut.MatchString)
		out = append(out, said)
	}
	return out
}

var (
	citeMark = regexp.MustCompile(`\[quote \d+\]`)
	leftOut  = regexp.MustCompile(`^\[\d+ characters left out\] `) // see ending
)

// A policy or summary can be carried forward when the conversation grows,
// but not when an earlier instruction has been edited or withdrawn.
type prefix struct {
	count  int
	digest string
}

func (p prefix) matches(turns []Turn) bool {
	return p.count == 0 || p.count <= len(turns) && p == fingerprint(turns[:p.count])
}

// Only the user advances the conversation. Recheck the entire prefix, even
// parts now represented by a summary, when detecting edits and withdrawals.
func heardFrom(turns []Turn) prefix {
	for len(turns) > 0 && turns[len(turns)-1].Author != Parent {
		turns = turns[:len(turns)-1]
	}
	return fingerprint(turns)
}

func fingerprint(turns []Turn) prefix {
	h := sha256.New()
	for _, turn := range turns {
		for _, field := range []string{string(turn.Author), turn.Text, turn.Pasted, turn.Cited} {
			fmt.Fprintf(h, "%d:", len(field))
			h.Write([]byte(field))
		}
	}
	return prefix{len(turns), string(h.Sum(nil))}
}

// expired reports whether there was a silence longer than idle since the parent
// last wrote. Then nothing is allowed until the parent writes again: neither the
// agent nor its subagents can end the silence. A message without a time is old.
func expired(turns []Turn, subagents []time.Time, idle time.Duration, now time.Time) bool {
	if idle <= 0 {
		return false
	}
	active := slices.Clone(subagents)
	for _, turn := range slices.Backward(turns) {
		if turn.Author == Parent {
			return silence(turn.At, now, active) > idle
		}
		active = append(active, turn.At)
	}
	return true // the parent never wrote
}

// silence is the longest time between from and to without anything in active.
func silence(from, to time.Time, active []time.Time) time.Duration {
	var longest time.Duration
	for _, at := range slices.SortedFunc(slices.Values(active), time.Time.Compare) {
		if at.After(from) && at.Before(to) {
			longest, from = max(longest, at.Sub(from)), at
		}
	}
	return max(longest, to.Sub(from))
}
