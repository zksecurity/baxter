package convscope

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"time"
)

const (
	fewTurns        = 3       // messages kept before each of the parent
	maxOther        = 8000    // characters kept of a text the parent did not write
	maxConversation = 400_000 // bytes, some 100k tokens; a longer one is refused, not cut
)

// Compact selects what the permission agent reads. That is not to save space, which
// is rarely short, but so that the agent cannot argue its case. Every message of the
// parent stays word for word: that is the permission. Before it come the last few
// messages that it may answer, without which a "yes" means nothing. No model
// summarizes anything, as a mistake in a summary would change the permission.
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
		turn.Pasted, turn.At = ending(turn.Pasted), time.Time{}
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

// Saids returns the messages of the parent, without what it pasted, each with
// the messages of the child that it may answer. It is never nil.
func Saids(turns []Turn) []Said {
	out := []Said{}
	start := 0
	for i, turn := range turns {
		if turn.Author != Parent {
			continue
		}
		said := Said{Text: turn.Text}
		for _, before := range turns[max(start, i-fewTurns):i] {
			if before.Author == Child {
				said.After = append(said.After, before.Text)
			}
		}
		out = append(out, said)
		start = i + 1
	}
	return out
}

// heardFrom identifies everything the parent wrote. It changes with a new message, and
// also when one is edited or taken back.
func heardFrom(turns []Turn) string {
	h := sha256.New()
	for _, turn := range turns {
		if turn.Author == Parent {
			fmt.Fprintf(h, "%q %q\n", turn.Text, turn.Pasted)
		}
	}
	return string(h.Sum(nil))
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
