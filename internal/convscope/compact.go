package convscope

import (
	"fmt"
	"slices"
	"time"
)

const (
	recentTurns = 10   // kept at the end, whoever wrote them
	maxOther    = 2000 // characters kept of a text the parent did not write
)

// Compact shortens a long conversation for the permission agent. Every message
// of the parent stays word for word: that is the permission. So does the
// message before it, which a "yes" answers, and the last few turns. No model
// summarizes anything, as a mistake in a summary would change the permission.
//
// A pause longer than idle is marked, as broad access ends there. It is no pause
// if subagents wrote something meanwhile.
func Compact(turns []Turn, idle time.Duration, subagents ...time.Time) []Turn {
	var out []Turn
	left, paused := 0, time.Duration(0)
	for i, turn := range turns {
		if i > 0 && idle > 0 {
			if gap := silence(turns[i-1].At, turn.At, subagents); gap > idle {
				paused = gap
			}
		}
		keep := turn.Author == Parent || i+1 < len(turns) && turns[i+1].Author == Parent || i >= len(turns)-recentTurns
		if !keep {
			left++
			continue
		}
		if left > 0 {
			out = append(out, Turn{Author: Other, Text: fmt.Sprintf("[%d messages left out]", left)})
			left = 0
		}
		if paused > 0 {
			out = append(out, Turn{Author: Other, Text: fmt.Sprintf("[paused for %s]", paused.Round(time.Minute))})
			paused = 0
		}
		if turn.Author != Parent {
			turn.Text = shorten(turn.Text)
		}
		turn.Pasted = shorten(turn.Pasted)
		out = append(out, turn)
	}
	return out
}

// shorten keeps the start and more of the end, where questions usually are.
func shorten(text string) string {
	r := []rune(text)
	if len(r) <= maxOther {
		return text
	}
	const start = maxOther / 4
	return fmt.Sprintf("%s\n[%d characters left out]\n%s", string(r[:start]), len(r)-maxOther, string(r[len(r)-maxOther+start:]))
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
