package convscope

import "fmt"

const (
	recentTurns = 10   // kept at the end, whoever wrote them
	maxOther    = 2000 // characters kept of a text the parent did not write
)

// Compact shortens a long conversation for the permission agent. Every message
// of the parent stays word for word: that is the permission. So does the
// message before it, which a "yes" answers, and the last few turns. No model
// summarizes anything, as a mistake in a summary would change the permission.
func Compact(turns []Turn) []Turn {
	var out []Turn
	left := 0
	for i, turn := range turns {
		keep := turn.Author == Parent || i+1 < len(turns) && turns[i+1].Author == Parent || i >= len(turns)-recentTurns
		if !keep {
			left++
			continue
		}
		if left > 0 {
			out = append(out, Turn{Author: Other, Text: fmt.Sprintf("[%d messages left out]", left)})
			left = 0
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
