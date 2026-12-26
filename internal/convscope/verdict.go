package convscope

import "strings"

// Verdict is the permission agent's answer to a request that its policy did not
// settle: a new Policy, or none to refuse this time. A policy can also derive
// block(): then the permission agent is not asked about any request that matches,
// until the parent writes. That is for an agent that keeps trying to go beyond its
// task. Goal is its own summary of what the parent wants now, and its memory.
type Verdict struct {
	Goal   string
	Policy string // see Evaluate
}

// ParseVerdict reads an answer: a whole policy, with "# @goal: ..." in it, or the
// word refuse.
func ParseVerdict(answer string) Verdict {
	answer = strings.TrimSpace(answer)
	if inner, ok := strings.CutPrefix(answer, "```"); ok {
		if _, rest, ok := strings.Cut(inner, "\n"); ok {
			answer = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "```"))
		}
	}
	if strings.EqualFold(strings.Trim(answer, ".`\"' "), "refuse") {
		return Verdict{}
	}
	v := Verdict{Policy: answer}
	for line := range strings.Lines(answer) {
		if goal, ok := comment(line, "@goal:"); ok {
			v.Goal = goal
			break
		}
	}
	return v
}

func comment(line, label string) (string, bool) {
	text, ok := strings.CutPrefix(strings.TrimSpace(line), "#")
	if !ok {
		return "", false
	}
	text, ok = strings.CutPrefix(strings.TrimSpace(text), label)
	return strings.TrimSpace(text), ok
}
