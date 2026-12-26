package convscope

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCompact(t *testing.T) {
	long := strings.Repeat("é", 5000)
	turns := []Turn{{Author: Parent, Text: long, Pasted: long}}
	for i := range 30 {
		turns = append(turns, Turn{Author: Child, Text: fmt.Sprint("step ", i)})
	}
	turns = append(turns, Turn{Author: Child, Text: "start" + long + "Shall I merge?"}, Turn{Author: Parent, Text: "yes"}, Turn{Author: Parent, Text: "and tag it"})
	for i := range 40 {
		turns = append(turns, Turn{Author: Child, Text: fmt.Sprint("later ", i)})
	}
	original := slices.Clone(turns)
	got := Compact(turns, 0)
	if !slices.Equal(turns, original) {
		t.Error("the conversation itself was changed")
	}
	said := func(turns []Turn) (out []string) {
		for _, turn := range turns {
			if turn.Author == Parent {
				out = append(out, turn.Text)
			}
		}
		return out
	}
	if !slices.Equal(said(got), said(turns)) {
		t.Error("the words of the parent were changed")
	}
	// parent, gap, question, yes, tag, gap, 10 recent
	if len(got) != 6+recentTurns || got[1] != (Turn{Author: Other, Text: "[30 messages left out]"}) || got[5] != (Turn{Author: Other, Text: "[30 messages left out]"}) {
		t.Fatalf("%d turns: %.300v", len(got), got[1:])
	}
	question := got[2].Text
	if !strings.HasPrefix(question, "start") || !strings.HasSuffix(question, "Shall I merge?") || len([]rune(question)) > maxOther+50 {
		t.Errorf("the question became %d characters", len([]rune(question)))
	}
	if n := len([]rune(got[0].Pasted)); n > maxOther+50 {
		t.Errorf("%d characters of pasted text", n)
	}
	if last := got[len(got)-1].Text; last != "later 39" {
		t.Errorf("the last turn is %q", last)
	}
	short := turns[31:40]
	if short = slices.Clone(short); len(Compact(short, 0)) != len(short) || Compact(nil, 0) != nil {
		t.Error("a short conversation was changed")
	}
}

func TestCompactMarksPauses(t *testing.T) {
	start := time.Date(2026, 12, 25, 19, 0, 0, 0, time.UTC)
	turns := []Turn{{Author: Parent, Text: "Request broad access", At: start}}
	for i := range 15 { // the pause is before one of the messages that are left out
		at := start.Add(time.Duration(i) * time.Minute)
		if i > 2 {
			at = at.Add(9 * time.Hour)
		}
		turns = append(turns, Turn{Author: Child, Text: "work", At: at})
	}
	var texts []string
	for _, turn := range Compact(turns, time.Hour) {
		if turn.Author == Other {
			texts = append(texts, turn.Text)
		}
	}
	if want := []string{"[5 messages left out]", "[paused for 9h1m0s]"}; !slices.Equal(texts, want) {
		t.Errorf("got %q, want %q", texts, want)
	}
}
