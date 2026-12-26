package convscope

import (
	"fmt"
	"slices"
	"strings"
	"testing"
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
	got := Compact(turns)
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
	if short = slices.Clone(short); len(Compact(short)) != len(short) || Compact(nil) != nil {
		t.Error("a short conversation was changed")
	}
}
