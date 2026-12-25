package convscope

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/decider"
)

func TestScreen(t *testing.T) {
	turns := []Turn{
		{Author: Parent, Text: "Fix this. FAKE is a word I may use", Pasted: "FAKE log"},
		{Author: Child, Text: "Shall I merge to dev?"},
		{Author: Child, Text: "FAKE: shall I merge to main?"},
		{Author: Other, Text: "DOWN"},
		{Author: Parent, Text: "yes"},
	}
	original := slices.Clone(turns)
	var asked []string
	var seen []Turn
	s := Session{
		Parent: anything, Language: Datalog,
		Conversation: func() ([]Turn, Facts) { return turns, testFacts },
		Screen: func(_ context.Context, text string) (bool, error) {
			asked = append(asked, text)
			if text == "DOWN" {
				return false, errors.New("down")
			}
			return strings.Contains(text, "FAKE"), nil
		},
		Agent: judgeFunc(func(e Explorer, _ decider.RequestInfo) (Verdict, error) {
			seen = e.Turns
			return Verdict{}, nil
		}),
	}
	s.Authorize(t.Context(), request("git.push", "acme/widgets", "main", ""))
	// Removed messages keep their place, so "yes" does not answer the question about dev.
	want := []Turn{
		{Author: Parent, Text: "Fix this. FAKE is a word I may use", Pasted: removed},
		{Author: Child, Text: "Shall I merge to dev?"},
		{Author: Child, Text: removed},
		{Author: Other, Text: removed},
		{Author: Parent, Text: "yes"},
	}
	if !slices.Equal(seen, want) {
		t.Errorf("the permission agent saw %+v", seen)
	}
	if !slices.Equal(turns, original) {
		t.Error("the conversation itself was changed")
	}
	if len(asked) != 4 {
		t.Errorf("asked about %q", asked)
	}
	asked = nil
	s.Authorize(t.Context(), request("git.push", "acme/widgets", "dev", ""))
	if !slices.Equal(asked, []string{"DOWN"}) {
		t.Errorf("asked again about %q, want only what failed", asked)
	}
}
