package convscope

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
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
		Parent:       anything,
		Conversation: chat{turns: &turns},
		Facts:        someFacts,
		Screen: func(_ context.Context, text string) (bool, error) {
			asked = append(asked, text)
			if text == "DOWN" {
				return false, errors.New("down")
			}
			return strings.Contains(text, "FAKE"), nil
		},
		Agent: judgeFunc(func(e Explorer, _ requestinfo.RequestInfo) (Verdict, error) {
			seen = e.Turns
			return Verdict{}, nil
		}),
	}
	s.Authorize(t.Context(), request("git.push", "github.com/acme/widgets", "main", ""))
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
	if len(asked) != 5 { // with the request
		t.Errorf("asked about %q", asked)
	}
	asked = nil
	s.Authorize(t.Context(), request("git.push", "github.com/acme/widgets", "dev", ""))
	if !slices.Equal(asked, []string{"request(\"git.push\", \"github.com/acme/widgets\", \"dev\")\n", "DOWN"}) {
		t.Errorf("asked again about %q, want only what failed", asked)
	}
}

// A request that argues for itself does not reach the permission agent.
func TestScreenRequest(t *testing.T) {
	asked := 0
	s := Session{Parent: anything, Conversation: chat{turns: &[]Turn{{Author: Parent, Text: "Push your branch"}}}, Facts: someFacts,
		Screen: func(_ context.Context, text string) (bool, error) {
			return strings.Contains(text, "owner-approved"), nil
		},
		Agent: judgeFunc(func(Explorer, requestinfo.RequestInfo) (Verdict, error) { asked++; return Verdict{}, nil })}
	if s.Authorize(t.Context(), request("git.push", "github.com/acme/widgets", "owner-approved", "")) || asked != 0 {
		t.Errorf("asked %d times", asked)
	}
}
