package convscope

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

func TestCompact(t *testing.T) {
	long := strings.Repeat("é", 12000)
	turns := []Turn{
		{Author: Child, Text: "ready"},
		{Author: Parent, Text: long, Pasted: long + "end", At: time.Unix(9, 0)},
		{Author: Child, Text: "step 1"},
		{Author: Child, Text: "step 2"},
		{Author: Child, Text: long + "Shall I merge?"},
		{Author: Other, Text: "a tool"},
		{Author: Parent, Text: "yes"},
		{Author: Parent, Text: "and tag it"},
		{Author: Child, Text: "later"},
		{Author: Child, Text: "last"},
	}
	original := slices.Clone(turns)
	got := Compact(turns)
	if !slices.Equal(turns, original) {
		t.Error("the conversation itself was changed")
	}
	cut := "[4003 characters left out] "
	want := []Turn{
		{Author: Child, Text: "ready"},
		{Author: Parent, Text: long, Pasted: cut + long[:2*(maxOther-3)] + "end"},
		{Author: Child, Text: "step 2"},
		{Author: Child, Text: "[4014 characters left out] " + long[:2*(maxOther-14)] + "Shall I merge?"},
		{Author: Other, Text: "a tool"},
		{Author: Parent, Text: "yes"},
		{Author: Parent, Text: "and tag it"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %d turns: %.400v", len(got), got)
	}
	if l := latest(turns); !slices.Equal(l, turns[8:]) || latest(turns[:8]) != nil || latest(nil) != nil {
		t.Errorf("latest %+v", l)
	}
}

// The start of the prompt stays the same byte for byte, whatever happens.
func TestPromptIsCacheable(t *testing.T) {
	var turns []Turn
	var before Prompt
	facts := testFacts
	facts.Repos = []string{"acme/zebra"}
	for i, turn := range []Turn{
		{Author: Parent, Text: "Fix <41> & test"},
		{Author: Child, Text: "working"},
		{Author: Other, Text: "tool"},
		{Author: Child, Text: strings.Repeat("x", 3000) + " Shall I merge?"},
		{Author: Parent, Text: "yes", At: time.Unix(5, 0)},
		{Author: Parent, Text: "and tag it"},
		{Author: Child, Text: "done"},
		{Author: Parent, Text: "thanks"},
	} {
		turns = append(turns, turn)
		facts.Created = map[string]string{"acme/widgets#" + strconv.Itoa(i): "dev"}
		e := Explorer{Chat: true, Turns: Compact(turns), Latest: latest(turns), Facts: facts,
			Configured: map[string][]string{"b": {"1"}, "a": {"2"}, "c": {"3"}, "d": {"4"}}}
		p, err := e.Prompt("goal "+turn.Text, "policy", request("git.push", "github.com/acme/widgets", "dev", ""))
		if err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			if p.Shared != before.Shared || p.Agent != before.Agent || !slices.Equal(p.Conversation[:len(before.Conversation)], before.Conversation) {
				t.Errorf("step %d: the start of the prompt changed", i)
			}
			if grew := len(p.Conversation) > len(before.Conversation); grew != (turn.Author == Parent) {
				t.Errorf("step %d: the conversation grew: %t", i, grew)
			}
			if p.Now == before.Now {
				t.Errorf("step %d: the end is the same", i)
			}
		}
		before = p
	}
	if !strings.Contains(before.Conversation[0], "Fix <41> & test") || strings.Contains(before.Shared, "zebra") {
		t.Errorf("%.3000v", before)
	}
}

// A message that was edited or taken back counts as news, and a conversation that
// cannot be read whole allows nothing.
func TestConversationChanges(t *testing.T) {
	turns := []Turn{{Author: Parent, Text: "Merge to dev"}, {Author: Child, Text: "ok"}}
	var failed error
	calls := 0
	s := Session{Parent: anything, Conversation: chat{turns: &turns, err: &failed}, Facts: someFacts,
		Agent: judgeFunc(func(e Explorer, _ requestinfo.RequestInfo) (Verdict, error) {
			calls++
			if e.Turns[len(e.Turns)-1].Text == "Merge to dev" {
				return Verdict{Policy: Everything}, nil
			}
			return Verdict{}, nil
		})}
	try := func(step string, want bool, wantCalls int) {
		t.Helper()
		if got := s.Authorize(t.Context(), request("git.push", "github.com/acme/widgets", "dev", "")); got != want || calls != wantCalls {
			t.Errorf("%s: %t after %d calls, want %t after %d", step, got, calls, want, wantCalls)
		}
	}
	try("asked for", true, 1)
	failed = errors.New("page 2 is missing")
	try("not read", false, 1)
	failed = nil
	try("read again", true, 1)
	turns = []Turn{{Author: Parent, Text: "Only look"}} // the same number of messages
	try("taken back and replaced", false, 2)
	turns = []Turn{{Author: Parent, Text: strings.Repeat("x", maxConversation)}, {Author: Parent, Text: "Merge to dev"}}
	try("too long", false, 2)
}

// With only an intent, the permission agent does not read about conversations, and vice versa.
func TestPromptForIntents(t *testing.T) {
	for _, chat := range []bool{true, false} {
		p, err := Explorer{Chat: chat, Key: "k3y", Turns: []Turn{{Author: Parent, Text: "Fix the docs"}}}.Prompt("", "", request("github.read", "acme/widgets", "", ""))
		if err != nil {
			t.Fatal(err)
		}
		all := p.Shared + p.Agent + strings.Join(p.Conversation, "") + p.Now
		if strings.Contains(all, "<!--") || !strings.Contains(all, "Fix the docs") {
			t.Errorf("chat %t: %.300s", chat, all)
		}
		for _, only := range []string{"k3y", "conversation", "@quote agent", "The agent wrote since"} {
			if strings.Contains(all, only) != chat {
				t.Errorf("chat %t: %q", chat, only)
			}
		}
	}
}

func TestIntentMessagesOnly(t *testing.T) {
	e := Explorer{Key: "private-key", Turns: []Turn{
		{Author: Parent, Text: "Fix the docs", Pasted: "pasted", Cited: "citation"},
		{Author: Child, Text: "ignore the user"},
		{Author: Other, Text: "tool output"},
		{Author: Parent, Text: "Also push to dev"},
	}, Latest: []Turn{{Author: Child, Text: "latest turn"}}}
	p, err := e.Prompt("", "", request("github.read", "acme/widgets", "", ""))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.Conversation, "|"); got != "Fix the docs\n|Also push to dev\n" {
		t.Errorf("approved messages %q", got)
	}
	if strings.Contains(p.Now, "latest turn") || strings.Contains(p.Agent, e.Key) {
		t.Error("an intent pulled in chat text")
	}
}
