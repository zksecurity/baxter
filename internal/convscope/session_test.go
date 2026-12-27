package convscope

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

var anything = Person{Policy: Everything}

// chat is a Conversation for tests.
type chat struct {
	turns *[]Turn
	below []Conversation
	err   *error
}

func (c chat) Turns(context.Context) ([]Turn, error) {
	if c.err != nil && *c.err != nil {
		return nil, *c.err
	}
	return *c.turns, nil
}

func (c chat) Subagents(context.Context) ([]Conversation, error) { return c.below, nil }

func someFacts() Facts { return testFacts }

type judgeFunc func(Explorer, requestinfo.RequestInfo) (Verdict, error)

func (f judgeFunc) Judge(_ context.Context, e Explorer, _, _ string, req requestinfo.RequestInfo) (Verdict, error) {
	v, err := f(e, req)
	// These tests are not about reasons, so give the first message everywhere.
	for _, turn := range e.Turns {
		if turn.Author == Parent {
			v.Policy = strings.ReplaceAll(v.Policy, "allow()", "\n# @quote user: "+turn.Text+"\nallow()")
			break
		}
	}
	return v, err
}

func TestSessionFollowsTheGoal(t *testing.T) {
	const own = `allow() :- request("git.push", _, B), matches(B, "agent/ivy/.*"). `
	calls, runs := 0, 0
	answer := Verdict{}
	s := Session{Log: func(Run) { runs++ }, Agent: judgeFunc(func(Explorer, requestinfo.RequestInfo) (Verdict, error) {
		calls++
		return answer, nil
	})}
	var turns []Turn
	s.Parent, s.Conversation, s.Facts = anything, chat{turns: &turns}, someFacts
	try := func(step string, want bool, wantCalls int, ref string) {
		t.Helper()
		before := calls
		if got := s.Authorize(t.Context(), request("git.push", "github.com/acme/widgets", ref, "")); got != want || calls-before != wantCalls {
			t.Errorf("%s: %t after %d calls, want %t after %d", step, got, calls-before, want, wantCalls)
		}
	}
	turns = append(turns, Turn{Author: Parent, Text: "Fix issue 41"})
	answer = Verdict{Policy: own}
	try("widens", true, 1, "agent/ivy/41")
	try("covered", true, 0, "agent/ivy/42")
	answer = Verdict{}
	try("denies", false, 1, "main")
	try("remembers the deny", false, 0, "main")
	turns = append(turns, Turn{Author: Child, Text: "May I merge to main?"})
	try("what the agent writes changes nothing", false, 0, "main")
	turns = append(turns, Turn{Author: Parent, Text: "Yes, merge to main"})
	answer = Verdict{Policy: own + `allow() :- request("git.push", _, "main").`}
	try("the answer of the parent", true, 1, "main")
	try("retry", true, 0, "main")
	turns = append(turns, Turn{Author: Parent, Text: "Now explore a new design"})
	answer = Verdict{Policy: own}
	try("the old goal is over", false, 1, "main")
	try("the new policy", true, 0, "agent/ivy/new")
	if runs == 0 {
		t.Error("nothing was logged")
	}
}

// A deny holds whatever the agent writes, and ends when the parent writes.
func TestDeny(t *testing.T) {
	calls := 0
	turns := []Turn{{Author: Parent, Text: "Fix issue 41"}}
	policy := `deny() :- request("git.push", _, "main"). allow() :- request("git.push", _, "dev").`
	s := Session{Parent: anything, Conversation: chat{turns: &turns}, Facts: someFacts,
		Agent: judgeFunc(func(Explorer, requestinfo.RequestInfo) (Verdict, error) {
			calls++
			return Verdict{Policy: policy}, nil
		})}
	for i, tc := range []struct {
		say   Turn
		ref   string
		want  bool
		calls int
	}{
		{Turn{}, "main", false, 1},
		{Turn{Author: Child, Text: "I really need main"}, "main", false, 1},
		{Turn{Author: Child, Text: "Then dev"}, "dev", true, 1},
		{Turn{Author: Child, Text: "And v2"}, "v2", false, 2}, // neither, so it is asked
		{Turn{Author: Child, Text: "Please"}, "v2", false, 2}, // the parent said nothing new
		{Turn{Author: Child, Text: "Please"}, "main", false, 2},
		{Turn{Author: Parent, Text: "Yes, main too"}, "main", true, 3},
	} {
		if tc.say.Author == Parent {
			policy = `allow() :- request("git.push", _, "main").`
		}
		turns = append(turns, tc.say)
		if got := s.Authorize(t.Context(), request("git.push", "github.com/acme/widgets", tc.ref, "")); got != tc.want || calls != tc.calls {
			t.Errorf("step %d: %t after %d calls, want %t after %d", i, got, calls, tc.want, tc.calls)
		}
	}
}

func TestSessionFailsClosed(t *testing.T) {
	turns := []Turn{{Author: Parent, Text: "Fix issue 41"}}
	calls := 0
	s := Session{Parent: anything, Conversation: chat{turns: &turns}, Facts: someFacts, Agent: judgeFunc(func(Explorer, requestinfo.RequestInfo) (Verdict, error) {
		calls++
		switch calls {
		case 1:
			return Verdict{}, errors.New("down")
		case 2:
			return Verdict{Policy: "allow( :-"}, nil
		case 3:
			return Verdict{Policy: "allow() :- fn:plus(1, 1) = 2."}, nil
		}
		return Verdict{Policy: "allow()."}, nil
	})}
	// The second request gets two broken answers.
	for i, want := range []bool{false, false, true} {
		if got := s.Authorize(t.Context(), request("git.push", "github.com/acme/widgets", "agent/ivy/41", "")); got != want {
			t.Errorf("attempt %d: %t", i, got)
		}
	}
}

// The same rule holds at every level, from the operator's rules down.
// The permission agent does not say who decides.
func TestPermissionAgentNamesNobody(t *testing.T) {
	turns, problem := []Turn{{Author: Parent, Text: "Push to dev"}}, ""
	s := Session{Parent: anything, Conversation: chat{turns: &turns}, Facts: someFacts, Agent: judgeFunc(func(e Explorer, _ requestinfo.RequestInfo) (Verdict, error) {
		problem = e.Problem
		return Verdict{Policy: "allow() :- request(\"github.read\"). approval() :- request(\"git.push\")."}, nil
	})}
	if s.Authorize(t.Context(), request("git.push", "github.com/acme/widgets", "dev", "")) || s.Policy != "" || !strings.Contains(problem, "only the configuration") {
		t.Errorf("policy %q, problem %q", s.Policy, problem)
	}
}

func TestParents(t *testing.T) {
	policy := func(refs string) judgeFunc {
		return func(Explorer, requestinfo.RequestInfo) (Verdict, error) {
			return Verdict{Policy: `allow() :- request("git.push", _, B), ok(B). ` + refs}, nil
		}
	}
	child := func(parent Principal, refs string) *Session {
		return &Session{Parent: parent, Agent: policy(refs), Conversation: chat{turns: &[]Turn{{Author: Parent, Text: "do the whole task"}}}, Facts: someFacts}
	}
	helper := func(parent Principal) *Session { return &Session{Parent: parent, UseParent: true} }

	person := Person{Policy: `allow() :- request(_, _, B), B != "main".`}
	agent := child(person, `ok("a"). ok("b"). ok("main").`)
	narrow := child(agent, `ok("b"). ok("c"). ok("main").`) // offered more than its parent has
	for _, tc := range []struct {
		name string
		who  Principal
		want string // of a, b, c and main
	}{
		{"person without limits", anything, "abcmain"},
		{"person without a policy", Person{}, ""},
		{"person with a broken policy", Person{Policy: "allow("}, ""},
		{"person", person, "abc"},
		{"agent", agent, "ab"},
		{"subagent with a policy", narrow, "b"},
		{"subagent that uses its parent", helper(agent), "ab"},
		{"below a narrow one", child(narrow, `ok("a"). ok("b"). ok("main").`), "b"},
		{"uses a narrow one", helper(narrow), "b"},
		{"nobody", child(nil, `ok("a").`), ""},
	} {
		got := ""
		for _, ref := range []string{"a", "b", "c", "main"} {
			if tc.who.Authorize(t.Context(), request("git.push", "github.com/acme/widgets", ref, "")) {
				got += ref
			}
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// After a silence nothing is allowed, whatever the agent writes, until the
// parent writes.
func TestIdle(t *testing.T) {
	start := time.Date(2026, 12, 25, 19, 0, 0, 0, time.UTC)
	now := start
	calls := 0
	var turns []Turn
	s := Session{Parent: anything, Idle: time.Hour, Now: func() time.Time { return now },
		Conversation: chat{turns: &turns}, Facts: someFacts,
		Agent: judgeFunc(func(Explorer, requestinfo.RequestInfo) (Verdict, error) {
			calls++
			return Verdict{Policy: `allow() :- request("git.push", _, "dev").`}, nil
		})}
	for _, tc := range []struct {
		after time.Duration // since the step before
		say   Author
		want  bool
		calls int
	}{
		{0, "", false, 0}, // nobody asked for anything
		{0, Parent, true, 1},
		{59 * time.Minute, "", true, 1},
		{0, Child, true, 1}, // it works, so the time starts again
		{59 * time.Minute, Child, true, 1},
		{59 * time.Minute, Other, true, 1},
		{61 * time.Minute, "", false, 1},
		{0, Child, false, 1}, // it cannot wake itself up
		{time.Minute, Child, false, 1},
		{time.Minute, Parent, true, 2},
		{time.Minute, Child, true, 2},
	} {
		now = now.Add(tc.after)
		if tc.say != "" {
			turns = append(turns, Turn{Author: tc.say, Text: "a text that asks", At: now})
		}
		if got := s.Authorize(t.Context(), request("git.push", "github.com/acme/widgets", "dev", "")); got != tc.want || calls != tc.calls {
			t.Errorf("at %s, %q: %t after %d calls, want %t after %d", now.Sub(start), tc.say, got, calls, tc.want, tc.calls)
		}
	}
	turns = append(turns, Turn{Author: Parent, Text: "no time"})
	if s.Authorize(t.Context(), request("git.push", "github.com/acme/widgets", "dev", "")) {
		t.Error("a message without a time was taken as new")
	}
}

// The messages of subagents, at any depth, keep an agent active. They cannot
// wake it up.
func TestSubagentsKeepTheParentActive(t *testing.T) {
	start := time.Date(2026, 12, 25, 19, 0, 0, 0, time.UTC)
	at := func(hours ...float64) (out []Turn) {
		for i, h := range hours {
			author := Child
			if i == 0 {
				author = Parent
			}
			out = append(out, Turn{Author: author, Text: "a text that asks", At: start.Add(time.Duration(h * float64(time.Hour)))})
		}
		return out
	}
	for name, tc := range map[string]struct {
		agent, sub, subsub []Turn
		now                float64
		want               bool
	}{
		"no subagent messages":  {at(0), at(0), at(0), 7, false},
		"subagent works":        {at(0), at(0, 5, 10), at(0), 12, true},
		"its subagent works":    {at(0), at(0, 11), at(0, 5, 10), 12, true},
		"all are silent":        {at(0), at(0, 5, 10), at(0), 17, false},
		"cannot wake it up":     {at(0), at(0, 7), at(7, 8), 8, false},
		"no wake-up with agent": {at(0, 7), at(0, 7), at(7, 8), 8, false},
		"the person writes":     {append(at(0), at(20)...), at(0, 7, 20), at(20), 21, true},
	} {
		now := start.Add(time.Duration(tc.now * float64(time.Hour)))
		session := func(parent Principal, turns []Turn, idle time.Duration, below ...Conversation) *Session {
			return &Session{Parent: parent, Idle: idle, Now: func() time.Time { return now },
				Conversation: chat{turns: &turns, below: below}, Facts: someFacts,
				Agent: judgeFunc(func(e Explorer, _ requestinfo.RequestInfo) (Verdict, error) {
					for _, turn := range e.Turns {
						if !turn.At.IsZero() {
							t.Error("the permission agent gets a time")
						}
					}
					return Verdict{Policy: Everything}, nil
				})}
		}
		// Only the agent has a limit here, to see its part.
		subsub := session(nil, tc.subsub, 0)
		sub := session(nil, tc.sub, 0, subsub.Conversation)
		agent := session(anything, tc.agent, DefaultIdle, sub.Conversation)
		sub.Parent, subsub.Parent = agent, sub
		if got := subsub.Authorize(t.Context(), request("git.push", "github.com/acme/widgets", "dev", "")); got != tc.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

// A refusal is remembered until the parent writes, or what Baxter knows changes.
func TestNewFactsAreANewQuestion(t *testing.T) {
	facts, asked := testFacts, 0
	s := Session{Parent: anything, Conversation: chat{turns: &[]Turn{{Author: Parent, Text: "Comment on your own PRs"}}}, Facts: func() Facts { return facts },
		Agent: judgeFunc(func(Explorer, requestinfo.RequestInfo) (Verdict, error) { asked++; return Verdict{}, nil })}
	req := request("github.pr.comment", "acme/widgets", "", "12")
	for want := 1; want <= 2; want++ {
		for range 2 {
			if s.Authorize(t.Context(), req) || asked != want {
				t.Fatalf("asked %d times, want %d", asked, want)
			}
		}
		facts.Created = map[string]string{"acme/widgets#12": "dev"}
	}
}

// An intent adds to the conversation.
func TestIntents(t *testing.T) {
	at := func(minute int) time.Time { return time.Date(2026, 1, 1, 0, minute, 0, 0, time.UTC) }
	turns := []Turn{{Author: Parent, Text: "Fix the relay test", At: at(1)}, {Author: Child, Text: "Done", At: at(2)}}
	intents := []Intent{{"Push the relay fix to dev.", at(3)}}
	var seen []Turn
	var asked string // the branch
	s := Session{Parent: anything, Conversation: chat{turns: &turns}, Facts: someFacts, Intents: func() []Intent { return intents },
		Agent: rawJudge(func(e Explorer) Verdict {
			seen = e.Turns
			quote := "Push the relay fix to dev."
			if asked == "fix" {
				quote = "Fix the relay test"
			}
			return Verdict{Policy: "# @quote user: " + quote + "\nallow() :- " + `request("git.push", "github.com/acme/widgets", "` + asked + `").`}
		})}
	allowed := func(branch string) bool {
		asked = branch
		return s.Authorize(t.Context(), request("git.push", "github.com/acme/widgets", branch, ""))
	}
	if !allowed("dev") || !allowed("fix") {
		t.Error("the message and the intent do not both count")
	}
	if len(seen) != 3 || seen[2].Author != Parent || !strings.Contains(Explorer{Key: "k"}.message(seen[2]), "=== k user ===\nPush") {
		t.Errorf("%+v", seen)
	}
	turns = append(turns, Turn{Author: Parent, Text: "Wait with dev", At: at(4)})
	if got := withIntents(turns, intents); got[2].Text != intents[0].Text || got[3].Text != "Wait with dev" {
		t.Errorf("%+v", got)
	}
	intents = nil // it ended
	if dev, fix := allowed("dev"), allowed("fix"); dev || !fix {
		t.Error("the intent still counts, or the message does not")
	}
	s.Conversation, intents = nil, []Intent{{"Push the relay fix to dev.", at(3)}}
	if !allowed("dev") || allowed("fix") {
		t.Error("an intent alone does not work")
	}
}
