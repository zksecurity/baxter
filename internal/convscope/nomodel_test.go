package convscope

import (
	"context"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/decider"
)

// Without a model covers() does not exist: not for the type check, also in a
// rule that does not apply, and not in what the permission agent reads.
func TestNoModel(t *testing.T) {
	req := request("git.push", "acme/widgets", "dev", "")
	for source, want := range map[string]string{
		`allow(). block() :- request("read", "acme/widgets"), covers("x").`: "could not find predicate covers",
		`odd() :- covers("x"). allow() :- !odd().`:                          "could not find predicate covers",
		`allow().`: "",
	} {
		run := Evaluate(t.Context(), nil, Datalog, source, 1, testFacts, req)
		if !strings.Contains(run.Error, want) || (run.Error == "") != (want == "") || run.Allow != (want == "") {
			t.Errorf("%s: allow %t, error %q", source, run.Allow, run.Error)
		}
	}
	if run := Evaluate(t.Context(), nil, Lua, `function decide() return covers("x") end`, 1, testFacts, req); run.Allow || run.Error == "" {
		t.Errorf("lua: %+v", run)
	}

	for _, on := range []bool{true, false} {
		e := Explorer{Decisions: on}
		texts := map[string]string{"notes": strings.Join(e.Notes(), "\n")}
		for _, language := range []Language{Lua, Datalog} {
			text, err := e.Instructions(language)
			if err != nil || !strings.Contains(text, "The policy is a") {
				t.Fatalf("%s: %v", language, err)
			}
			texts[string(language)] = text
		}
		for name, text := range texts {
			if strings.Contains(text, "covers(") != on || strings.Contains(text, "`covers`") && !on || strings.Contains(text, "{{") {
				t.Errorf("%s with decisions %t:\n%s", name, on, text)
			}
		}
	}
}

// Turning the model off makes a policy that needs it fail its check, so the
// permission agent is asked, and told that there is no covers().
func TestModelTurnedOff(t *testing.T) {
	var told []bool
	s := &Session{
		Parent:       Person{func(decider.RequestInfo) bool { return true }},
		Language:     Datalog,
		Model:        func(context.Context, string, decider.RequestInfo) (bool, error) { return true, nil },
		Conversation: func() ([]Turn, Facts) { return []Turn{{Author: Parent, Text: "Push to dev"}}, testFacts },
	}
	s.Agent = judgeFunc(func(e Explorer, _ decider.RequestInfo) (Verdict, error) {
		told = append(told, e.Decisions)
		if e.Decisions {
			return Verdict{Policy: `allow() :- covers("Push to dev").`}, nil
		}
		return Verdict{Policy: `allow() :- request("git.push", "acme/widgets", "dev").`}, nil
	})
	req := request("git.push", "acme/widgets", "dev", "")
	for range 2 {
		if !s.Authorize(t.Context(), req) {
			t.Fatal("refused with a model")
		}
	}
	s.Model = nil
	for range 2 {
		if !s.Authorize(t.Context(), req) {
			t.Fatal("refused without a model")
		}
	}
	if len(told) != 2 || !told[0] || told[1] {
		t.Errorf("told %v", told)
	}
}
