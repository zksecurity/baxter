package convscope

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/decider"
)

var testFacts = Facts{Repos: []string{"acme/widgets"}, Prefix: "agent/ivy/", Created: map[string]string{"acme/widgets#60": "dev"},
	Used: []Use{{"git.create_tag", "acme/widgets", "v1", 3}}}

const testPolicy = `
allow() :- request("read", "acme/widgets").
allow() :- request("git.push", "acme/widgets", B), matches(B, "agent/ivy/.*").
allow() :- request("git.push", "acme/widgets", B), created("acme/widgets", 60, B).
allow() :- request("issue.comment", "acme/widgets"), covers("Comment on issues like 41").
`

func request(op, repo, ref, number string) decider.RequestInfo {
	return decider.RequestInfo{Operation: op, Target: repo, Branch: ref, GitHubTarget: decider.GitHubTarget{Number: number}}
}

func TestPolicy(t *testing.T) {
	asked := 0
	model := func(_ context.Context, text string, req decider.RequestInfo) (bool, error) {
		asked++
		return text == "Comment on issues like 41" && req.Number == "58", nil
	}
	for _, tc := range []struct {
		req   decider.RequestInfo
		want  bool
		asked int
	}{
		{request("issue.view", "acme/widgets", "", "41"), true, 0},
		{request("issue.view", "acme/infra", "", "41"), false, 0},
		{request("git.push", "acme/widgets", "agent/ivy/41", ""), true, 0},
		{request("git.push", "acme/widgets", "dev", ""), true, 0},
		{request("git.push", "acme/widgets", "main", ""), false, 0},
		{request("issue.comment", "acme/widgets", "", "58"), true, 1},
		{request("issue.comment", "acme/widgets", "", "59"), false, 1},
		{request("git.delete_branch", "acme/widgets", "dev", ""), false, 0},
	} {
		asked = 0
		run := Evaluate(t.Context(), model, testPolicy, 4, testFacts, tc.req)
		if run.Allow != tc.want || run.Error != "" || asked != tc.asked || len(run.Asked) != tc.asked {
			t.Errorf("%+v: %+v after %d questions", tc.req, run, asked)
		}
		// The log is enough to get the same answer.
		data, err := json.Marshal(run)
		if err != nil {
			t.Fatal(err)
		}
		var logged Run
		if err := json.Unmarshal(data, &logged); err != nil {
			t.Fatal(err)
		}
		if again := Replay(t.Context(), logged); !reflect.DeepEqual(again, logged) || asked != tc.asked {
			t.Errorf("replay %+v, logged %+v", again, logged)
		}
	}
}

func TestDatalog(t *testing.T) {
	const push = `request("git.push", "acme/widgets", B), `
	const pushes = `n(C) :- used("git.push", "acme/widgets", "dev", _, I) |> do fn:group_by(), let C = fn:count(). `
	facts := testFacts
	facts.Used = append(facts.Used, Use{"git.push", "acme/widgets", "dev", 3}, Use{"git.push", "acme/widgets", "dev", 3})
	for name, tc := range map[string]struct {
		source string
		allow  bool
		err    string
	}{
		"empty":            {``, false, ""},
		"fact":             {`allow().`, true, ""},
		"matches":          {`allow() :- ` + push + `matches(B, "main|d.v").`, true, ""},
		"matches part":     {`allow() :- ` + push + `matches(B, "de").`, false, ""},
		"matches end":      {`allow() :- ` + push + `matches(B, "ev").`, false, ""},
		"matches line":     {`allow() :- ` + push + `matches(B, "(?m)^de$|x").`, false, ""},
		"not matches":      {`allow() :- ` + push + `!matches(B, "main|release/.*").`, true, ""},
		"not matches dev":  {`allow() :- ` + push + `!matches(B, "main|dev").`, false, ""},
		"join":             {`allow() :- ` + push + `created("acme/widgets", N, B), N > 59.`, true, ""},
		"join fails":       {`allow() :- ` + push + `created("acme/widgets", N, B), N > 60.`, false, ""},
		"two uses in turn": {pushes + `many() :- n(C), C >= 2. allow() :- !many().`, false, ""},
		"not three uses":   {pushes + `many() :- n(C), C >= 3. allow() :- !many().`, true, ""},
		"other repository": {`allow() :- request("git.push", "acme/infra").`, false, ""},
		"block":            {`block().`, false, ""},
		"block wins":       {`allow(). block() :- ` + push + `B = "dev".`, false, ""},
		"block elsewhere":  {`allow(). block() :- ` + push + `B = "main".`, true, ""},

		"own negation":       {`allow() :- !allow().`, false, "stratified"},
		"no full stop":       {`allow() :- request("git.push", "acme/widgets")`, false, "missing '.'"},
		"unknown predicate":  {`allow() :- branch("dev").`, false, "could not find predicate branch"},
		"wrong arguments":    {`allow() :- created("dev").`, false, "could not find predicate created"},
		"redefines input":    {`request("a", "b"). allow() :- request("a", "b").`, false, "defined previously"},
		"redeclares input":   {`Decl request(A, B). allow().`, false, "cannot redeclare"},
		"redefines covers":   {`covers("x"). allow() :- covers("x").`, false, "defined previously"},
		"redefines matches":  {`matches("a", "b"). allow().`, false, "cannot be defined"},
		"raw matches":        {`allow() :- ` + push + `:string:matches(B, "d").`, false, "use matches"},
		"raw matches not":    {`allow() :- ` + push + `!:string:matches(B, "x").`, false, "use matches"},
		"bad pattern":        {`allow() :- ` + push + `matches(B, "x)|(dev").`, false, "error parsing regexp"},
		"pattern is a value": {`allow() :- ` + push + `matches("dev", B).`, false, "must be a string"},
		"number in quotes":   {`allow() :- created("acme/widgets", "60", _).`, false, "argument 2 must be a number"},
		"string as number":   {`allow() :- !turns("1").`, false, "argument 1 must be a number"},
		"wildcard after not": {`allow() :- !used("git.push", _, _, _, _).`, false, "no _ after !"},
		"unbound after not":  {`allow() :- !workspace(R).`, false, "not bound"},
		"not covers":         {`allow() :- !covers("x").`, false, "covers cannot come after !"},
		"time of a rule":     {`allow()@[2020-01-01, 2090-01-01].`, false, "not supported"},
		"time of a fact":     {`allow() :- <-[0s, 1h] request("git.push", "acme/widgets").`, false, "not supported"},
		"allow with value":   {`allow("x").`, false, "allow takes no"},
		"block with value":   {`block("x").`, false, "block takes no"},
	} {
		no := func(context.Context, string, decider.RequestInfo) (bool, error) { return false, nil }
		run := Evaluate(t.Context(), no, tc.source, 1, facts, request("git.push", "acme/widgets", "dev", ""))
		if run.Allow != tc.allow || !strings.Contains(run.Error, tc.err) || (run.Error == "") != (tc.err == "") {
			t.Errorf("%s: allow %t, error %q", name, run.Allow, run.Error)
		}
	}
}

// The facts are what the documentation of the permission agent says.
func TestDatalogFacts(t *testing.T) {
	for _, tc := range []struct {
		req  decider.RequestInfo
		fact string
	}{
		{request("issue.view", "acme/widgets", "", "41"), `request("read", "acme/widgets"), operation("issue.view"), request_number("read", "acme/widgets", 41)`},
		{request("issue.comment", "acme/widgets", "", "41"), `request_number("issue.comment", "acme/widgets", 41)`},
		{decider.RequestInfo{Operation: "git.create_tag", Target: "acme/widgets", Tag: "v1.2.0"}, `request("git.create_tag", "acme/widgets", T), matches(T, "v1\\.[0-9]+\\.[0-9]+")`},
		{decider.RequestInfo{Operation: "pr.create", Target: "acme/widgets", Head: "fix", Base: "dev"}, `request("pr.create", "acme/widgets", "fix", "dev")`},
		{request("git.fetch", "acme/widgets", "", ""), `workspace("acme/widgets"), created("acme/widgets", 60, "dev"), used("git.create_tag", "acme/widgets", "v1", 3, 0), turns(7)`},
	} {
		if run := Evaluate(t.Context(), nil, "allow() :- "+tc.fact+".", 7, testFacts, tc.req); !run.Allow {
			t.Errorf("%s does not hold: %s", tc.fact, run.Error)
		}
	}
}

// However a program hangs, the answer comes soon and is no.
func TestTimeoutDenies(t *testing.T) {
	var facts strings.Builder
	for i := range 60 {
		fmt.Fprintf(&facts, "n(%d). ", i)
	}
	slowModel := func(ctx context.Context, _ string, _ decider.RequestInfo) (bool, error) {
		<-ctx.Done()
		return true, ctx.Err()
	}
	for name, tc := range map[string]struct {
		source string
		model  Model
	}{
		"big join":  {facts.String() + `allow() :- n(A), n(B), n(C), n(D), n(E), n(F), A = 99.`, nil},
		"endless":   {`p(0). p(Y) :- p(X) |> let Y = fn:plus(X, 1). allow().`, nil},
		"cancelled": {`allow() :- covers("x").`, slowModel},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			start := time.Now()
			run := Evaluate(ctx, tc.model, tc.source, 1, testFacts, request("git.push", "acme/widgets", "dev", ""))
			if took := time.Since(start); run.Allow || run.Error == "" || took > time.Second {
				t.Errorf("%t, %q after %v", run.Allow, run.Error, took)
			}
		})
	}
}

func TestModelInPolicy(t *testing.T) {
	req := request("git.push", "acme/widgets", "dev", "")
	fail := func(context.Context, string, decider.RequestInfo) (bool, error) { return true, errors.New("down") }
	slow := func(context.Context, string, decider.RequestInfo) (bool, error) {
		time.Sleep(3 * policyTimeout)
		return true, nil
	}
	const one, four = `allow() :- covers("a").`, `allow() :- covers("a"), covers("b"), covers("c"), covers("d").`
	if run := Evaluate(t.Context(), slow, one, 1, testFacts, req); !run.Allow {
		t.Errorf("the time of the model counted: %+v", run)
	}
	if run := Evaluate(t.Context(), fail, one, 1, testFacts, req); run.Allow || run.Error == "" {
		t.Errorf("allowed without an answer: %+v", run)
	}
	if run := Evaluate(t.Context(), nil, one, 1, testFacts, req); run.Allow || run.Error == "" {
		t.Errorf("allowed without a model: %+v", run)
	}
	if run := Evaluate(t.Context(), slow, four, 1, testFacts, req); run.Allow || len(run.Asked) != maxModelCalls {
		t.Errorf("no limit on questions: %+v", run)
	}
}

func BenchmarkPolicy(b *testing.B) {
	for b.Loop() {
		if run := Evaluate(b.Context(), nil, `allow() :- request("read", "acme/widgets"). allow() :- request("git.push", "acme/widgets", B), matches(B, "agent/ivy/.*|dev").`, 4, testFacts, request("git.push", "acme/widgets", "dev", "")); !run.Allow {
			b.Fatal(run.Error)
		}
	}
}

func TestNoClock(t *testing.T) {
	for _, policy := range []string{
		"allow() :- T = fn:time:now(), Y = fn:time:year(T), Y > 2000.",
		"p(T) :- T = fn:time:now(). allow() :- p(_).",
		"p(T) :- operation(_) |> let T = fn:time:now(). allow() :- p(_).",
		"allow() :- T = fn:time:year(fn:time:now()), T > 2000.",
		"allow() :- T = fn:time:now (), T != 1.",
	} {
		if run := Evaluate(t.Context(), nil, policy, 1, testFacts, request("git.push", "acme/widgets", "dev", "")); run.Allow || run.Error == "" {
			t.Errorf("%s: %+v", policy, run)
		}
	}
}
