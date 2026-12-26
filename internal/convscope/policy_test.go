package convscope

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

var testFacts = Facts{Repos: []string{"acme/widgets"}, Agent: "ivy", Created: map[string]string{"acme/widgets#60": "dev"},
	Used: []Use{{"git.create_tag", "acme/widgets", "v1", 3}}}

const testPolicy = `
allow() :- request("read", "acme/widgets").
allow() :- request("git.push", "acme/widgets", B), matches(B, "agent/ivy/.*").
allow() :- request("git.push", "acme/widgets", B), created("acme/widgets", "60", B).
allow() :- request("issue.comment", "acme/widgets", "58").
`

func request(op, repo, ref, number string) requestinfo.RequestInfo {
	return requestinfo.RequestInfo{Operation: op, Target: repo, Branch: ref, GitHubTarget: requestinfo.GitHubTarget{Number: number}}
}

func TestPolicy(t *testing.T) {
	for _, tc := range []struct {
		req  requestinfo.RequestInfo
		want bool
	}{
		{request("issue.view", "acme/widgets", "", "41"), true},
		{request("issue.view", "acme/infra", "", "41"), false},
		{request("git.push", "acme/widgets", "agent/ivy/41", ""), true},
		{request("git.push", "acme/widgets", "dev", ""), true},
		{request("git.push", "acme/widgets", "main", ""), false},
		{request("issue.comment", "acme/widgets", "", "58"), true},
		{request("issue.comment", "acme/widgets", "", "59"), false},
		{request("git.delete_branch", "acme/widgets", "dev", ""), false},
	} {
		run := Evaluate(t.Context(), testPolicy, 4, testFacts, tc.req)
		if run.Allow != tc.want || run.Error != "" {
			t.Errorf("%+v: %+v", tc.req, run)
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
		if again := Replay(t.Context(), logged); !reflect.DeepEqual(again, logged) {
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
		"join":             {`allow() :- ` + push + `created("acme/widgets", "60", B).`, true, ""},
		"join fails":       {`allow() :- ` + push + `created("acme/widgets", "61", B).`, false, ""},
		"two uses in turn": {pushes + `many() :- n(C), C >= 2. allow() :- !many().`, false, ""},
		"not three uses":   {pushes + `many() :- n(C), C >= 3. allow() :- !many().`, true, ""},
		"other repository": {`allow() :- request("git.push", "acme/infra").`, false, ""},
		"deny":             {`deny().`, false, ""},
		"deny wins":        {`allow(). deny() :- ` + push + `B = "dev".`, false, ""},
		"deny elsewhere":   {`allow(). deny() :- ` + push + `B = "main".`, true, ""},

		"own negation":       {`allow() :- !allow().`, false, "stratified"},
		"no full stop":       {`allow() :- request("git.push", "acme/widgets")`, false, "missing '.'"},
		"unknown predicate":  {`allow() :- branch("dev").`, false, "could not find predicate branch"},
		"wrong arguments":    {`allow() :- created("dev").`, false, "could not find predicate created"},
		"string without":     {`allow() :- request("issue.comment", "acme/widgets", 41).`, false, "argument 3 must be a string"},
		"redefines input":    {`request("a", "b"). allow() :- request("a", "b").`, false, "defined previously"},
		"redeclares input":   {`Decl request(A, B). allow().`, false, "cannot use Package, Use or Decl"},
		"redefines matches":  {`matches("a", "b"). allow().`, false, "cannot be defined"},
		"raw matches":        {`allow() :- ` + push + `:string:matches(B, "d").`, false, "use matches"},
		"raw matches not":    {`allow() :- ` + push + `!:string:matches(B, "x").`, false, "use matches"},
		"bad pattern":        {`allow() :- ` + push + `matches(B, "x)|(dev").`, false, "error parsing regexp"},
		"pattern is a value": {`allow() :- ` + push + `matches("dev", B).`, false, "must be a string"},
		"number in quotes":   {`allow() :- used(_, _, _, "3", _).`, false, "argument 4 must be a number"},
		"string as number":   {`allow() :- !turns("1").`, false, "argument 1 must be a number"},
		"wildcard after not": {`allow() :- !used("git.push", _, _, _, _).`, false, "no _ after !"},
		"unbound after not":  {`allow() :- !workspace(R).`, false, "not bound"},
		"time of a rule":     {`allow()@[2020-01-01, 2090-01-01].`, false, "not supported"},
		"time of a fact":     {`allow() :- <-[0s, 1h] request("git.push", "acme/widgets").`, false, "not supported"},
		"allow with value":   {`allow("x").`, false, "allow takes no"},
		"deny with value":    {`deny("x").`, false, "deny takes no"},
	} {
		run := Evaluate(t.Context(), tc.source, 1, facts, request("git.push", "acme/widgets", "dev", ""))
		if run.Allow != tc.allow || !strings.Contains(run.Error, tc.err) || (run.Error == "") != (tc.err == "") {
			t.Errorf("%s: allow %t, error %q", name, run.Allow, run.Error)
		}
	}
}

// The facts are what the documentation of the permission agent says.
func TestDatalogFacts(t *testing.T) {
	for _, tc := range []struct {
		req  requestinfo.RequestInfo
		fact string
	}{
		{request("issue.view", "acme/widgets", "", "41"), `request("read", "acme/widgets"), operation("issue.view"), request("read")`},
		{request("issue.comment", "acme/widgets", "", "41"), `request("issue.comment", "acme/widgets", "41")`},
		{requestinfo.RequestInfo{Operation: "git.create_tag", Target: "acme/widgets", Tag: "v1.2.0"}, `request("git.create_tag", "acme/widgets", T), matches(T, "v1\\.[0-9]+\\.[0-9]+")`},
		{requestinfo.RequestInfo{Operation: "pr.create", Target: "acme/widgets", Head: "fix", Base: "dev"}, `request("pr.create", "acme/widgets", "fix", "dev")`},
		{request("git.fetch", "acme/widgets", "", ""), `workspace("acme/widgets"), created("acme/widgets", "60", "dev"), used("git.create_tag", "acme/widgets", "v1", 3, 0), turns(7)`},
	} {
		if run := Evaluate(t.Context(), "allow() :- "+tc.fact+".", 7, testFacts, tc.req); !run.Allow {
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
	for name, source := range map[string]string{
		"big join": facts.String() + `allow() :- n(A), n(B), n(C), n(D), n(E), n(F), A = 99.`,
		"endless":  `p(0). p(Y) :- p(X) |> let Y = fn:plus(X, 1). allow().`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			start := time.Now()
			run := Evaluate(ctx, source, 1, testFacts, request("git.push", "acme/widgets", "dev", ""))
			if took := time.Since(start); run.Allow || run.Error == "" || took > time.Second {
				t.Errorf("%t, %q after %v", run.Allow, run.Error, took)
			}
		})
	}
}

func BenchmarkPolicy(b *testing.B) {
	for b.Loop() {
		if run := Evaluate(b.Context(), `allow() :- request("read", "acme/widgets"). allow() :- request("git.push", "acme/widgets", B), matches(B, "agent/ivy/.*|dev").`, 4, testFacts, request("git.push", "acme/widgets", "dev", "")); !run.Allow {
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
		if run := Evaluate(t.Context(), policy, 1, testFacts, request("git.push", "acme/widgets", "dev", "")); run.Allow || run.Error == "" {
			t.Errorf("%s: %+v", policy, run)
		}
	}
}

// Whoever gives up on a policy does not touch what the evaluation still uses. See go test -race.
func TestCanceledEvaluation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for range 50 {
		if run := Evaluate(ctx, "allow().", 1, testFacts, request("read", "acme/widgets", "", "")); run.Allow || run.Error == "" {
			t.Fatalf("%+v", run)
		}
	}
}

func TestReplayKeepsItsInputs(t *testing.T) {
	facts := Facts{Repos: []string{"acme/widgets"}, Created: map[string]string{"acme/widgets#1": "dev"}, Used: []Use{{Op: "git.push"}}}
	run := Evaluate(t.Context(), `allow() :- request("read", R), workspace(R), created(R, "1", _), used("git.push", _, _, _, _).`, 1, facts, request("read", "acme/widgets", "", ""))
	facts.Repos[0], facts.Used[0].Op = "acme/tools", "read"
	delete(facts.Created, "acme/widgets#1")
	if again := Replay(t.Context(), run); !run.Allow || !again.Allow {
		t.Errorf("first %t, then %t %s", run.Allow, again.Allow, again.Error)
	}
}
