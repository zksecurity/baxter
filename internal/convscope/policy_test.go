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

const luaPolicy = `
function decide(req, ctx)
  if req.repo ~= "acme/widgets" then return false end
  if req.op == "read" then return true end
  if req.op == "git.push" then
    return req.ref:sub(1, #ctx.prefix) == ctx.prefix or req.ref == ctx.created["acme/widgets#60"]
  end
  if req.op == "issue.comment" then return covers("Comment on issues like 41") end
  return false
end`

const datalogPolicy = `
# the same policy
allow() :- request("read", "acme/widgets").
allow() :- request("git.push", "acme/widgets", B), matches(B, "agent/ivy/.*").
allow() :- request("git.push", "acme/widgets", B), created("acme/widgets", 60, B).
allow() :- request("issue.comment", "acme/widgets"), covers("Comment on issues like 41").
`

func request(op, repo, ref, number string) decider.RequestInfo {
	return decider.RequestInfo{Operation: op, Target: repo, Branch: ref, GitHubTarget: decider.GitHubTarget{Number: number}}
}

func TestLanguagesAgree(t *testing.T) {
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
		for language, source := range map[Language]string{Lua: luaPolicy, Datalog: datalogPolicy} {
			asked = 0
			run := Evaluate(t.Context(), model, language, source, 4, testFacts, tc.req)
			if run.Allow != tc.want || run.Error != "" || asked != tc.asked || len(run.Asked) != tc.asked {
				t.Errorf("%s %+v: %+v after %d questions", language, tc.req, run, asked)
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
				t.Errorf("%s: replay %+v, logged %+v", language, again, logged)
			}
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
		run := Evaluate(t.Context(), no, Datalog, tc.source, 1, facts, request("git.push", "acme/widgets", "dev", ""))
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
		if run := Evaluate(t.Context(), nil, Datalog, "allow() :- "+tc.fact+".", 7, testFacts, tc.req); !run.Allow {
			t.Errorf("%s does not hold: %s", tc.fact, run.Error)
		}
	}
}

func TestLuaErrorsDeny(t *testing.T) {
	req := request("git.push", "acme/widgets", "dev", "")
	for name, tc := range map[string]struct{ source, err string }{
		"syntax":        {`function decide( return true end`, "policy error"},
		"no decide":     {`return true`, "no function decide"},
		"runtime error": {`function decide() return nothere.x end`, "policy error"},
		"nothing":       {`function decide() end`, "must return true or false"},
		"truthy text":   {`function decide() return "yes" end`, "must return true or false"},
		"recursion":     {`function decide() return 1 + decide() end`, "policy error"},
	} {
		if run := Evaluate(t.Context(), nil, Lua, tc.source, 1, testFacts, req); run.Allow || !strings.Contains(run.Error, tc.err) {
			t.Errorf("%s: %+v", name, run)
		}
	}
	for _, name := range []string{"io", "os", "debug", "package", "coroutine", "channel", "load", "loadstring", "loadfile", "dofile", "require", "print", "collectgarbage", "string.rep", "getfenv"} {
		if run := Evaluate(t.Context(), nil, Lua, `function decide() return `+name+` == nil end`, 1, testFacts, req); !run.Allow {
			t.Errorf("%s is reachable: %s", name, run.Error)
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
		language Language
		source   string
		model    Model
	}{
		"loop":         {Lua, `function decide() while true do end end`, nil},
		"loop at load": {Lua, `while true do end`, nil},
		"caught":       {Lua, `function decide() while true do pcall(function() while true do end end) end end`, nil},
		"allow late":   {Lua, `function decide() pcall(function() while true do end end) return true end`, nil},
		"slow pattern": {Lua, `local s = "a" for i = 1, 14 do s = s .. s end function decide() s:find(".-.-.-.-.-.-b") return true end`, nil},
		"big join":     {Datalog, facts.String() + `allow() :- n(A), n(B), n(C), n(D), n(E), n(F), A = 99.`, nil},
		"endless":      {Datalog, `p(0). p(Y) :- p(X) |> let Y = fn:plus(X, 1). allow().`, nil},
		"cancelled":    {Lua, `function decide() return covers("x") end`, slowModel},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			start := time.Now()
			run := Evaluate(ctx, tc.model, tc.language, tc.source, 1, testFacts, request("git.push", "acme/widgets", "dev", ""))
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
	for language, sources := range map[Language][2]string{
		Lua:     {`function decide() return covers("a") end`, `function decide() return covers("a") and covers("b") and covers("c") and covers("d") end`},
		Datalog: {`allow() :- covers("a").`, `allow() :- covers("a"), covers("b"), covers("c"), covers("d").`},
	} {
		if run := Evaluate(t.Context(), slow, language, sources[0], 1, testFacts, req); !run.Allow {
			t.Errorf("%s: the time of the model counted: %+v", language, run)
		}
		if run := Evaluate(t.Context(), fail, language, sources[0], 1, testFacts, req); run.Allow || run.Error == "" {
			t.Errorf("%s: allowed without an answer: %+v", language, run)
		}
		if run := Evaluate(t.Context(), nil, language, sources[0], 1, testFacts, req); run.Allow || run.Error == "" {
			t.Errorf("%s: allowed without a model: %+v", language, run)
		}
		if run := Evaluate(t.Context(), slow, language, sources[1], 1, testFacts, req); run.Allow || len(run.Asked) != maxModelCalls {
			t.Errorf("%s: no limit on questions: %+v", language, run)
		}
	}
}

func BenchmarkPolicy(b *testing.B) {
	for language, source := range map[Language]string{Lua: luaPolicy, Datalog: datalogPolicy} {
		b.Run(string(language), func(b *testing.B) {
			for b.Loop() {
				if run := Evaluate(b.Context(), nil, language, source, 4, testFacts, request("git.push", "acme/widgets", "dev", "")); !run.Allow {
					b.Fatal(run.Error)
				}
			}
		})
	}
}
