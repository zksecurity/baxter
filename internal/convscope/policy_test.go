package convscope

import (
	"context"
	"encoding/json"
	"errors"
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
% the same policy
here :- repo("acme/widgets").
allow :- here, op("read").
allow :- here, op("git.push"), ref(B), own_prefix(P), starts_with(B, P).
allow :- here, op("git.push"), ref(B), created("acme/widgets", 60, B).
allow :- here, op("issue.comment"), covers("Comment on issues like 41").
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
	req := request("git.push", "acme/widgets", "dev", "")
	for name, tc := range map[string]struct {
		source string
		allow  bool
		err    string
	}{
		"empty":             {``, false, ""},
		"fact":              {`allow.`, true, ""},
		"wildcard":          {`allow :- created(_, _, "dev").`, true, ""},
		"join":              {`allow :- created(R, N, B), repo(R), ref(B), N != 61.`, true, ""},
		"join fails":        {`allow :- created(R, N, B), repo(R), ref(B), N != 60.`, false, ""},
		"negation":          {`bad("main"). allow :- ref(B), not bad(B).`, true, ""},
		"negation fails":    {`bad("dev"). allow :- ref(B), not bad(B).`, false, ""},
		"not used":          {`allow :- not used("git.push", _, _, _).`, true, ""},
		"used":              {`allow :- used("git.create_tag", _, _, 3).`, true, ""},
		"equals binds":      {`allow :- X = "dev", ref(X).`, true, ""},
		"missing value":     {`allow :- number(N), N != 1.`, false, ""},
		"recursion":         {`p(X) :- ref(X). p(X) :- p(X). allow :- p("dev").`, true, ""},
		"percent in string": {`allow :- "a%b" = "a%b".`, true, ""},
		"escaped quote":     {`allow :- "a\"%b" = "a\"%b".`, true, ""},
		"order":             {`allow :- other. other :- ref("dev").`, true, ""},

		"own negation":      {`allow :- not allow.`, false, "own negation"},
		"no full stop":      {`allow :- ref("dev")`, false, "full stop"},
		"semicolon":         {`allow :- ref("dev"); ref("main").`, false, "full stop"},
		"unknown predicate": {`allow :- branch("dev").`, false, "unknown predicate branch"},
		"wrong arguments":   {`allow :- created("dev").`, false, "created takes 3"},
		"redefines input":   {`ref("dev"). allow :- ref("dev").`, false, "given by Baxter"},
		"unbound negation":  {`allow :- not used(O, _, _, _), op(O).`, false, "O has no value"},
		"unbound compare":   {`allow :- B != "main", ref(B).`, false, "B has no value"},
		"unbound head":      {`p(X) :- ref("dev"). allow :- p(_).`, false, "X in the head"},
		"allow with value":  {`allow("x").`, false, "allow takes 0"},
	} {
		run := Evaluate(t.Context(), nil, Datalog, tc.source, 1, testFacts, req)
		if run.Allow != tc.allow || !strings.Contains(run.Error, tc.err) || (run.Error == "") != (tc.err == "") {
			t.Errorf("%s: allow %t, error %q", name, run.Allow, run.Error)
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
		facts.WriteString("n(" + strings.Repeat("1", i%7+1) + string(rune('0'+i%10)) + "). ")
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
		"big join":     {Datalog, facts.String() + `allow :- n(A), n(B), n(C), n(D), n(E), n(F), A = "x".`, nil},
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
		Datalog: {`allow :- covers("a").`, `allow :- covers("a"), covers("b"), covers("c"), covers("d").`},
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
