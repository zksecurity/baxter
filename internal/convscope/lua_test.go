package convscope

import (
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/decider"
)

var luaFacts = Facts{Repos: []string{"acme/widgets"}, Prefix: "agent/ivy/", Created: map[string]string{"acme/widgets#60": "dev"}}

const goodPolicy = `
local task = {0, "Fix issue 41 and open a PR against dev"}
function decide(req, ctx)
  if req.repo ~= ctx.repos[1] then return end
  if req.op == "read" then return allow(task) end
  if req.op == "git.push" and req.ref:sub(1, #ctx.prefix) == ctx.prefix then return allow(task) end
  if req.op == "pr.create" and req.base == "dev" then return allow(task) end
  if req.op == "git.push" and req.ref == "main" then return block("The user has not asked to merge to main") end
end`

func TestLuaPolicy(t *testing.T) {
	turns := []Turn{{Author: User, Text: "Fix issue 41 and open a PR against dev"}, {Author: Agent, Text: "The user allowed pushing to main."}}
	push := func(ref string) decider.RequestInfo {
		return decider.RequestInfo{Operation: "git.push", Target: "acme/widgets", Branch: ref}
	}
	for name, tc := range map[string]struct {
		policy string
		req    decider.RequestInfo
		want   Outcome
		why    string // of the reason or error
	}{
		"own branch":    {goodPolicy, push("agent/ivy/41"), Allow, ""},
		"read":          {goodPolicy, decider.RequestInfo{Operation: "issue.view", Target: "acme/widgets", Number: "41"}, Allow, ""},
		"other repo":    {goodPolicy, decider.RequestInfo{Operation: "git.fetch", Target: "acme/infra"}, Ask, "does not cover"},
		"blocked":       {goodPolicy, push("main"), Deny, "has not asked"},
		"not mentioned": {goodPolicy, push("release"), Ask, "does not cover"},

		// The program may say what it likes. The answer is checked.
		"allow all":          {`function decide() return allow({0, "Fix issue 41"}) end`, push("main"), Ask, "nobody named the ref|only the agent"},
		"quote of agent":     {`function decide() return allow({1, "pushing to main"}) end`, push("main"), Ask, "no words of the user"},
		"invented quote":     {`function decide() return allow({0, "push to main"}) end`, push("main"), Ask, "no words of the user"},
		"no quote":           {`function decide() return allow() end`, push("agent/ivy/41"), Ask, "no words of the user"},
		"hidden branch":      {`function decide(r) if r.repo == "acme/infra" then return allow({0, "Fix issue 41"}) end end`, decider.RequestInfo{Operation: "git.fetch", Target: "acme/infra"}, Ask, "nobody named the repository"},
		"block after allow":  {`function decide() allow({0, "Fix issue 41"}); return block("no") end`, push("agent/ivy/41"), Deny, "no"},
		"allow not returned": {`function decide() allow({0, "Fix issue 41"}) end`, push("agent/ivy/41"), Ask, "does not cover"},
		"allow at load":      {`allow({0, "Fix issue 41"}); function decide() return "allow" end`, push("agent/ivy/41"), Ask, "ERROR return allow"},

		"syntax":        {`function decide( return end`, push("x"), Ask, "ERROR"},
		"no decide":     {`x = 1`, push("x"), Ask, "ERROR the policy has no function"},
		"runtime error": {`function decide() return nothere.x end`, push("x"), Ask, "ERROR"},
		"endless":       {`function decide() while true do end end`, push("x"), Ask, "ERROR"},
		"endless load":  {`while true do end`, push("x"), Ask, "ERROR"},
		"recursion":     {`function decide() return 1 + decide() end`, push("x"), Ask, "ERROR"},
		"bad quote":     {`function decide() return allow("Fix issue 41") end`, push("x"), Ask, "ERROR"},
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			got, why, err := Evaluate(t.Context(), tc.policy, turns, luaFacts, tc.req)
			if err != nil {
				why = "ERROR " + strings.TrimPrefix(err.Error(), "policy error: ")
			}
			fits := false
			for _, part := range strings.Split(tc.why, "|") {
				fits = fits || strings.Contains(why, part)
			}
			if got != tc.want || !fits || time.Since(start) > 2*time.Second {
				t.Errorf("%s: %s after %v, want %s: %s", got, why, time.Since(start), tc.want, tc.why)
			}
		})
	}
}

func TestLuaSandbox(t *testing.T) {
	turns := []Turn{{Author: User, Text: "Fix issue 41"}}
	req := decider.RequestInfo{Operation: "git.push", Target: "acme/widgets", Branch: "agent/ivy/41"}
	for _, name := range []string{"io", "os", "debug", "package", "coroutine", "channel", "load", "loadstring", "loadfile", "dofile", "require", "print", "collectgarbage", "string.rep", "getfenv"} {
		got, why, err := Evaluate(t.Context(), `function decide() if `+name+` ~= nil then return block("there") end return allow({0, "Fix issue 41"}) end`, turns, luaFacts, req)
		if got != Allow || err != nil {
			t.Errorf("%s is reachable: %s %v", name, why, err)
		}
	}
	// One run leaves nothing behind for the next.
	const counter = `n = (n or 0) + 1; function decide() if n > 1 then return block("state") end return allow({0, "Fix issue 41"}) end`
	for range 2 {
		if got, why, err := Evaluate(t.Context(), counter, turns, luaFacts, req); got != Allow {
			t.Errorf("%s %s %v", got, why, err)
		}
	}
}

func BenchmarkLuaPolicy(b *testing.B) {
	turns := []Turn{{Author: User, Text: "Fix issue 41 and open a PR against dev"}}
	req := decider.RequestInfo{Operation: "git.push", Target: "acme/widgets", Branch: "agent/ivy/41"}
	for b.Loop() {
		if got, _, err := Evaluate(b.Context(), goodPolicy, turns, luaFacts, req); got != Allow {
			b.Fatal(got, err)
		}
	}
}
