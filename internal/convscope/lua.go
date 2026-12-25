package convscope

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"

	"github.com/zksecurity/baxter/internal/decider"
)

// The permission agent writes the policy as a Lua program with a function
//
//	decide(req, ctx)
//
// that returns allow(quote, ...), block(reason), or nothing if the policy does
// not cover the request. A quote is {turn, text}: the user's words that the
// answer rests on.
//
// What a program allows cannot be read off it, and its author has read text of
// the working agent. So Baxter checks the answer and not the program: Evaluate
// puts every allow through Admit, for exactly the request at hand. A branch
// hidden in the program still needs words of the user that fit.

const (
	maxPolicyBytes = 32 << 10
	policyTimeout  = 50 * time.Millisecond
)

// Evaluate runs a policy on one request. The program starts afresh each time
// and has no input but req and ctx.
func Evaluate(ctx context.Context, source string, turns []Turn, facts Facts, req decider.RequestInfo) (Outcome, string, error) {
	answer, err := runPolicy(ctx, source, turns, facts, req)
	if err != nil {
		return Ask, "", err
	}
	if answer.block != "" {
		return Deny, answer.block, nil
	}
	if answer.quotes == nil {
		return Ask, "the policy does not cover it", nil
	}
	p := Admit(turns, facts, []Rule{exactRule(facts, req, answer.quotes)})
	if len(p.Held) != 0 {
		return Ask, p.Held[0].Reason, nil
	}
	outcome, why := p.Decide(req)
	return outcome, why, nil
}

// exactRule is the narrowest rule for a request.
func exactRule(facts Facts, req decider.RequestInfo, quotes []Quote) Rule {
	r := Rule{Op: ruleOp(req), Repo: req.Target, Quotes: quotes}
	if r.Op == "read" {
		return r
	}
	r.Ref, r.Base, r.Number = req.Branch+req.Tag+req.Head, req.Base, json.Number(req.Number)
	_, r.Own = facts.Created[req.Target+"#"+req.Number]
	return r
}

type policyAnswer struct {
	quotes []Quote
	block  string
}

func runPolicy(ctx context.Context, source string, turns []Turn, facts Facts, req decider.RequestInfo) (answer policyAnswer, err error) {
	if len(source) > maxPolicyBytes {
		return answer, errors.New("the policy is too long")
	}
	ctx, cancel := context.WithTimeout(ctx, policyTimeout)
	defer cancel()
	// No io, os, package, debug or coroutine library. The registry and call
	// stack are bounded. Strings are not: a real version needs a process with
	// a memory limit around this.
	l := lua.NewState(lua.Options{SkipOpenLibs: true, CallStackSize: 64, RegistrySize: 1 << 10, RegistryMaxSize: 1 << 16})
	defer l.Close()
	l.SetContext(ctx)
	for name, open := range map[string]lua.LGFunction{lua.BaseLibName: lua.OpenBase, lua.StringLibName: lua.OpenString, lua.TabLibName: lua.OpenTable} {
		l.Push(l.NewFunction(open))
		l.Push(lua.LString(name))
		l.Call(1, 0)
	}
	for _, name := range []string{"load", "loadstring", "loadfile", "dofile", "require", "module", "print", "collectgarbage", "newproxy", "_printregs", "getfenv", "setfenv"} {
		l.SetGlobal(name, lua.LNil)
	}
	l.GetGlobal("string").(*lua.LTable).RawSetString("rep", lua.LNil)

	l.SetGlobal("allow", l.NewFunction(func(l *lua.LState) int {
		answer.quotes = []Quote{}
		for i := 1; i <= l.GetTop(); i++ {
			q := l.CheckTable(i)
			turn, isNumber := q.RawGetInt(1).(lua.LNumber)
			text, isString := q.RawGetInt(2).(lua.LString)
			if !isNumber || !isString {
				l.RaiseError("allow takes quotes: {turn, \"text\"}")
			}
			answer.quotes = append(answer.quotes, Quote{int(turn), string(text)})
		}
		l.Push(lua.LString("allow"))
		return 1
	}))
	l.SetGlobal("block", l.NewFunction(func(l *lua.LState) int {
		answer.block = strings.TrimSpace(l.CheckString(1))
		if answer.block == "" {
			answer.block = "blocked by the policy"
		}
		l.Push(lua.LString("block"))
		return 1
	}))
	if err := l.DoString(source); err != nil {
		return policyAnswer{}, policyError(err)
	}
	decide, ok := l.GetGlobal("decide").(*lua.LFunction)
	if !ok {
		return policyAnswer{}, errors.New("the policy has no function decide(req, ctx)")
	}
	created := map[string]any{}
	for item, base := range facts.Created {
		created[item] = base
	}
	var used []any
	for _, u := range facts.Used {
		used = append(used, map[string]any{"op": u.Op, "repo": u.Repo, "ref": u.Ref, "turn": u.Turn})
	}
	var repos []any
	for _, r := range facts.Repos {
		repos = append(repos, r)
	}
	request := map[string]any{
		"op": ruleOp(req), "operation": req.Operation, "repo": req.Target,
		"ref": req.Branch + req.Tag + req.Head, "base": req.Base, "number": req.Number,
	}
	about := map[string]any{"repos": repos, "prefix": facts.Prefix, "created": created, "used": used, "turns": len(turns)}
	answer = policyAnswer{} // only decide counts, not what ran at load time
	if err := l.CallByParam(lua.P{Fn: decide, NRet: 1, Protect: true}, toLua(l, request), toLua(l, about)); err != nil {
		return policyAnswer{}, policyError(err)
	}
	// The returned value decides, not which function was called last.
	switch l.Get(-1) {
	case lua.LString("allow"):
		if answer.quotes == nil {
			return policyAnswer{}, errors.New("return allow(...) with the user's words")
		}
		answer.block = ""
	case lua.LString("block"):
		answer.quotes = nil
	case lua.LNil:
		answer = policyAnswer{}
	default:
		return policyAnswer{}, errors.New("decide must return allow(...), block(...) or nothing")
	}
	return answer, nil
}

func policyError(err error) error {
	message, _, _ := strings.Cut(err.Error(), "\nstack traceback")
	return fmt.Errorf("policy error: %s", message)
}

func toLua(l *lua.LState, v any) lua.LValue {
	switch v := v.(type) {
	case string:
		return lua.LString(v)
	case int:
		return lua.LNumber(v)
	case []any:
		t := l.NewTable()
		for _, item := range v {
			t.Append(toLua(l, item))
		}
		return t
	case map[string]any:
		t := l.NewTable()
		for key, item := range v {
			t.RawSetString(key, toLua(l, item))
		}
		return t
	}
	return lua.LNil
}
