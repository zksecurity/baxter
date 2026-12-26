package convscope

import (
	"context"
	"errors"
	"fmt"
	"strings"

	lua "github.com/yuin/gopher-lua"

	"github.com/zksecurity/baxter/internal/decider"
)

// runLua runs a program that defines decide(req, ctx).
func runLua(ctx context.Context, source string, turns int, facts Facts, req decider.RequestInfo, covers func(string) (bool, error)) (bool, error) {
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

	if covers != nil {
		l.SetGlobal("covers", l.NewFunction(func(l *lua.LState) int {
			holds, err := covers(l.CheckString(1))
			if err != nil {
				l.RaiseError("%s", err)
			}
			l.Push(lua.LBool(holds))
			return 1
		}))
	}
	if err := l.DoString(source); err != nil {
		return false, policyError(err)
	}
	decide, ok := l.GetGlobal("decide").(*lua.LFunction)
	if !ok {
		return false, errors.New("the policy has no function decide(req, ctx)")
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
	about := map[string]any{"repos": repos, "prefix": facts.Prefix, "created": created, "used": used, "turns": turns}
	if err := l.CallByParam(lua.P{Fn: decide, NRet: 1, Protect: true}, toLua(l, request), toLua(l, about)); err != nil {
		return false, policyError(err)
	}
	answer, ok := l.Get(-1).(lua.LBool)
	if !ok {
		return false, errors.New("decide must return true or false")
	}
	return bool(answer), nil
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
