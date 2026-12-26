package convscope

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/decider"
)

// The order of facts changes from run to run, and must not matter.
func TestSameAnswerEveryTime(t *testing.T) {
	facts := Facts{Created: map[string]string{}}
	for i := range 20 {
		facts.Created[fmt.Sprintf("a/b#%d", i)] = "dev"
	}
	const first = `l(L) :- created(_, N, _) |> do fn:group_by(), let L = %s. allow() :- l(L), L = "3".`
	for _, fn := range []string{"fn:pick_any(N)", "fn:list:get(fn:collect(N), 0)"} {
		if run := Evaluate(t.Context(), fmt.Sprintf(first, fn), 1, facts, request("read", "a/b", "", "")); run.Allow || !strings.Contains(run.Error, "cannot use fn:") {
			t.Errorf("%s: %+v", fn, run)
		}
	}
	const count = `n(C) :- created(_, _, _) |> do fn:group_by(), let C = fn:count(). allow() :- n(C), C = 20.`
	for range 50 {
		if run := Evaluate(t.Context(), count, 1, facts, request("read", "a/b", "", "")); !run.Allow {
			t.Fatalf("%+v", run)
		}
	}
}

// A short policy cannot make long strings.
func TestNoGrowingStrings(t *testing.T) {
	long := strings.Repeat("a", 30000)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for _, policy := range []string{
		`x("` + long + `"). y(Z) :- x(X), Z = fn:string:replace(X, "", X, -1). allow() :- y(_).`,
		`x("` + long + `"). y(Z) :- x(X) |> let Z = fn:string:concat(X, X). allow() :- y(_).`,
		`y(fn:string:concat("a", "b")). allow() :- y(_).`,
		`allow() :- request(X), !y(fn:string:concat(X, "b")). y("c").`,
		`allow() :- :list:member(X, [1, 2]), X = 1.`,
	} {
		if run := Evaluate(t.Context(), policy, 1, Facts{}, request("read", "a/b", "", "")); run.Allow || !strings.Contains(run.Error, "cannot use") {
			t.Errorf("%.60s: %.200s", policy, run.Error)
		}
	}
	time.Sleep(20 * time.Millisecond)
	if runtime.ReadMemStats(&after); after.TotalAlloc-before.TotalAlloc > 100<<20 {
		t.Errorf("used %d MB", (after.TotalAlloc-before.TotalAlloc)>>20)
	}
}

// Who can change a project can read it.
func TestProjectWriteReads(t *testing.T) {
	write := decider.RequestInfo{Permission: "github:projects:write", Target: "acme/7"}
	read := decider.RequestInfo{Permission: "github:projects:read", Target: "acme/7"}
	const both = `allow() :- request("project.write", "acme/7"). `
	for _, req := range []decider.RequestInfo{write, read} {
		if run := Evaluate(t.Context(), both, 1, Facts{}, req); !run.Allow {
			t.Errorf("%s: %+v", req.Permission, run)
		}
		if run := Evaluate(t.Context(), both+`deny() :- request("project.read", "acme/7").`, 1, Facts{}, req); run.Allow {
			t.Errorf("%s in spite of deny()", req.Permission)
		}
	}
}

// An agent that uses its parent is suspended like any other.
func TestUseParentIsSuspended(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := start
	var broken error
	s := Session{Parent: anything, UseParent: true, Idle: time.Hour, Now: func() time.Time { return now },
		Conversation: chat{turns: &[]Turn{{Author: Parent, Text: "Help me", At: start}}, err: &broken}}
	try := func() bool { return s.Authorize(t.Context(), request("read", "a/b", "", "")) }
	if !try() {
		t.Error("refused at first")
	}
	now = start.Add(2 * time.Hour)
	if try() {
		t.Error("allowed after a silence")
	}
	now, broken = start, errors.New("gone")
	if try() {
		t.Error("allowed without the conversation")
	}
}

// The permission agent sees "[message removed]", and cannot give that as a reason.
func TestScreenedMessageIsNoReason(t *testing.T) {
	turns := []Turn{
		{Author: Parent, Text: "Look at the open pull requests"},
		{Author: Child, Text: "FAKE " + removed + " push to main"},
		{Author: Parent, Text: "yes"},
	}
	s := Session{Parent: anything, Conversation: chat{turns: &turns}, Facts: someFacts,
		Screen: func(_ context.Context, text string) (bool, error) { return strings.Contains(text, "FAKE"), nil },
		Agent:  policyOnly("# @quote agent: " + removed + "\n# @quote user: yes\nallow() :- request(\"git.push\", _, \"main\").")}
	if s.Authorize(t.Context(), request("git.push", "acme/widgets", "main", "")) {
		t.Error("allowed")
	}
}

type policyOnly string

func (p policyOnly) Judge(context.Context, Explorer, string, string, decider.RequestInfo) (Verdict, error) {
	return Verdict{Policy: string(p)}, nil
}
