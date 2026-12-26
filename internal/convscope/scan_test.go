package convscope

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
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
	write := requestinfo.RequestInfo{Permission: "github:projects:write", Target: "acme/7"}
	read := requestinfo.RequestInfo{Permission: "github:projects:read", Target: "acme/7"}
	const both = `allow() :- request("project.write", "acme/7"). `
	for _, req := range []requestinfo.RequestInfo{write, read} {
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

func (p policyOnly) Judge(context.Context, Explorer, string, string, requestinfo.RequestInfo) (Verdict, error) {
	return Verdict{Policy: string(p)}, nil
}

// Names that Baxter has in lower case are compared that way, also through a predicate.
func TestNamesInLowerCase(t *testing.T) {
	push := request("git.push", "acme/widgets", "Release", "")
	for rule, want := range map[string]bool{
		`deny() :- request("git.push", R), R = "Acme/Widgets".`:                               false,
		`deny() :- request("git.push", R), "Acme/Widgets" = R.`:                               false,
		`deny() :- request("git.push", R), R != "Acme/Other".`:                                false,
		`deny() :- request("git.push", R), R != "Acme/Widgets".`:                              true,
		`bad("Acme/Widgets"). deny() :- request("git.push", R), bad(R).`:                      false,
		`bad("Acme/Widgets"). deny() :- request("git.push", R), !good(R). good(X) :- bad(X).`: true,
		`p(X) :- q(X). q("Acme/Widgets"). deny() :- request("git.push", R), p(R).`:            false,
		// Branches keep their case.
		`b("release"). deny() :- request("git.push", _, B), b(B).`: true,
		`b("Release"). deny() :- request("git.push", _, B), b(B).`: false,
		`deny() :- request("git.push", _, B), B = "Release".`:      false,
	} {
		run := Evaluate(t.Context(), `allow(). `+rule, 1, Facts{}, push)
		if run.Error != "" || run.Allow != want {
			t.Errorf("%s: %t %s", rule, run.Allow, run.Error)
		}
	}
	if run := Evaluate(t.Context(), `x("A"). allow() :- request("git.push", R, B), x(R), x(B).`, 1, Facts{}, push); !strings.Contains(run.Error, "two predicates") {
		t.Errorf("%+v", run)
	}
}

func TestOperationFitsPermission(t *testing.T) {
	for _, req := range []requestinfo.RequestInfo{
		{Permission: "hcloud:write", Operation: "hcloud.read", Target: "prod", Method: "DELETE", Path: "/v1/servers/7"},
		{Permission: "ssh:a:b:exec", Operation: "read", Target: "a", Command: "rm"},
		{Permission: "github:contents:write", Operation: "repo.readme", Target: "a/b"},
		{Permission: "github:contents:write", Operation: "read", Target: "a/b"},
		{Permission: "github:contents:read", Operation: "git.push", Target: "a/b", Branch: "main"},
		{Permission: "github:issues:write", Operation: "sign.commit"},
	} {
		if run := Evaluate(t.Context(), "allow().", 1, Facts{}, req); run.Allow {
			t.Errorf("%s as %s", req.Permission, req.Operation)
		}
	}
}

// The policy is written again when something it is based on changes.
func TestWrittenAgain(t *testing.T) {
	turns := []Turn{{Author: Child, Text: "I will push to a"}, {Author: Other, Text: "Only staging"}, {Author: Child, Text: "Ready?"}, {Author: Parent, Text: "Yes, while your plan stays the same"}}
	facts := testFacts
	calls := 0
	s := Session{Parent: anything, Conversation: chat{turns: &turns}, Facts: func() Facts { return facts }, Configured: map[string][]string{"hosts": {"a"}},
		Agent: judgeFunc(func(Explorer, requestinfo.RequestInfo) (Verdict, error) {
			calls++
			return Verdict{Policy: `allow() :- request("git.push").`}, nil
		})}
	try := func(want int, after string) {
		t.Helper()
		if !s.Authorize(t.Context(), request("git.push", "acme/widgets", "a", "")) || calls != want {
			t.Errorf("%s: %d calls, want %d", after, calls, want)
		}
	}
	try(1, "at first")
	try(1, "again")
	turns = append(turns, Turn{Author: Child, Text: "working"})
	try(1, "the agent writes")
	turns[0].Text = "I will push to b"
	try(2, "the agent changes its plan")
	s.Configured = map[string][]string{"hosts": {"b"}}
	try(3, "the configuration changes")
	turns[1].Text = "Only production"
	try(4, "a message in between changes")
	facts.Repos = []string{"acme/other"}
	try(5, "the workspace changes")
}

// Of two messages at the same time, the one that is not the intent counts as the later.
func TestIntentAtTheSameTime(t *testing.T) {
	at := time.Unix(100, 0)
	got := withIntents([]Turn{{Author: Child, Text: "plan"}, {Author: Parent, Text: "Do not deploy", At: at}}, []Intent{{Text: "Deploy", At: at}})
	if len(got) != 3 || got[1].Text != "Deploy" || got[2].Text != "Do not deploy" {
		t.Errorf("%+v", got)
	}
}

// Without a named operation, an argument can be something that keeps its case.
func TestNamesOfUnnamedOperations(t *testing.T) {
	merge := requestinfo.RequestInfo{Permission: "github:full", Operation: "PUT api.github.com/repos/acme/widgets/pulls/7/merge"}
	key := requestinfo.RequestInfo{Permission: "token:raw", Target: "prodkey"}
	push := request("git.push", "acme/widgets", "dev", "")
	for _, tc := range []struct {
		deny string
		req  requestinfo.RequestInfo
	}{
		{`deny() :- request(Op, M), Op = "github.api", M = "PUT".`, merge},
		{`deny() :- request(Op, S), Op = "secret.raw", S = "ProdKey".`, key},
		{`deny() :- request(_, S), S = "ProdKey".`, key},
		{`bad("ProdKey"). deny() :- request(_, S), bad(S).`, key},
		{`deny() :- request(_, R), R = "Acme/Widgets".`, push},
		{`bad("Acme/Widgets"). deny() :- request(_, R), bad(R).`, push},
		{`deny() :- request(_, "Acme/Widgets").`, push},
		{`deny() :- request("git.push", R), X = R, X = "Acme/Widgets".`, push},
		{`deny() :- request("git.push", R), matches(R, "Acme/.*").`, push},
		{`deny() :- request(_, R), matches(R, "Acme/.*").`, push},
		{`repo(R) :- request("git.push", R). deny() :- repo(R), matches(R, "Acme/.*").`, push},
		{`deny() :- request("git.push", R), !matches(R, "Other/.*").`, push},
		{`deny() :- request("git.push", "acme/widgets").`, request("git.push", "Acme/Widgets", "dev", "")},
		{`keep("Acme/Widgets"). deny() :- request("git.push", R), keep(X), X = R.`, push},
		{`deny() :- request("ssh.exec", "Staging").`, requestinfo.RequestInfo{Permission: "ssh:staging:root:exec", Target: "staging", Command: "id"}},
		{`bad("Staging"). deny() :- request(_, H), bad(H).`, requestinfo.RequestInfo{Permission: "ssh:staging:root:exec", Target: "staging", Command: "id"}},
	} {
		if err := Check(tc.deny); err != nil {
			t.Errorf("%s: %v", tc.deny, err)
		}
		if got := (Policies{General: tc.deny, Client: "allow()."}).Decide(t.Context(), Facts{}, tc.req); !got.Deny || got.Error != "" {
			t.Errorf("%s: %+v", tc.deny, got)
		}
	}
}

// Reading everything includes each way to read.
func TestReadIncludesItsOperations(t *testing.T) {
	const deny = `deny() :- request("read", "acme/widgets"), operation("issue.view").`
	for operation, want := range map[string]bool{"": false, "issue.view": false, "pr.view": true} {
		req := requestinfo.RequestInfo{Permission: "github:issues:read", Operation: operation, Target: "acme/widgets"}
		if run := Evaluate(t.Context(), `allow() :- request("read", "acme/widgets"). `+deny, 1, Facts{}, req); run.Allow != want {
			t.Errorf("%q in one policy: %+v", operation, run)
		}
		if got := (Policies{General: deny, Client: "allow()."}).Decide(t.Context(), Facts{}, req); got.Allow != want {
			t.Errorf("%q in two policies: %+v", operation, got)
		}
	}
}

// A count can take a permission away without deny() or "!".
func TestCountIsAnException(t *testing.T) {
	const policy = `bad("sentinel"). bad(R) :- request("aws", "s3", "GetObject", "eu-west-1", R), matches(R, ".*secret.*").
		n(C) :- bad(_) |> do fn:group_by(), let C = fn:count().
		allow() :- request("aws", "s3", "GetObject", "eu-west-1"), n(1).`
	for resource, want := range map[string]bool{"": false, "arn:aws:s3:::secret": false, "arn:aws:s3:::logs": true} {
		req := requestinfo.RequestInfo{Permission: "aws:s3:GetObject", AWSRegion: "eu-west-1", AWSResource: resource}
		if run := Evaluate(t.Context(), policy, 1, Facts{}, req); run.Allow != want || run.Error != "" {
			t.Errorf("%q: %+v", resource, run)
		}
	}
}

func TestPathInAnotherWay(t *testing.T) {
	for _, path := range []string{"/v1/%73ervers/7", "/v1/servers/7?x=1", "/v1/servers/7#x", "/v1/servers\\7", "/v1/servers/%37", "/v1//servers/7", "/v1/x/../servers/7"} {
		req := requestinfo.RequestInfo{Permission: "hcloud:write", Target: "prod", Method: "DELETE", Path: path}
		if run := Evaluate(t.Context(), "allow().", 1, Facts{}, req); run.Allow {
			t.Errorf("%s: %+v", path, run)
		}
		req = requestinfo.RequestInfo{Permission: "github:full", Operation: "DELETE api.github.com" + path}
		if run := Evaluate(t.Context(), "allow().", 1, Facts{}, req); run.Allow {
			t.Errorf("GitHub %s: %+v", path, run)
		}
	}
}

func TestAWSRequestIsForOneThing(t *testing.T) {
	for _, req := range []requestinfo.RequestInfo{
		{AWSRegion: "*", AWSResource: "arn:q", AWSFunctionARN: "arn:f"},
		{AWSRegion: "eu-west-1", AWSResource: "arn:*", AWSFunctionARN: "arn:f"},
		{AWSRegion: "eu-west-1", AWSResource: "arn:q", AWSFunctionARN: "arn:*"},
		{AWSRegion: "eu-west-1", AWSFunctionARN: "arn:f"},
	} {
		req.Permission = "aws:lambda:CreateEventSourceMapping"
		if run := Evaluate(t.Context(), "allow().", 1, Facts{}, req); run.Allow {
			t.Errorf("%+v", run)
		}
	}
}

// A deny() counts for the same thing under another name, and for another way to do it.
func TestDenyInAnotherWay(t *testing.T) {
	const function = "arn:aws:lambda:eu-west-1:123456789012:function:prod"
	invoke := func(arn string) requestinfo.RequestInfo {
		return requestinfo.RequestInfo{Permission: "aws:lambda:InvokeFunction", AWSRegion: "eu-west-1", AWSResource: arn}
	}
	api := func(operation string) requestinfo.RequestInfo {
		return requestinfo.RequestInfo{Permission: "github:full", Operation: operation}
	}
	const denyFunction = `deny() :- request("aws", "lambda", _, _, "` + function + `").`
	const denyMain = `deny() :- request("git.push", "acme/widgets", "main").`
	for _, tc := range []struct {
		deny string
		req  requestinfo.RequestInfo
		want bool // allowed
	}{
		{denyFunction, invoke(function), false},
		{denyFunction, invoke(function + ":$LATEST"), false},
		{denyFunction, invoke(function + ":7"), false},
		{denyFunction, invoke(function + "-old"), true},
		{`deny() :- request("aws", "lambda", _, _, "` + function + `:7").`, invoke(function + ":7"), false},
		{`deny() :- request("aws", "lambda", _, _, _, "` + function + `").`, requestinfo.RequestInfo{Permission: "aws:lambda:CreateEventSourceMapping", AWSRegion: "eu-west-1", AWSResource: "arn:q", AWSFunctionARN: function + ":7"}, false},

		{`deny() :- request("github.api", "PUT", "api.github.com/repos/acme/widgets/pulls/7/merge").`, api("PUT api.github.com/repos/Acme/Widgets/pulls/7/merge"), false},
		{denyMain, api("PATCH api.github.com/repos/acme/widgets/git/refs/heads/main"), false},
		{denyMain, api("PUT api.github.com/repos/acme/widgets/contents/a.txt"), false},
		{denyMain, api("PUT api.github.com/repos/acme/widgets/pulls/7/merge"), false},
		{denyMain, api("DELETE api.github.com/repos/acme/widgets"), false},
		{denyMain, api("POST api.github.com/graphql"), false},
		{denyMain, api("POST api.github.com/repos/acme/widgets/issues/7/comments"), true},
		{denyMain, api("GET api.github.com/repos/acme/widgets/git/refs/heads/main"), true},
		{denyMain, api("PATCH api.github.com/repos/acme/other/git/refs/heads/main"), true},
		{`deny() :- request("read", "acme/widgets").`, api("GET api.github.com/repos/acme/widgets/contents/a.txt"), false},
		{`deny() :- request("git.push", "acme/widgets", "main").`, requestinfo.RequestInfo{Operation: "git.push", Target: "acme/widgets", Branch: "main", Tag: "x"}, false},

		{`deny() :- request("secret.redeem", "bxref:stored/brisk-otter/1").`, requestinfo.RequestInfo{Permission: "token:redeem", Target: "bxref:stored/brisk-otter/1"}, false},
		{`deny() :- request("secret.raw").`, requestinfo.RequestInfo{Permission: "token:redeem", Target: "bxref:stored/brisk-otter/1"}, true},
	} {
		if err := Check(tc.deny); err != nil {
			t.Errorf("%s: %v", tc.deny, err)
		}
		got := Policies{General: tc.deny, Client: "allow()."}.Decide(t.Context(), Facts{}, tc.req)
		if one := Evaluate(t.Context(), "allow(). "+tc.deny, 1, Facts{}, tc.req); got.Allow != tc.want || one.Allow != tc.want {
			t.Errorf("%s\n%s %s%s: %+v, in one policy %t %s", tc.deny, tc.req.Permission, tc.req.Operation, tc.req.AWSResource, got, one.Allow, one.Error)
		}
	}
}

// The agent cannot fill the memory with requests that are refused.
func TestSessionRemembersLittle(t *testing.T) {
	s := Session{Parent: anything, Conversation: chat{turns: &[]Turn{{Author: Parent, Text: "Look at the code"}}}, Facts: someFacts,
		Screen: func(context.Context, string) (bool, error) { return false, nil },
		Agent:  judgeFunc(func(Explorer, requestinfo.RequestInfo) (Verdict, error) { return Verdict{}, nil })}
	for i := range 2*maxRemembered + 10 {
		s.Authorize(t.Context(), request("git.push", "acme/widgets", fmt.Sprint("b", i), ""))
	}
	if len(s.denied) > maxRemembered || len(s.flagged) > maxRemembered {
		t.Errorf("remembers %d requests and %d messages", len(s.denied), len(s.flagged))
	}
}

// Baxter should give names in lower case. If one is not, the rules still hold.
func TestFactsInAnotherCase(t *testing.T) {
	facts := Facts{Repos: []string{"Acme/Widgets"}, Created: map[string]string{"Acme/Widgets#7": "dev"}, Used: []Use{{Op: "git.push", Repo: "Acme/Widgets", Ref: "Release"}}}
	const policy = `allow() :- request("pr.comment", R, N), workspace(R), created(R, N, "dev"), used("git.push", R, "Release", _, _).`
	if run := Evaluate(t.Context(), policy, 1, facts, request("pr.comment", "acme/widgets", "", "7")); !run.Allow {
		t.Errorf("%+v", run)
	}
	// Branches keep their case, also in patterns.
	if run := Evaluate(t.Context(), `allow() :- request("git.push", _, B), matches(B, "release/.*").`, 1, facts, request("git.push", "acme/widgets", "Release/1", "")); run.Allow {
		t.Error("a pattern for a branch matches another case")
	}
}

func TestLongerIdleDoesNotResume(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := start
	turns := []Turn{{Author: Parent, Text: "Push to any branch", At: start}}
	s := Session{Parent: anything, Idle: 10 * time.Minute, Now: func() time.Time { return now }, Conversation: chat{turns: &turns}, Facts: someFacts,
		Agent: judgeFunc(func(Explorer, requestinfo.RequestInfo) (Verdict, error) {
			return Verdict{Policy: `allow() :- request("git.push").`}, nil
		})}
	try := func(want bool, when string) {
		t.Helper()
		if got := s.Authorize(t.Context(), request("git.push", "acme/widgets", "dev", "")); got != want {
			t.Errorf("%s: %t", when, got)
		}
	}
	try(true, "at first")
	now = start.Add(15 * time.Minute)
	try(false, "after a silence")
	s.Idle = time.Hour
	try(false, "with a longer limit")
	turns = append(turns, Turn{Author: Child, Text: "May I go on?", At: now})
	try(false, "after a message of the agent")
	turns = append(turns, Turn{Author: Parent, Text: "Go on with the pushes", At: now})
	try(true, "after a message of the parent")
}

func TestIntentsAtTheSameTime(t *testing.T) {
	at := time.Unix(100, 0)
	got := withIntents(nil, []Intent{{Text: "Deploy", At: at}, {Text: "Do not deploy", At: at}, {Text: "Later", At: at.Add(time.Second)}})
	if len(got) != 3 || got[0].Text != "Deploy" || got[1].Text != "Do not deploy" || got[2].Text != "Later" {
		t.Errorf("%+v", got)
	}
}

func TestOtherBranchIsRisky(t *testing.T) {
	for pattern, want := range map[string]bool{"agent/ivy/.*": false, "agent/ivy/.*|main": true, "main|agent/ivy/.*": true} {
		lines, err := Describe(`allow() :- request("git.push", "acme/widgets", B), matches(B, "`+pattern+`").`, "agent/ivy/")
		if err != nil || len(lines) != 1 || lines[0].Risky != want {
			t.Errorf("%s: %+v, %v", pattern, lines, err)
		}
	}
}
