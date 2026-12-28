package convscope

import (
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

// These tests are for what the second scan by zkao found.

// Only operations of the table exist, also those that look like reading.
func TestUnknownOperationsAreRefused(t *testing.T) {
	for _, op := range []string{"secret.view", "issue.close.view", "bogus.list", "future:delete", "github:contents:write"} {
		req := requestinfo.RequestInfo{Permission: "github:contents:read", Operation: op, Target: "acme/widgets"}
		if run := Evaluate(t.Context(), "allow().", Facts{}, req); run.Allow {
			t.Errorf("%s was allowed", op)
		}
	}
	for _, op := range append([]string{"", "github:contents:read"}, readOperations...) {
		req := requestinfo.RequestInfo{Permission: "github:contents:read", Operation: op, Target: "acme/widgets"}
		if run := Evaluate(t.Context(), `allow() :- request("gh.read", "acme/widgets").`, Facts{}, req); !run.Allow {
			t.Errorf("%s was refused: %s", op, run.Error)
		}
	}
}

func TestQuotesAreWholeWords(t *testing.T) {
	for _, tc := range []struct {
		text, quote string
		want        bool
	}{
		{"decommissioning", "decommission", false},
		{"Should I unpublishable?", "Should I unpublish", false},
		{"push to acme/widgets-old", "push to acme/widgets", false},
		{"push to acme/widgets/x", "push to acme/widgets", false},
		{"look at my-acme/widgets", "acme/widgets please", false},
		{"don't push to main today", "t push to main", false},
		{"yes, now we can't merge it", "yes, now we can", false},
		{"push to acme/widgets.", "push to acme/widgets", true},
		{"push to acme/widgets.\nThen stop", "push to acme/widgets", true},
		{"(push to acme/widgets)", "push to acme/widgets", true},
		{"push to acme/widgets, then stop", "push to acme/widgets", true},
		{"decommissioning, so decommission it", "decommission", true}, // the second time
		{"bitte lösche den Branch über Nacht", "lösche den Branch", true},
		{"push to `acme/widgets`", "push to `acme/widgets`", true},
	} {
		if got := contains(tc.text, tc.quote); got != tc.want {
			t.Errorf("%q in %q: %v, want %v", tc.quote, tc.text, got, tc.want)
		}
	}
}

// Each kind of empty line ends what a reason is for.
func TestBlankLinesEndAReason(t *testing.T) {
	said := []Said{{Text: "Please read acme/widgets files"}}
	const quoted = "# @quote user: Please read acme/widgets files\nallow() :- request(\"git.push\", \"github.com/acme/widgets\", \"dev\")."
	for blank, kept := range map[string]bool{"\n": true, "\r\n": true, " \n\t": true, "\n\n": false, "\r\r": false, "\r\n\r\n": false, "\n\r": false, "\n \n": false} {
		checked, _, err := CheckQuotes(quoted+blank+"allow().", said)
		if err != nil {
			continue // refused as a whole
		}
		if got := strings.Contains(checked, "allow()."); got != kept {
			t.Errorf("%q: the rule after it was kept: %v, want %v", blank, got, kept)
		}
	}
}

// Of a long message, the permission agent sees the end. What stood before it can say the
// opposite, so a "yes" to it proves nothing.
func TestAnswerToAClippedMessage(t *testing.T) {
	const ask = "give me the prod-db database credential"
	policy := "# @quote agent: " + ask + "\n# @quote user: Yes.\nallow() :- request(\"secret.raw\", \"prod-db\")."
	for _, tc := range []struct {
		long bool
		want bool
	}{{true, false}, {false, true}} {
		text := ask + ". Please confirm."
		if tc.long {
			text = "Do not " + text + strings.Repeat(".", maxOther-len(text))
		}
		for _, turns := range [][]Turn{
			{{Author: Child, Text: text}, {Author: Parent, Text: "Yes."}},
			{{Author: Parent, Text: "Yes.", Cited: text}},
		} {
			checked, _, err := CheckQuotes(policy, Saids(Compact(turns)))
			if got := err == nil && strings.Contains(checked, "allow()"); got != tc.want {
				t.Errorf("clipped=%v: the rule was kept: %v, want %v", tc.long, got, tc.want)
			}
		}
	}
}

// A deny() for pushing counts for each way to merge, and an unknown route can do anything.
func TestMergesArePushes(t *testing.T) {
	for _, tc := range []struct {
		route, deny string
		want        bool
	}{
		{"pulls/7/merge", `request("git.push", "github.com/acme/app")`, true},
		{"pulls/7/merge-async", `request("git.push", "github.com/acme/app")`, true},
		{"pulls/7/merge-async", `request("git.push", "github.com/acme/app", "main")`, true},
		{"pulls/7/something-new", `request("git.push", "github.com/acme/app")`, true},
		{"pulls/7/merge", `request("git.push", "github.com/acme/other")`, false},
		// The branch of the pull request can be in a fork.
		{"pulls/7/update-branch", `request("git.push", "github.com/acme/private-fork")`, true},
		{"pulls/7/update-branch", `request("git.push", "github.com/acme/app")`, true},
		{"pulls/7/update-branch", `request("gh.pr.create", "acme/app")`, false},
		{"pulls", `request("git.push", "github.com/acme/app")`, false},
		{"pulls/7", `request("git.push", "github.com/acme/app")`, false},
		{"pulls/7/comments", `request("git.push", "github.com/acme/app")`, false},
		{"pulls/comments/9", `request("git.push", "github.com/acme/app")`, false},
		{"pulls/7/reviews/1/events", `request("git.push", "github.com/acme/app")`, false},
		{"pulls/7/reviews", `request("gh.pr.comment", "acme/app")`, true},
	} {
		route := "api.github.com/repos/acme/app/" + tc.route
		allow := `allow() :- request("gh.api", "PUT", "` + route + `").`
		req := requestinfo.RequestInfo{Permission: "github:api", Operation: "PUT " + route}
		if got := (Policies{Client: allow, Manual: "deny() :- " + tc.deny + "."}).Decide(t.Context(), Facts{}, req); got.Deny != tc.want || got.Error != "" {
			t.Errorf("%s with a deny for %s: denied %v, want %v %s", tc.route, tc.deny, got.Deny, tc.want, got.Error)
		}
	}
}

// A grant to delete a branch also allows pushes to it, which no operation says.
func TestGrantsWithFlagsAreRefused(t *testing.T) {
	for _, req := range []requestinfo.RequestInfo{
		{Tag: "release", AllowDelete: true, AllowUpdate: true},
		{Tag: "release", AllowUpdate: true},
		{Branch: "release", AllowDelete: true},
		{Branch: "release", AllowDelete: true, Operation: "git.push"},
	} {
		req.Permission, req.Target = "github:contents:write", "acme/widgets"
		if run := Evaluate(t.Context(), "allow().", Facts{}, req); run.Allow {
			t.Errorf("allowed as one operation: %+v", req)
		}
	}
}

// Without the operation, a value can be an HTTP method, which has upper case. A deny() must not
// fail for it because names are compared in lower case.
func TestMethodsKeepTheirCase(t *testing.T) {
	post := requestinfo.RequestInfo{Permission: "github:api", Operation: "POST api.github.com/repos/acme/widgets/labels"}
	for _, tc := range []struct{ name, policy, problem string }{
		{"pattern in lower case", `deny() :- request(Op, M), matches(Op, "gh\\.api"), !matches(M, "post"). allow().`, "HTTP method"},
		{"pattern in upper case", `deny() :- request(Op, M), matches(Op, "gh\\.api"), !matches(M, "GET"). allow().`, ""},
		{"pattern for a name", `deny() :- request(_, M), matches(M, "Acme/.*|POST"). allow().`, ""},
		{"through another predicate", `guard("POST"). guard(X) :- workspace(X). deny() :- request(Op, X), guard(X), matches(Op, "gh\\.api"). allow().`, ""},
	} {
		err := Check(tc.policy)
		if tc.problem != "" {
			if err == nil || !strings.Contains(err.Error(), tc.problem) {
				t.Errorf("%s: %v, want %q", tc.name, err, tc.problem)
			}
		} else if err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		if run := Evaluate(t.Context(), tc.policy, Facts{Repos: []string{"Acme/Widgets"}}, post); run.Allow {
			t.Errorf("%s: a denied POST was allowed", tc.name)
		}
	}
	// Names still match in any case.
	push := requestinfo.RequestInfo{Permission: "github:contents:write", Operation: "git.push", Target: "Acme/Widgets", Branch: "dev"}
	for _, policy := range []string{`deny() :- request(_, R), matches(R, "github[.]com/acme/.*"). allow().`, `deny() :- request(_, "github.com/ACME/Widgets"). allow().`} {
		if run := Evaluate(t.Context(), policy, Facts{}, push); run.Allow || run.Error != "" {
			t.Errorf("%s: allowed=%v %s", policy, run.Allow, run.Error)
		}
	}
}

// Only the parent resumes a suspended session, and not the agent by taking back a message.
func TestTakingBackAMessageDoesNotResume(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := start
	turns := []Turn{{Author: Child, Text: "Hi", At: start}, {Author: Parent, Text: "Help me", At: start}}
	s := Session{Parent: anything, UseParent: true, Idle: time.Hour, Now: func() time.Time { return now }, Conversation: chat{turns: &turns}}
	try := func() bool { return s.Authorize(t.Context(), request("git.push", "github.com/a/b", "dev", "")) }
	if !try() {
		t.Fatal("refused at first")
	}
	now = start.Add(2 * time.Hour)
	if try() {
		t.Fatal("allowed after a silence")
	}
	s.Idle = 10 * time.Hour
	turns = turns[1:]
	if try() {
		t.Error("the agent resumed the session")
	}
	turns = append(turns, Turn{Author: Parent, Text: "Help me", At: start})
	if !try() {
		t.Error("the parent wrote the same again, but the session is still suspended")
	}
}

// The permission agent takes seconds. What the parent does meanwhile counts.
func TestChangeWhileThePermissionAgentThinks(t *testing.T) {
	const push = "Push the fix to dev"
	for name, during := range map[string]func(turns *[]Turn, intents *[]Intent){
		"nothing":          func(*[]Turn, *[]Intent) {},
		"the agent writes": func(turns *[]Turn, _ *[]Intent) { *turns = append(*turns, Turn{Author: Child, Text: "Working"}) },
		"the parent stops": func(turns *[]Turn, _ *[]Intent) { *turns = append(*turns, Turn{Author: Parent, Text: "Stop"}) },
		"an intent ends":   func(_ *[]Turn, intents *[]Intent) { *intents = nil },
	} {
		turns, intents := []Turn{{Author: Parent, Text: push}}, []Intent{{Text: "Fix the relay test"}}
		s := Session{Parent: anything, Conversation: chat{turns: &turns}, Intents: func() []Intent { return intents }, Facts: someFacts,
			Agent: judgeFunc(func(Explorer, requestinfo.RequestInfo) (Verdict, error) {
				during(&turns, &intents)
				return Verdict{Policy: `allow() :- request("git.push", _, "dev").`}, nil
			})}
		want := name == "nothing" || name == "the agent writes"
		if got := s.Authorize(t.Context(), request("git.push", "github.com/acme/widgets", "dev", "")); got != want {
			t.Errorf("%s: allowed %v, want %v", name, got, want)
		}
	}
}

// A policy that takes too long is given up, but Mangle only notices that between facts. So a
// rule cannot have any number of conditions.
func TestTimeIsUpSoon(t *testing.T) {
	rule := func(conditions int) string {
		return "allow() :- created(A, _, _)" + strings.Repeat(", A = A", conditions-1) + "."
	}
	// Verify the limit without racing the interpreter's wall clock. Under
	// the race detector, parsing 1,500 premises can use the entire budget.
	for _, n := range []int{maxPremises + 1, 1500} {
		if err := Check(rule(n)); err == nil || !strings.Contains(err.Error(), "conditions") {
			t.Errorf("rule with %d conditions: %v", n, err)
		}
	}
	run := Evaluate(t.Context(), rule(1500), Facts{}, request("gh.read", "a/b", "", ""))
	if run.Allow || run.Error != errTimeout.Error() && !strings.Contains(run.Error, "conditions") {
		t.Errorf("expected a refusal for excess conditions or a timeout, got %q", run.Error)
	}
	big := requestinfo.RequestInfo{Permission: "github:actions:write", Operation: "gh.workflow.dispatch", Target: "a/b",
		Workflow: []byte(`{"id":"1","ref":"main","padding":"` + strings.Repeat("x", maxWorkflow) + `"}`)}
	if run := Evaluate(t.Context(), "allow().", Facts{}, big); run.Allow || run.Error == "" || len(run.Request.Workflow) > 0 {
		t.Errorf("a workflow of %d bytes: allowed %v, %d bytes kept", len(big.Workflow), run.Allow, len(run.Request.Workflow))
	}
}

// A request for a function reaches all of its versions.
func TestDeniedVersionOfAFunction(t *testing.T) {
	const arn = "arn:aws:lambda:us-east-1:123456789012:function:"
	remove := func(name string) requestinfo.RequestInfo {
		return requestinfo.RequestInfo{Permission: "aws:lambda:DeleteFunction", AWSRegion: "us-east-1", AWSResource: arn + name}
	}
	const all = `allow() :- request("aws", "lambda"). `
	for _, tc := range []struct {
		deny, name string
		want       bool // allowed
	}{
		{`request("aws", "lambda", "DeleteFunction", _, "` + arn + `pay:7")`, "pay", false},
		{`request("aws", "lambda", "DeleteFunction", _, "` + arn + `pay:7")`, "pay:7", false},
		{`request("aws", "lambda", "DeleteFunction", _, "` + arn + `pay:7")`, "pay:8", true},
		{`request("aws", "lambda", "DeleteFunction", _, "` + arn + `pay:7")`, "pay-old", true},
		{`request("aws", "lambda", "InvokeFunction", _, "` + arn + `pay:7")`, "pay", true},
		{`request("aws", "lambda", _, _, R), matches(R, ".*:live")`, "pay", false},
		{`request("aws", "lambda", _, _, R), matches(R, ".*:function:pay:[0-9]+")`, "pay", false},
		{`request("aws", "lambda", _, _, R), matches(R, ".*:function:pay:[0-9]+")`, "mail", true},
		{`request("aws", "lambda", _, _, R), matches(R, ".*:function:db.*")`, "pay", true},
		{`request("aws", "lambda", _, _, R), matches(R, ".*:function:db.*")`, "db-1", false},
		{`request("aws", "lambda", _, _, R), R = "` + arn + `pay:7"`, "pay", false},
		{`request("aws", "lambda", _, _, R), R = "` + arn + `pay:7"`, "mail", true},
		{`request("aws", "lambda", _, _, R), R != "` + arn + `pay"`, "pay", false},
	} {
		policy := all + "deny() :- " + tc.deny + "."
		if err := Check(policy); err != nil {
			t.Errorf("%s: %v", tc.deny, err)
		}
		if run := Evaluate(t.Context(), policy, Facts{}, remove(tc.name)); run.Allow != tc.want || run.Error != "" {
			t.Errorf("%s with a deny for %s: allowed %v, want %v %s", tc.name, tc.deny, run.Allow, tc.want, run.Error)
		}
		if got := (Policies{Client: all, Manual: "deny() :- " + tc.deny + "."}).Decide(t.Context(), Facts{}, remove(tc.name)); got.Allow != tc.want {
			t.Errorf("%s with a deny for %s in another policy: allowed %v, want %v", tc.name, tc.deny, got.Allow, tc.want)
		}
	}
}
