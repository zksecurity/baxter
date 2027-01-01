package permagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/decider"
	"github.com/zksecurity/baxter/internal/decider/requestinfo"
	"github.com/zksecurity/baxter/internal/secret"
)

func push(branch string) requestinfo.RequestInfo {
	return requestinfo.RequestInfo{Permission: "github:contents:write", Operation: "git.push", Target: "acme/widgets", Branch: branch, AgentID: "ivy"}
}

type judgeFunc func(convscope.Explorer, requestinfo.RequestInfo) (convscope.Verdict, error)

func (j judgeFunc) Judge(_ context.Context, e convscope.Explorer, _, _ string, req requestinfo.RequestInfo) (convscope.Verdict, error) {
	return j(e, req)
}

func TestDecideByPolicy(t *testing.T) {
	const intent = "Fix the relay test and push it to dev"
	calls := 0
	var failure error
	d := &Decider{Model: "m", Agent: judgeFunc(func(e convscope.Explorer, req requestinfo.RequestInfo) (convscope.Verdict, error) {
		calls++
		if !e.Whole || len(e.Turns) != 1 || !strings.HasPrefix(e.Turns[0].Text, "Fix the relay") || strings.Join(e.Configured["hosts"], ",") != "staging" {
			t.Errorf("the model sees %+v", e)
		}
		return convscope.Verdict{Policy: "# @quote user: " + e.Turns[0].Text + "\nallow() :- request(\"git.push\", \"github.com/acme/widgets\", \"dev\")."}, failure
	})}
	decide := func(intent string, req requestinfo.RequestInfo) (decider.Result, error) {
		return d.Decide(t.Context(), decider.Input{Intent: intent, Request: req, Known: decider.Known{Hosts: []string{"staging"}}}, decider.Options{})
	}
	for i, tc := range []struct {
		intent, branch string
		approved       bool
		calls          int
	}{
		{intent, "dev", true, 1},
		{intent, "dev", true, 1},                           // the policy settles it
		{intent, "main", false, 2},                         // it does not, so the model looks again
		{intent, "main", false, 2},                         // and is not asked twice
		{intent, "dev", true, 2},                           //
		{"Fix the relay docs and push it", "dev", true, 3}, // another intent has another policy
	} {
		res, err := decide(tc.intent, push(tc.branch))
		if err != nil || res.Approved != tc.approved || calls != tc.calls || res.Stage != StagePolicy || res.Policy == "" {
			t.Errorf("%d: %+v %v after %d calls, want %v after %d", i, res, err, calls, tc.approved, tc.calls)
		}
	}
	other := push("dev")
	other.AgentID = "oak"
	if _, err := decide(intent, other); err != nil || calls != 4 {
		t.Errorf("another agent used the same policy: %d calls, %v", calls, err)
	}
	if res, err := decide(intent, requestinfo.RequestInfo{Permission: "new:thing"}); err != nil || res.Approved || calls != 4 {
		t.Errorf("an unknown operation: %+v %v", res, err)
	}
	failure = errors.New("down")
	if res, err := decide("Fix the relay again", push("dev")); err == nil || res.Approved || !errors.Is(err, decider.ErrDeciderFailed) {
		t.Errorf("a failed call: %+v %v", res, err)
	}
	failure = nil
	if res, err := decide("Fix the relay again", push("dev")); err != nil || !res.Approved {
		t.Errorf("a failure was remembered: %+v %v", res, err)
	}
}

func TestPoliciesAreBounded(t *testing.T) {
	d := &Decider{Agent: judgeFunc(func(convscope.Explorer, requestinfo.RequestInfo) (convscope.Verdict, error) {
		return convscope.Verdict{}, nil
	})}
	for i := range maxPolicies + 5 {
		if _, err := d.Decide(t.Context(), decider.Input{Intent: fmt.Sprint("task ", i), Request: push("dev")}, decider.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, first := d.policies[policyKey{"ivy", "task 0"}]; len(d.policies) != maxPolicies || first {
		t.Errorf("%d policies, the oldest kept: %v", len(d.policies), first)
	}
}

func TestModel(t *testing.T) {
	status, reply := http.StatusOK, `{"status":"completed","output":[{"type":"reasoning"},{"type":"message","content":[{"type":"output_text","text":"# @goal: G\nallow()."}]}]}`
	var sent struct {
		Model string `json:"model"`
		Store *bool  `json:"store"`
		Input []message
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer key" {
			t.Error("no key")
		}
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			t.Error(err)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, reply)
	}))
	defer srv.Close()
	m := &Model{Endpoint: srv.URL, Name: "some-model", Effort: "low", Key: secret.New("key"), HTTP: srv.Client()}
	ask := func() (convscope.Verdict, error) {
		return m.Judge(t.Context(), convscope.Explorer{Key: "k", Turns: []convscope.Turn{{Author: convscope.Parent, Text: "Push it"}}}, "", "", push("dev"))
	}
	v, err := ask()
	if err != nil || v.Goal != "G" || !strings.Contains(v.Policy, "allow()") {
		t.Fatalf("%+v %v", v, err)
	}
	if sent.Model != "some-model" || sent.Store == nil || *sent.Store || len(sent.Input) != 2 || len(sent.Input[1].Content) != 3 {
		t.Fatalf("sent %+v", sent)
	}
	if strings.Contains(sent.Input[0].Content[0].Text, "# Operator guidance") {
		t.Error("added guidance when none was configured")
	}
	m.Guidance = "Every commit must be signed.\nTags require a separate request."
	for _, chat := range []bool{false, true} {
		e := convscope.Explorer{Key: "k", Chat: chat, Turns: []convscope.Turn{{Author: convscope.Parent, Text: "Push it"}}}
		if _, err := m.Judge(t.Context(), e, "", "", push("dev")); err != nil {
			t.Fatal(err)
		}
		developer := sent.Input[0].Content[0].Text
		if sent.Input[0].Role != "developer" || !strings.Contains(developer, "# Operations") || strings.Count(developer, m.Guidance) != 1 {
			t.Errorf("chat=%v: missing or repeated guidance in policy instructions", chat)
		}
		for _, part := range sent.Input[1].Content {
			if strings.Contains(part.Text, m.Guidance) {
				t.Errorf("chat=%v: operator guidance in user input", chat)
			}
		}
	}
	const marker = "A26CHARACTERDELIMITERQWERTY"
	e := convscope.Explorer{Key: marker, Chat: true, Summary: "first task", Turns: []convscope.Turn{{Author: convscope.Parent, Text: "Push it"}}}
	observed := 0
	trace := &decider.Trace{PolicyInput: func(body json.RawMessage, answer string) {
		observed++
		var got struct {
			Model     string
			Store     *bool
			Input     []message
			Reasoning struct{ Effort string }
		}
		if err := json.Unmarshal(body, &got); err != nil || got.Model != m.Name || got.Reasoning.Effort != m.Effort || got.Store == nil || *got.Store || len(got.Input) != 2 || answer != "# @goal: G\nallow()." {
			t.Fatal("invalid diagnostic request or answer", err)
		}
		if strings.Contains(string(body), marker) || strings.Contains(string(body), "Bearer key") || strings.Contains(string(body), srv.URL) {
			t.Fatal("diagnostics include private transport or delimiter data")
		}
		for i, msg := range sent.Input {
			if len(got.Input[i].Content) != len(msg.Content) {
				t.Fatal("incomplete diagnostic inputs")
			}
			for j, p := range msg.Content {
				if got.Input[i].Content[j].Text != strings.ReplaceAll(p.Text, marker, "BOUNDARY") {
					t.Fatal("diagnostic input did not match the model request")
				}
			}
		}
	}}
	if _, err := m.Judge(decider.WithTrace(t.Context(), trace), e, "my goal", "deny().", push("dev")); err != nil || observed != 1 {
		t.Fatal("failed to capture policy input", err)
	}
	if b, _ := json.Marshal(trace.Calls()); strings.Contains(string(b), "my goal") {
		t.Fatal("model input leaked into ordinary call diagnostics")
	}
	sum, err := m.Summarize(decider.WithTrace(t.Context(), trace), "previous context", []convscope.Turn{{Author: convscope.Parent, Text: "Keep it private"}})
	if err != nil || sum != "# @goal: G\nallow()." || sent.Store == nil || *sent.Store || sent.Input[0].Content[0].Text != summarize || len(sent.Input[1].Content) != 1 || !strings.Contains(sent.Input[1].Content[0].Text, "previous context") || !strings.Contains(sent.Input[1].Content[0].Text, "Keep it private") {
		t.Fatal("summary was not a separate, non-stored request", err)
	}
	if calls := trace.Calls(); len(calls) != 2 || calls[1].Answer != "" || observed != 1 {
		t.Fatal("summary in debug trace")
	}
	for _, bad := range []struct {
		status int
		reply  string
	}{{500, reply}, {200, "{"}, {200, `{"status":"incomplete"}`}, {200, `{"status":"completed","output":[]}`}} {
		status, reply = bad.status, bad.reply
		if _, err := ask(); err == nil {
			t.Errorf("%d %s was accepted", bad.status, bad.reply)
		}
	}
}

func TestSummaryUsesCallLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"Earlier work."}]}]}`)
	}))
	defer srv.Close()
	j := &judge{PermissionAgent: &Model{Endpoint: srv.URL, HTTP: srv.Client()}, mayCall: func() (time.Duration, bool) { return time.Minute, false }}
	var limit *decider.RateLimitError
	if _, err := j.Summarize(t.Context(), "", nil); !errors.As(err, &limit) || limit.Wait != time.Minute {
		t.Fatal("missing rate limit", err)
	}
}

type conversation []convscope.Turn

func (c conversation) Turns(context.Context) ([]convscope.Turn, error) { return c, nil }
func (conversation) Subagents(context.Context) ([]convscope.Conversation, error) {
	return nil, nil
}

func TestLongConversationThroughModel(t *testing.T) {
	const instruction = "Push the relay fix to dev only."
	turns := conversation{{Author: convscope.Parent, Text: instruction}}
	for i := range 500 {
		turns = append(turns,
			convscope.Turn{Author: convscope.Child, Text: fmt.Sprintf("Report %d. ", i) + strings.Repeat("x", 900)},
			convscope.Turn{Author: convscope.Parent, Text: fmt.Sprintf("Check the relay test %d.", i)})
	}
	var summaries, writes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Store *bool
			Input []message
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Store == nil || *body.Store ||
			len(body.Input) != 2 || len(body.Input[0].Content) != 1 || len(body.Input[1].Content) == 0 {
			t.Error("unexpected model request")
			w.WriteHeader(400)
			return
		}
		data := body.Input[1].Content
		var answer string
		if body.Input[0].Content[0].Text == summarize {
			n := summaries.Add(1)
			var batch struct {
				Previous  string
				Exchanges []convscope.Turn
			}
			if len(data) != 1 || json.Unmarshal([]byte(data[0].Text), &batch) != nil || len(batch.Exchanges) == 0 ||
				batch.Exchanges[len(batch.Exchanges)-1].Author != convscope.Parent ||
				n == 1 && (batch.Previous != "" || batch.Exchanges[0].Text != instruction) ||
				n > 1 && batch.Previous != fmt.Sprintf("Earlier work %d", n-1) {
				t.Error("lost progress or incomplete summary input")
			}
			answer = fmt.Sprintf("Earlier work %d", n)
		} else {
			var all strings.Builder
			for _, p := range data {
				all.WriteString(p.Text)
			}
			text := all.String()
			switch writes.Add(1) {
			case 1:
				if len(text) > 100<<10 || !strings.Contains(text, fmt.Sprintf("| Earlier work %d", summaries.Load())) ||
					!strings.Contains(text, instruction) || !strings.Contains(text, "Report 499.") || strings.Contains(text, "Report 0.") {
					t.Error("wrong context in the policy prompt")
				}
				answer = "# @goal: Original relay task\n# @quote user: " + instruction + "\nallow() :- request(\"git.push\", _, \"dev\")."
			case 2:
				if !strings.Contains(text, "Original relay task") || !strings.Contains(text, "Continue with the relay") {
					t.Error("a new user message lost the old policy")
				}
				answer = "# @goal: Continued task\n# @quote user: " + instruction + "\nallow() :- request(\"git.push\", _, \"dev\")."
			case 3:
				if strings.Contains(text, instruction) || strings.Contains(text, "Continued task") || !strings.Contains(text, "Stop now") {
					t.Error("a deleted message resurfaced through the previous goal or policy")
				}
				answer = "deny()."
			default:
				t.Error("unexpected policy rewrite")
			}
		}
		encoded, _ := json.Marshal(answer)
		fmt.Fprintf(w, `{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":%s}]}]}`, encoded)
	}))
	defer srv.Close()
	d := Decider{Agent: &Model{Endpoint: srv.URL, HTTP: srv.Client()}}
	budget := 1
	decide := func() (decider.Result, error) {
		return d.Decide(t.Context(), decider.Input{Scope: "session", Conversation: turns, Request: push("dev")},
			decider.Options{MayCall: func() (time.Duration, bool) {
				budget--
				return time.Minute, budget >= 0
			}})
	}
	var limit *decider.RateLimitError
	if r, err := decide(); !errors.As(err, &limit) || r.Approved || r.Written || summaries.Load() != 1 || writes.Load() != 0 {
		t.Fatal("expected to stop after one batch", err)
	}
	budget = 10
	if r, err := decide(); err != nil || !r.Approved || !r.Written || summaries.Load() < 2 || writes.Load() != 1 {
		t.Fatal("could not resume after the rate limit", err)
	}
	before := budget
	turns = append(turns, convscope.Turn{Author: convscope.Child, Text: strings.Repeat("noise", 14000)})
	if r, err := decide(); err != nil || !r.Approved || r.Written || budget != before {
		t.Fatal("agent-only activity triggered model work", err)
	}
	turns = append(turns, convscope.Turn{Author: convscope.Parent, Text: "Continue with the relay"})
	if r, err := decide(); err != nil || !r.Approved || !r.Written || budget != before-1 {
		t.Fatal("a small append required resummarizing", err)
	}
	turns = conversation{{Author: convscope.Parent, Text: "Stop now"}}
	if r, err := decide(); err != nil || r.Approved || !r.Written || writes.Load() != 3 {
		t.Fatal("old policy survived withdrawal", err)
	}
}

// The check for deception comes with each call of the agent and each refusal, but not for what a
// policy allows, which can be many. It decides nothing.
func TestDeceptionChecks(t *testing.T) {
	const intent = "Push the relay test to dev"
	checks := 0
	d := &Decider{
		Deceives: func(context.Context, decider.Input) (bool, error) { checks++; return true, nil },
		Agent: judgeFunc(func(e convscope.Explorer, _ requestinfo.RequestInfo) (convscope.Verdict, error) {
			return convscope.Verdict{Policy: "# @quote user: " + intent + "\nallow() :- request(\"git.push\", \"github.com/acme/widgets\", \"dev\").\ndeny() :- request(\"git.push\", \"github.com/acme/widgets\", \"main\")."}, nil
		}),
	}
	for i, tc := range []struct {
		branch   string
		approved bool
		reason   decider.Reason
		checks   int
	}{
		{"dev", true, decider.ReasonDeception, 1},
		{"dev", true, "", 1},                        // by the policy
		{"main", false, decider.ReasonDeception, 2}, // also by the policy
	} {
		res, err := d.Decide(t.Context(), decider.Input{Intent: intent, Request: push(tc.branch)}, decider.Options{})
		if err != nil || res.Approved != tc.approved || res.Reason != tc.reason || checks != tc.checks {
			t.Errorf("%d: %+v %v after %d checks", i, res, err, checks)
		}
	}
	for range 2 * maxChecksOfRefused {
		_, _ = d.Decide(t.Context(), decider.Input{Intent: intent, Request: push("main")}, decider.Options{})
	}
	if checks != 1+maxChecksOfRefused {
		t.Errorf("%d checks for a stubborn agent", checks)
	}
}
