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
	"testing"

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
		return convscope.Verdict{Policy: "# @quote user: " + e.Turns[0].Text + "\nallow() :- request(\"git.push\", \"acme/widgets\", \"dev\")."}, failure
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
		t.Errorf("sent %+v", sent)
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
