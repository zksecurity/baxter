package credservice

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// History is owner-only. An audit reader must not acquire the generated program.
func TestDecisionsKeepPolicyInOwnerHistory(t *testing.T) {
	const text = "Inspect acme/app"
	const program = `allow() :- request("gh.read","acme/app").`
	srv, _ := newFakeDeciderServer(t, func(*http.Request, []byte) (int, string) { return 200, policyResponse(text, program) })
	cfg := intentTestConfig(t, srv.URL+"/v1/responses")
	m, buf, id := newIntentTestManager(t, cfg, srv.Client(), nil)
	created, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: text})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, created.RequestID, "alice")
	auth, err := authorizeTool(t, m, id, "github:contents:read", "acme/app")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PolicyHistory(t.Context(), auth.SessionID, "bob"); err == nil {
		t.Fatal("a different account could read policy history")
	}
	view, err := m.PolicyHistory(t.Context(), auth.SessionID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range view.Events {
		if e.Revision == view.Current && strings.Contains(e.Policy, program) {
			found = true
		}
	}
	if !found {
		t.Fatal("no current policy in owner history")
	}
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if !json.Valid([]byte(line)) || strings.Contains(line, "allow()") {
			t.Fatal("invalid log record or policy in the audit log")
		}
	}
}

func TestLogPolicyModelFailure(t *testing.T) {
	const private = "private upstream response body"
	for _, status := range []int{http.StatusTooManyRequests, http.StatusBadGateway, http.StatusOK} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server, _ := newFakeDeciderServer(t, func(*http.Request, []byte) (int, string) { return status, private })
			m, log, id := newIntentTestManager(t, intentTestConfig(t, server.URL), server.Client(), nil)
			askPolicy(t, m, id, CreateIntentInput{Text: "Sign the commit."})
			if _, err := authorizeTool(t, m, id, "sign:commit", ""); !errors.Is(err, ErrPolicyUnavailable) {
				t.Fatalf("want unavailable, got %v", err)
			}
			if strings.Contains(log.String(), private) {
				t.Fatal("upstream error body in the audit log")
			}
			for _, e := range logLines(t, []byte(log.String())) {
				if e["msg"] != "auto_decision" {
					continue
				}
				if status == http.StatusOK {
					if e["decision"] != string(AutoDecisionInvalidResponse) || e["model_status"] != nil {
						t.Errorf("malformed response: %v", e)
					}
				} else if e["decision"] != string(AutoDecisionError) || e["model_status"] != float64(status) || e["reason"] != "http_status" {
					t.Errorf("HTTP failure: %v", e)
				}
				return
			}
			t.Fatal("missing error decision")
		})
	}
}

func TestLogPolicyOutcome(t *testing.T) {
	for _, tc := range []struct {
		policy, manual, source, reason string
	}{
		{`allow() :- request("gh.read").`, "", "client", "no_matching_rule"},
		{`deny() :- request("sign.commit").`, "", "client", "policy_deny"},
		{`approval() :- request("sign.commit").`, "", "client", "approval_required"},
		{`auto() :- request("sign.commit").`, "", "client", "no_user_message"},
		{`approval() :- request("sign.commit").`, `deny() :- request("sign.commit").`, "manual", "policy_deny"},
		{`approval() :- request("sign.commit").`, `allow() :- request("sign.commit").`, "manual", ""},
	} {
		t.Run(tc.source+"/"+tc.reason, func(t *testing.T) {
			m, log, id, calls := clientPolicyFixture(t, tc.policy, &atomic.Value{})
			if tc.manual != "" {
				askPolicy(t, m, id, CreateIntentInput{Policy: tc.manual})
			}
			tryAccess{t, m, id}.want(tc.reason == "", "sign:commit", "")
			n := 0
			for _, e := range logLines(t, []byte(log.String())) {
				if e["msg"] != "auto_decision" {
					continue
				}
				n++
				reason, _ := e["reason"].(string)
				if e["agent_id"] != id.AgentID() || e["operation"] != "sign.commit" || e["policy_source"] != tc.source || reason != tc.reason ||
					(e["decision"] == "approve") != (tc.reason == "") || (e["policy_revision"] != nil) != (tc.manual != "") {
					t.Errorf("unexpected policy decision: %v", e)
				}
			}
			if n != 1 || calls.Load() != 0 {
				t.Errorf("got %d decisions, %d model calls, want 1 and 0", n, calls.Load())
			}
		})
	}
}

func TestLogPolicyAgentOutcome(t *testing.T) {
	var answer atomic.Value
	m, log, id, _ := clientPolicyFixture(t, clientPolicy, &answer)
	try := tryAccess{t, m, id}
	askPolicy(t, m, id, CreateIntentInput{Text: firstMessage})
	answer.Store("refuse")
	try.want(false, "github:contents:write", "acme/widgets@staging")
	try.want(false, "github:contents:write", "acme/widgets@staging")
	askPolicy(t, m, id, CreateIntentInput{Text: followUp})
	answer.Store(nextPolicy)
	try.want(true, "github:contents:write", "acme/widgets@staging")
	try.want(false, "github:contents:write", "acme/widgets@dev")
	want := []struct {
		reason                    string
		calls, messages, revision float64
	}{
		{"agent_declined", 1, 1, 0},
		{"previous_refusal", 0, 1, 0},
		{"", 1, 2, 1},
		{"no_matching_rule", 1, 2, 2},
	}
	n := 0
	for _, e := range logLines(t, []byte(log.String())) {
		if e["msg"] != "auto_decision" {
			continue
		}
		if n >= len(want) {
			t.Fatalf("extra decision: %v", e)
		}
		w := want[n]
		n++
		reason, _ := e["reason"].(string)
		revision, _ := e["policy_revision"].(float64)
		if e["agent_id"] != id.AgentID() || e["operation"] != "git.push" || e["policy_source"] != "agent" ||
			reason != w.reason || revision != w.revision || e["policy_written"] != (w.revision > 0) ||
			e["approved_messages"] != w.messages || e["judge_calls"] != w.calls {
			t.Errorf("decision %d: %v, want %+v", n, e, w)
		}
	}
	if n != len(want) {
		t.Errorf("got %d decisions, want %d", n, len(want))
	}
	if strings.Contains(log.String(), "@quote") {
		t.Error("model's Datalog in the audit log")
	}
}
