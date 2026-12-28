package credservice

import (
	"encoding/json"
	"net/http"
	"strings"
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
