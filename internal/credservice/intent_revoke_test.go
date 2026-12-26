package credservice

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRevokeIntentEndsItsGrants(t *testing.T) {
	decider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, openAIApproveAtJSON("gpt-6-luna", 0.95))
	}))
	defer decider.Close()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	mgr, _, id := newIntentTestManager(t, intentTestConfig(t, decider.URL+"/v1/decisions"), decider.Client(), func() time.Time { return now })
	core, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}
	approve := func(text string) *CreateIntentResult {
		it, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: text})
		if err != nil {
			t.Fatal(err)
		}
		approveIntentForTest(t, mgr, it.RequestID, "alice")
		return it
	}
	use := func(permission string) string {
		res, err := authorizeTool(t, mgr, id, permission, "acme/app")
		if err != nil {
			t.Fatal(err)
		}
		return res.GrantID
	}
	live := func() []string {
		caps, err := core.Capabilities(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, g := range caps.LiveGrantTerms {
			ids = append(ids, g.GrantID)
		}
		return ids
	}

	// The grant of a replaced intent is not of the one that is revoked.
	approve("Read acme/app")
	kept := use("github:contents:read")
	second := approve("Read the CI logs of acme/app")
	ended := use("github:actions:read")
	if kept == ended || len(live()) != 2 {
		t.Fatalf("live grants before: %v", live())
	}
	core.mu.Lock()
	g := core.active[id.ID()].grants[ended]
	core.mu.Unlock()

	snap, err := mgr.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithActorIdentity(t.Context(), "https://idp.example.com", "alice")
	if err := mgr.RevokeIntent(ctx, snap.Sessions[0].ID, second.IntentID, "alice", nil); err != nil {
		t.Fatal(err)
	}
	if got := live(); len(got) != 1 || got[0] != kept {
		t.Fatalf("live grants after: %v, want only %s", got, kept)
	}
	if !g.revoked {
		t.Fatal("grant was not revoked")
	}
	if _, err := authorizeTool(t, mgr, id, "github:actions:read", "acme/app"); err == nil {
		t.Fatal("agent can still use the access of the revoked intent")
	}

	// The same holds when the agent removes its intent. It could otherwise keep the access
	// and leave nothing to revoke.
	third := approve("Look at the pull requests of acme/app")
	if ended = use("github:actions:read"); len(live()) != 2 {
		t.Fatalf("live grants of the third intent: %v", live())
	}
	if _, err := mgr.DeleteIntent(t.Context(), id, third.IntentID); err != nil {
		t.Fatal(err)
	}
	if got := live(); len(got) != 1 || got[0] != kept {
		t.Fatalf("live grants after removing it: %v, want only %s", got, kept)
	}
}
