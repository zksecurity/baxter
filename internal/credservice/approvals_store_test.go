package credservice

import (
	"bytes"
	"maps"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

func TestHumanApprovalsAcrossRestart(t *testing.T) {
	for _, mode := range []string{"live", "revoked", "timed", "refreshing", "expired", "disabled", "damaged"} {
		t.Run(mode, func(t *testing.T) {
			const text = "Inspect repository state for the release"
			srv, calls := newFakeDeciderServer(t, func(*http.Request, []byte) (int, string) {
				return 200, policyResponse(text, `allow() :- request("gh.read","acme/implicit").`)
			})
			now, advance := reviewTestClock()
			cfg := enrolled.Config(t, intentTestConfig(t, srv.URL+"/v1/responses"), now())
			open := func() *Manager {
				m, err := NewUnlocked(cfg, nil, WithClock(now), WithDeciderHTTPClient(srv.Client()), WithGitHubRepoResolver(githubrepo.Resolve))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = m.Close() })
				return m
			}
			m := open()
			req, id := enrollTestPeer(t, m)
			pending, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: text})
			if err != nil {
				t.Fatal(err)
			}
			approved := approveIntentForTest(t, m, pending.RequestID, "alice")
			automatic, err := authorizeTool(t, m, id, "github:contents:read", "acme/implicit")
			if err != nil || calls.callCount() != 1 {
				t.Fatalf("automatic grant: %v", err)
			}
			path := dbPath(cfg)
			data, err := os.ReadFile(path)
			if err != nil || !bytes.Contains(data, []byte(text)) || bytes.Contains(data, []byte(automatic.GrantID)) {
				t.Fatalf("expected a readable approval without a live grant ID: %v", err)
			}
			advance(5 * time.Minute)
			original := req
			if mode == "live" {
				advance(10 * time.Minute)
				req = stageReplacement(t, m, req, id)
				// Recover a staged replacement before the first use.
				if err := m.Close(); err != nil {
					t.Fatal(err)
				}
				m = open()
				admitTestPeer(t, m, req)
			}
			if mode == "revoked" {
				ctx := WithActorIdentity(t.Context(), "https://idp.example.com", "alice")
				if err := m.RevokeIntent(ctx, automatic.SessionID, approved.IntentID, "alice", nil); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "expired" || mode == "timed" || mode == "refreshing" {
				// Build an old, explicitly time-limited approval in the persisted format.
				c := m.core
				c.mu.Lock()
				old := c.active[id.ID()].intents[approved.IntentID]
				old.persistentMessage = false
				old.lifetimeLabel, old.accessDuration = "1h", time.Hour
				old.refreshable, old.maxLifetime = mode == "refreshing", 90*time.Minute
				c.approvalsDirty.Store(true)
				c.unlock()
			}
			if mode == "damaged" {
				dbExec(t, m.core.db, "UPDATE approvals SET payload=zeroblob(length(payload))")
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "expired":
				advance(time.Hour)
			case "disabled":
				cfg.PolicyAgent = nil
				testPolicy(cfg, `approval() :- request("gh.read",R), matches(R,"acme/.*").`)
			case "damaged":
				if opened, err := NewUnlocked(cfg, nil, WithClock(now)); err == nil {
					_ = opened.Close()
					t.Fatal("restored a damaged approval set")
				}
				return
			}
			m = open()
			if mode == "timed" || mode == "refreshing" {
				id = admitTestPeer(t, m, req)
				advance(40 * time.Minute) // 45 minutes since approval
				remaining := 15 * time.Minute
				if mode == "refreshing" {
					remaining = 45 * time.Minute // up to the original 90-minute maximum
				}
				live, err := authorizeTool(t, m, id, "github:contents:read", "acme/implicit")
				if err != nil || !live.ExpiresAt.Equal(now().Add(remaining)) {
					t.Fatal("automatic decision lost the original approval limit", err)
				}
				advance(remaining)
				tryAccess{t, m, id}.want(false, "github:contents:read", "acme/implicit")
				if !isClosed(live.Done) {
					t.Fatal("automatic use outlived an old timed approval")
				}
				return
			}
			if mode == "live" {
				if _, err := m.Admit(original); err == nil {
					t.Fatal("restart accepted retired key")
				}
			}
			id = admitTestPeer(t, m, req)
			list, err := m.ListIntents(t.Context(), id)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "live" {
				if len(list.Intents) != 1 || list.Intents[0].ID != approved.IntentID || !list.Intents[0].ExpiresAt.Equal(approved.ExpiresAt) {
					t.Fatalf("restored intents: %+v", list)
				}
			} else if len(list.Intents) != 0 {
				t.Fatal("unexpected restored intent")
			}
			fresh, err := authorizeTool(t, m, id, "github:contents:read", "acme/implicit")
			if mode == "live" {
				if err != nil || fresh.GrantID == automatic.GrantID || calls.callCount() != 2 {
					t.Fatalf("new decision: %v calls=%d", err, calls.callCount())
				}
			} else if err == nil || calls.callCount() != 1 {
				t.Fatal("automatic authority survived restart")
			}
		})
	}
}

func TestApprovedPolicySurvivesRestartWithoutReusingDecisions(t *testing.T) {
	cfg := enrolled.Config(t, testConfig(), time.Now())
	open := func() *Manager {
		m, err := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	m := open()
	peer, id := enrollTestPeer(t, m)
	intent := approveRules(t, m, id, readPolicy)
	first, err := m.Authorize(t.Context(), id, timingPair(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m = open()
	id = admitTestPeer(t, m, peer)
	fresh, err := m.Authorize(t.Context(), id, timingPair(t))
	if err != nil || first.GrantID == fresh.GrantID {
		t.Fatalf("restored policy: %v", err)
	}
	if _, err := m.DeleteIntent(t.Context(), id, intent); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m = open()
	id = admitTestPeer(t, m, peer)
	if _, err := m.Authorize(t.Context(), id, timingPair(t)); err == nil {
		t.Fatal("withdrawn policy was restored")
	}
}

func TestDisableIntentsDuringDecision(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	srv, _ := newFakeDeciderServer(t, func(*http.Request, []byte) (int, string) {
		close(started)
		<-finish
		return 200, policyResponse("Read acme/app", `allow() :- request("gh.read","acme/app").`)
	})
	cfg := intentTestConfig(t, srv.URL+"/v1/responses")
	m, _, _ := newIntentTestManager(t, cfg, srv.Client(), nil)
	peer, id := enrollTestPeer(t, m)
	first, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Read acme/app"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, first.RequestID, "alice")
	if _, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Read acme/other"}); err != nil {
		t.Fatal(err)
	}
	pair, err := grants.ParsePair("github:contents:read", "acme/app", nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := m.Authorize(t.Context(), id, pair); done <- err }()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("decision never started: %v", err)
	case <-time.After(5 * time.Second):
		close(finish)
		t.Fatal("decision timed out")
	}
	next := *m.core.cfg
	next.PolicyAgent = nil
	next.Clients = maps.Clone(next.Clients)
	testPolicy(&next, `approval() :- request("gh.read").`)
	err = m.applyConfig(m.core, &next, nil)
	close(finish)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("decision survived policy change")
	}
	id = admitTestPeer(t, m, peer)
	if _, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Denied"}); err == nil {
		t.Fatal("disabled source accepted a message")
	}
	next.PolicyAgent = cfg.PolicyAgent
	next.Clients = cfg.Clients
	if err := m.applyConfig(m.core, &next, nil); err != nil {
		t.Fatal(err)
	}
	id = admitTestPeer(t, m, peer)
	list, err := m.ListIntents(t.Context(), id)
	if err != nil || len(list.Intents) != 0 {
		t.Fatalf("intent revived: %+v %v", list, err)
	}
}
