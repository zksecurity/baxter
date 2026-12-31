package credservice

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/convscope/t3chat"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
	"github.com/zksecurity/baxter/internal/testfixture/t3mcp"
)

func TestPolicyIdleAfterUse(t *testing.T) {
	now, advance := reviewTestClock()
	const task = "Sign the requested local commits."
	const rule = `allow() :- request("sign.commit").`
	const manual = `allow() :- request("gh.read","acme/demo").`
	model, calls := newFakeDeciderServer(t, func(_ *http.Request, body []byte) (int, string) {
		if !strings.Contains(string(body), task) {
			t.Error("lost original approved instruction")
		}
		return 200, policyResponse(task, rule)
	})
	cfg := enrolled.Config(t, intentTestConfig(t, model.URL), now())
	// Both grant limits are shorter than the automatic policy's idle period.
	cfg.Lifetimes.Idle = new(config.Lifetime(12 * time.Hour))
	cfg.Lifetimes.Max = new(config.Lifetime(18 * time.Hour))
	open := func() *Manager {
		m, err := NewUnlocked(cfg, nil, WithClock(now), WithDeciderHTTPClient(model.Client()), WithGitHubRepoResolver(githubrepo.Resolve))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	m := open()
	peer, id := enrollTestPeer(t, m)
	for _, bad := range []CreateIntentInput{{Text: task, Lifetime: "1h"}, {Text: task, Refresh: new(false)}} {
		if _, err := m.CreateIntent(t.Context(), id, bad); err == nil {
			t.Fatal("accepted a message with a misleading time limit")
		}
	}
	askPolicy(t, m, id, CreateIntentInput{Text: task})
	sign := func() *AuthorizationResult {
		t.Helper()
		a, err := authorizeTool(t, m, id, "sign:commit", "")
		if err != nil || !a.ExpiresAt.Equal(now().Add(24*time.Hour)) {
			t.Fatalf("signing deadline after admitted use: %v, %v", a, err)
		}
		return a
	}
	first := sign()
	advance(23 * time.Hour)
	if again := sign(); first.GrantID != again.GrantID || calls.callCount() != 1 {
		t.Fatal("cached use did not extend the active policy")
	}
	restart := func() {
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		m = open()
		id = admitTestPeer(t, m, peer)
	}
	advance(2 * time.Hour)
	restart()
	live := sign() // more than a day since approval
	advance(23 * time.Hour)
	if _, err := m.Authorize(WithoutGrantActivity(t.Context()), id, concPair(t, "sign:commit", "")); err != nil {
		t.Fatal(err)
	}
	// Neither a denial nor using a manually approved rule extends this policy.
	tryAccess{t, m, id}.want(false, "github:contents:read", "acme/no")
	askPolicy(t, m, id, CreateIntentInput{Policy: manual, Lifetime: "12h"})
	tryAccess{t, m, id}.want(true, "github:contents:read", "acme/demo")
	before := calls.callCount()
	advance(time.Hour)
	paused := func() {
		t.Helper()
		_, err := authorizeTool(t, m, id, "sign:commit", "")
		var missing *MissingGrantError
		if !errors.As(err, &missing) || missing.AdviceFor(0).Ask != grantval.AskPaused || calls.callCount() != before {
			t.Fatalf("paused signing should require a user message: %v, calls %d", err, calls.callCount())
		}
		if historyFor(t, m, id).Current != 0 {
			t.Fatal("paused policy still active")
		}
	}
	paused()
	if !isClosed(live.Done) {
		t.Fatal("the old grant stayed live at the pause deadline")
	}
	restart()
	paused()
	tryAccess{t, m, id}.want(true, "github:contents:read", "acme/demo")
	pending, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Continue working on the same change."})
	if err != nil {
		t.Fatal(err)
	}
	paused()
	approveIntentForTest(t, m, pending.RequestID, "alice")
	sign()
	if calls.callCount() != before+1 {
		t.Fatal("new approval did not start a fresh decision")
	}
}

func TestPolicyIdleDuringDecision(t *testing.T) {
	now, advance := reviewTestClock()
	var calls atomic.Int32
	m, id := messageFixture(t, now, func([]string) string {
		if calls.Add(1) == 1 {
			advance(24 * time.Hour)
			return firstPolicy
		}
		return nextPolicy
	})
	askPolicy(t, m, id, CreateIntentInput{Text: firstMessage})
	try := tryAccess{t, m, id}
	try.want(false, "github:contents:write", "acme/widgets@dev")
	try.want(false, "github:contents:write", "acme/widgets@dev")
	h := historyFor(t, m, id)
	if calls.Load() != 1 || h.Current != 0 {
		t.Fatal("the late response revived the policy")
	}
	if len(h.Events) == 0 || h.Events[len(h.Events)-1].Source != "Policy Paused" {
		t.Fatal("the late response obscured the pause in history")
	}
	askPolicy(t, m, id, CreateIntentInput{Text: followUp})
	try.want(true, "github:contents:write", "acme/widgets@staging")
}

func TestPolicyIdleReload(t *testing.T) {
	now, advance := reviewTestClock()
	const task = "Sign the requested changes."
	model, calls := newFakeDeciderServer(t, func(*http.Request, []byte) (int, string) {
		return 200, policyResponse(task, `allow() :- request("sign.commit").`)
	})
	cfg := intentTestConfig(t, model.URL)
	cfg.PolicyAgent.Idle = new(config.Lifetime(2 * time.Hour))
	m, err := newTestManager(t, cfg, nil, WithClock(now), WithDeciderHTTPClient(model.Client()))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	peer, id := enrollTestPeer(t, m)
	reload := func(idle time.Duration) {
		t.Helper()
		next := *m.Config()
		agent := *next.PolicyAgent
		agent.Idle = new(config.Lifetime(idle))
		next.PolicyAgent = &agent
		if err := m.applyConfig(m.core, &next, nil); err != nil {
			t.Fatal(err)
		}
		id = admitTestPeer(t, m, peer)
	}
	askPolicy(t, m, id, CreateIntentInput{Text: task})
	tryAccess{t, m, id}.want(true, "sign:commit", "")
	advance(time.Hour)
	reload(4 * time.Hour)
	advance(2 * time.Hour)
	tryAccess{t, m, id}.want(true, "sign:commit", "") // still active under the longer interval
	advance(4 * time.Hour)
	before := calls.callCount()
	reload(6 * time.Hour)
	tryAccess{t, m, id}.want(false, "sign:commit", "")
	if calls.callCount() != before {
		t.Fatal("increasing the interval revived an already idle policy")
	}
	askPolicy(t, m, id, CreateIntentInput{Text: "Continue the same work."})
	live, err := authorizeTool(t, m, id, "sign:commit", "")
	if err != nil || !live.ExpiresAt.Equal(now().Add(6*time.Hour)) {
		t.Fatalf("new message did not use the updated timeout: %v", err)
	}
	advance(time.Hour)
	reload(time.Hour)
	tryAccess{t, m, id}.want(false, "sign:commit", "")
	if !isClosed(live.Done) || calls.callCount() != before+1 {
		t.Fatal("shorter timeout did not apply to the existing policy")
	}
}

func TestPolicyIdleRestartWithEditedConfig(t *testing.T) {
	// Use a parsed file. An in-memory test config has no source digest.
	base := string(newLockedTestFixture(t).plainYAML)
	prefix, _, _ := strings.Cut(base, "clients:\n")
	_, suffix, _ := strings.Cut(base, "lifetimes:\n")
	base = prefix + "clients:\n  " + enrolled.Client + ":\n    token-hash: " + config.HashClientToken(enrolled.Token) +
		"\n    policy: 'auto() :- request(\"sign.commit\").'\nowner: alice\nlifetimes:\n" + suffix
	start := time.Now().UTC()
	open := func(options string, elapsed time.Duration) *Manager {
		t.Helper()
		cfg, err := config.ParseStrict([]byte(base + "\npolicy-agent:\n  api-key: sample\n  intents: true\n" + options))
		if err != nil {
			t.Fatal(err)
		}
		m, err := NewUnlocked(cfg, nil, WithClock(func() time.Time { return start.Add(elapsed) }))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	m := open("  idle: 5m\n", 0)
	peer, id := enrollTestPeer(t, m)
	message := askPolicy(t, m, id, CreateIntentInput{Text: "Sign the requested changes."})
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m = open("", 10*time.Minute)
	id = admitTestPeer(t, m, peer)
	list, err := m.ListIntents(t.Context(), id)
	if err != nil || len(list.Intents) != 1 || list.Intents[0].ID != message {
		t.Fatal("changing the automatic pause interval discarded an approved message")
	}
	snap, err := m.StatusSnapshot(t.Context())
	if err != nil || len(snap.Sessions) != 1 || !snap.Sessions[0].PolicyPaused {
		t.Fatal("a restart with a longer timeout revived an inactive policy")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m = open("  t3: {socket: /run/different-source.sock}\n", 11*time.Minute)
	id = admitTestPeer(t, m, peer)
	list, err = m.ListIntents(t.Context(), id)
	if err != nil || len(list.Intents) != 0 {
		t.Fatal("restored approvals with a different conversation source")
	}
}

func TestPolicyIdlePushNegotiation(t *testing.T) {
	for _, mode := range []string{"approved", "conversation"} {
		t.Run(mode, func(t *testing.T) {
			now, advance := reviewTestClock()
			start := now()
			var resume atomic.Bool
			var chat *config.T3Config
			if mode == "conversation" {
				chat = testConversation(t, func(w http.ResponseWriter, r *http.Request) {
					items := []t3chat.Message{{Type: "user_message", CreatedBy: "user", CreationSource: "web", Text: firstMessage, UpdatedAt: start}}
					if resume.Load() {
						items = append(items, t3chat.Message{Type: "user_message", CreatedBy: "user", CreationSource: "mobile", Text: followUp, UpdatedAt: start.Add(25 * time.Hour)})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"principalId": r.URL.Query().Get("principalId"), "items": items, "hasMore": false})
				})
			}
			var calls atomic.Int32
			m, id := sourceFixture(t, now, chat == nil, chat, func([]string) string {
				calls.Add(1)
				return nextPolicy
			})
			if chat == nil {
				askPolicy(t, m, id, CreateIntentInput{Text: firstMessage})
			}
			stream, err := openTestStream(t, id)
			if err != nil {
				t.Fatal(err)
			}
			negotiate := func(allowed bool, deadline time.Time) {
				t.Helper()
				before := calls.Load()
				auth, err := m.AuthorizeGitPush(stream.Context, stream.SessionID, "acme", "widgets")
				var missing *MissingGrantError
				if allowed {
					if err != nil || !deadline.IsZero() && !auth.ExpiresAt.Equal(deadline) {
						t.Fatalf("push negotiation failed or had the wrong deadline: %v", err)
					}
				} else if !errors.As(err, &missing) || missing.AdviceFor(0).Ask != grantval.AskPaused {
					t.Fatalf("paused negotiation: %v", err)
				}
				if calls.Load() != before {
					t.Fatal("git negotiation called the policy writer before it had any refs")
				}
			}
			negotiate(true, start.Add(24*time.Hour))
			advance(23 * time.Hour)
			negotiate(true, start.Add(24*time.Hour))
			advance(2 * time.Hour)
			negotiate(false, time.Time{})
			if chat == nil {
				askPolicy(t, m, id, CreateIntentInput{Text: followUp})
			} else {
				resume.Store(true)
			}
			negotiate(true, now().Add(24*time.Hour))
			advance(time.Hour)
			if _, err := m.AuthorizeGitPush(stream.Context, stream.SessionID, "acme", "widgets", branchRef("acme", "widgets", "staging", false)); err != nil || calls.Load() != 1 {
				t.Fatalf("actual ref check after resume: %v", err)
			}
			// A cached grant for this branch must not turn later negotiations
			// into use of the policy when no refs are ever submitted.
			advance(time.Minute)
			negotiate(true, time.Time{})
			advance(23*time.Hour - time.Minute)
			negotiate(true, now().Add(time.Hour))
			advance(time.Hour)
			negotiate(false, time.Time{})
		})
	}
}

func TestConversationDecisionsFollowPolicy(t *testing.T) {
	now, advance := reviewTestClock()
	start := now()
	chat := testConversation(t, func(w http.ResponseWriter, r *http.Request) {
		items := []t3chat.Message{{Type: "user_message", CreatedBy: "user", CreationSource: "web", Text: firstMessage, UpdatedAt: start}}
		_ = json.NewEncoder(w).Encode(map[string]any{"principalId": r.URL.Query().Get("principalId"), "items": items, "hasMore": false})
	})
	var calls atomic.Int32
	m, id := sourceFixture(t, now, false, chat, func([]string) string {
		calls.Add(1)
		return firstPolicy
	})
	const write, dev = "github:contents:write", "acme/widgets@dev"
	first, err := authorizeTool(t, m, id, write, dev)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		advance(13 * time.Hour) // past the 12-hour grant setting
		snap, err := m.StatusSnapshot(t.Context())
		if err != nil || len(snap.Sessions) != 1 || len(snap.Sessions[0].Grants) != 1 || !snap.Sessions[0].HasLivePolicy {
			t.Fatal("an active policy lost its decision")
		}
		again, err := authorizeTool(t, m, id, write, dev)
		if err != nil || again.GrantID != first.GrantID || isClosed(first.Done) {
			t.Fatal("rereading an unchanged conversation lost the cached decision")
		}
	}
	advance(24 * time.Hour)
	tryAccess{t, m, id}.want(false, write, dev)
	if calls.Load() != 1 || !isClosed(first.Done) {
		t.Fatal("pause should end the decision without calling the model")
	}
}

func TestAutomaticDecisionsShareOneDeadline(t *testing.T) {
	now, advance := reviewTestClock()
	var calls atomic.Int32
	m, id := messageFixture(t, now, func([]string) string {
		calls.Add(1)
		return firstPolicy + "\n" + `allow() :- request("git.push", "github.com/acme/widgets", "test").`
	})
	askPolicy(t, m, id, CreateIntentInput{Text: firstMessage})
	push := func(branch string) *AuthorizationResult {
		t.Helper()
		res, err := authorizeTool(t, m, id, "github:contents:write", "acme/widgets@"+branch)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	dev := push("dev")
	advance(13 * time.Hour)
	test := push("test")
	advance(13 * time.Hour)
	if again := push("dev"); again.GrantID != dev.GrantID || isClosed(dev.Done) || isClosed(test.Done) {
		t.Fatal("a use on one branch did not keep both decisions active")
	}
	snap, err := m.StatusSnapshot(t.Context())
	if err != nil || len(snap.Sessions) != 1 || len(snap.Sessions[0].Grants) != 2 {
		t.Fatal("missing automatic decisions")
	}
	for _, g := range snap.Sessions[0].Grants {
		if g.Lifetime != grantval.PolicyLifetime || !g.ExpiresAt.Equal(now().Add(24*time.Hour)) || g.AccessDuration != 0 || g.MaxLifetime != 0 || !g.Deadline.IsZero() {
			t.Fatal("expected only the shared policy deadline")
		}
	}
	caps, err := m.Capabilities(t.Context(), id)
	if err != nil || len(caps.LiveGrantTerms) != 2 || caps.Lifetimes.PolicyIdle != "1d" {
		t.Fatal("missing policy decisions in bx caps", err)
	}
	for _, term := range caps.LiveGrantTerms {
		if term.Lifetime != "policy" || term.AccessDuration != "" || term.MaxLifetime != "" || term.Deadline != nil ||
			term.ExpiresAt == nil || !term.ExpiresAt.Equal(snap.Sessions[0].PolicyPauseAt) {
			t.Fatal("bx caps does not reflect the shared policy deadline")
		}
	}
	advance(24 * time.Hour)
	tryAccess{t, m, id}.want(false, "github:contents:write", "acme/widgets@test")
	if !isClosed(dev.Done) || !isClosed(test.Done) || calls.Load() != 1 {
		t.Fatal("the pause must cancel both decisions without another model call")
	}
}

// Keep model I/O inside the synctest clock.
type policyTestResponse string

func (body policyTestResponse) RoundTrip(r *http.Request) (*http.Response, error) {
	_ = r.Body.Close()
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
}

func TestPolicyPauseCancelsOpenOperations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const task = "Sign the requested changes."
		cfg := intentTestConfig(t, "https://policy.example")
		client := &http.Client{Transport: policyTestResponse(policyResponse(task, signPolicy))}
		m := newTimingManager(t, cfg, WithDeciderHTTPClient(client))
		defer m.Close()
		id := newTestIdentity(t, m)
		askPolicy(t, m, id, CreateIntentInput{Text: task})
		sign := func() *AuthorizationResult {
			t.Helper()
			got, err := authorizeTool(t, m, id, "sign:commit", "")
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		first := sign()
		m.core.mu.Lock()
		g := m.core.sessionsByID[first.SessionID].grants[first.GrantID]
		ownTimer := g.expiryTimer != nil
		m.core.mu.Unlock()
		if ownTimer {
			t.Fatal("a cached decision scheduled its own timer")
		}
		ctx, cancel := first.BindContext(t.Context())
		defer cancel()
		sleepUntil(t, first.ExpiresAt.Add(-tick))
		again := sign()
		sleepUntil(t, first.ExpiresAt)
		synctest.Wait()
		if again.GrantID != first.GrantID || ctx.Err() != nil {
			t.Fatal("old alarm canceled a policy that was just used")
		}
		// No request, status read or periodic sweep to notice the pause.
		sleepUntil(t, again.ExpiresAt)
		synctest.Wait()
		if !isClosed(first.Done) || ctx.Err() == nil {
			t.Fatal("an open operation survived the policy pause")
		}
		askPolicy(t, m, id, CreateIntentInput{Text: task})
		restarted := sign()
		sleepUntil(t, restarted.ExpiresAt)
		synctest.Wait()
		if !isClosed(restarted.Done) {
			t.Fatal("resuming the policy did not rearm the alarm")
		}
	})
}

func TestPolicyAmendmentWithdrawsCachedDecision(t *testing.T) {
	now, advance := reviewTestClock()
	var calls atomic.Int32
	m, id := messageFixture(t, now, func([]string) string {
		if calls.Add(1) == 1 {
			return firstPolicy
		}
		return strings.Replace(firstPolicy, `"dev"`, `"test"`, 1) + "\n" +
			`deny() :- request("git.push", "github.com/acme/widgets", "dev").`
	})
	askPolicy(t, m, id, CreateIntentInput{Text: firstMessage})
	dev, err := authorizeTool(t, m, id, "github:contents:write", "acme/widgets@dev")
	if err != nil {
		t.Fatal(err)
	}
	advance(13 * time.Hour)
	try := tryAccess{t, m, id}
	try.want(true, "github:contents:write", "acme/widgets@test")
	if !isClosed(dev.Done) {
		t.Fatal("amending the active policy kept a withdrawn operation open")
	}
	try.want(false, "github:contents:write", "acme/widgets@dev")
	if calls.Load() != 2 {
		t.Fatal("an explicit denial should not trigger another amendment")
	}
}

func TestPolicyIdleConversation(t *testing.T) {
	now, advance := reviewTestClock()
	start := now()
	var stage, calls atomic.Int32
	chat := testConversation(t, func(w http.ResponseWriter, r *http.Request) {
		items := []t3chat.Message{{Type: "user_message", CreatedBy: "user", CreationSource: "web", Text: firstMessage, UpdatedAt: start}}
		if stage.Load() >= 1 {
			items = append(items,
				t3chat.Message{Type: "assistant_message", CreatedBy: "agent", Text: "I can continue", UpdatedAt: start.Add(23 * time.Hour)},
				t3chat.Message{Type: "user_message", CreatedBy: "user", CreationSource: "mcp", Text: "Continue working", UpdatedAt: start.Add(24 * time.Hour)})
		}
		if stage.Load() >= 2 {
			items = append(items, t3chat.Message{Type: "user_message", CreatedBy: "user", CreationSource: "mobile", Text: followUp, UpdatedAt: start.Add(25 * time.Hour)})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"principalId": r.URL.Query().Get("principalId"), "items": items, "hasMore": false})
	})
	m, id := sourceFixture(t, now, true, chat, func(texts []string) string {
		calls.Add(1)
		if strings.Contains(strings.Join(texts, "\n"), followUp) {
			return nextPolicy
		}
		return firstPolicy
	})
	const write = "github:contents:write"
	const dev = "acme/widgets@dev"
	try := tryAccess{t, m, id}
	try.want(true, write, dev)
	stage.Store(1)
	advance(24 * time.Hour)
	try.want(false, write, dev)
	advance(time.Hour)
	try.want(false, write, dev)
	if calls.Load() != 1 {
		t.Fatal("agent activity or a re-read resumed the policy")
	}
	stage.Store(2)
	try.want(true, write, "acme/widgets@staging")
	if calls.Load() != 2 {
		t.Fatal("direct user message did not resume the policy")
	}
	advance(24 * time.Hour)
	try.want(false, write, "acme/widgets@staging")
	if calls.Load() != 2 {
		t.Fatal("old user message restarted the policy again")
	}
}

func TestApprovedMessageCertificateGap(t *testing.T) {
	for _, mode := range []string{"resume", "restart", "expire while stopped", "revoke", "revoke all"} {
		t.Run(mode, func(t *testing.T) {
			now, advance := reviewTestClock()
			const task = "Continue the signed changes."
			cfg := enrolled.Config(t, intentTestConfig(t, "http://127.0.0.1:1"), now())
			cfg.AgentIdentity.CertLifetime = config.Duration(2 * time.Hour)
			cfg.PolicyAgent.T3 = &config.T3Config{Endpoint: "http://127.0.0.1:1/mcp", Client: enrolled.Client, Token: secret.New(t3mcp.Token)}
			open := func() *Manager {
				m, err := NewUnlocked(cfg, nil, WithClock(now))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = m.Close() })
				return m
			}
			m := open()
			peer, id := registerT3Peer(t, m, "gap")
			approval := askPolicy(t, m, id, CreateIntentInput{Text: task, Policy: `allow() :- request("gh.read","acme/demo").`, Lifetime: "8h"})
			advance(time.Hour)
			replacement := stageReplacement(t, m, peer, id)
			if mode == "expire while stopped" {
				if err := m.Close(); err != nil {
					t.Fatal(err)
				}
			}
			advance(time.Hour + time.Minute)
			if mode == "expire while stopped" {
				m = open()
			}
			if _, err := m.StatusSnapshot(t.Context()); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "restart":
				if err := m.Close(); err != nil {
					t.Fatal(err)
				}
				m = open()
			case "revoke":
				if err := m.RevokeIdentity(t.Context(), id.ID(), "alice", nil); err != nil {
					t.Fatal(err)
				}
			case "revoke all":
				if _, err := m.RevokeAll(t.Context(), "alice", nil); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := m.Admit(peer); err == nil {
				t.Fatal("expired certificate accepted")
			}
			_, unrelated := registerT3Peer(t, m, "unrelated")
			if list, err := m.ListIntents(t.Context(), unrelated); err != nil || len(list.Intents) != 0 {
				t.Fatal("different enrollment got the old message")
			}
			resumed := admitTestPeer(t, m, replacement)
			list, err := m.ListIntents(t.Context(), resumed)
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(mode, "revoke") {
				if len(list.Intents) != 0 {
					t.Fatal("a revoked message reappeared")
				}
			} else if len(list.Intents) != 1 || list.Intents[0].ID != approval || list.Intents[0].Text != task || list.Intents[0].Policy != "" || !list.Intents[0].ExpiresAt.IsZero() {
				t.Fatal("expected only the original message, without a manual policy or deadline")
			}
		})
	}
}

func TestPolicyIdleCombinedReview(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(map[bool]string{true: "restart", false: "prune"}[restart], func(t *testing.T) {
			now, advance := reviewTestClock()
			const task = "Sign our local commits."
			srv, _ := newFakeDeciderServer(t, func(_ *http.Request, body []byte) (int, string) {
				if !strings.Contains(string(body), task) {
					t.Error("lost approved message")
				}
				return 200, policyResponse(task, `allow() :- request("sign.commit").`)
			})
			cfg := enrolled.Config(t, intentTestConfig(t, srv.URL), now())
			testPolicy(cfg, `auto() :- request("sign.commit"). approval() :- request("gh.read").`)
			open := func() *Manager {
				m, err := NewUnlocked(cfg, nil, WithClock(now), WithDeciderHTTPClient(srv.Client()), WithGitHubRepoResolver(githubrepo.Resolve))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = m.Close() })
				return m
			}
			m := open()
			peer, id := enrollTestPeer(t, m)
			askPolicy(t, m, id, CreateIntentInput{Text: task, Policy: `allow() :- request("gh.read","acme/demo").`, Lifetime: "20m", Refresh: new(false)})
			tryAccess{t, m, id}.want(true, "github:contents:read", "acme/demo")
			tryAccess{t, m, id}.want(true, "sign:commit", "")
			if restart {
				if err := m.Close(); err != nil {
					t.Fatal(err)
				}
			}
			advance(30 * time.Minute)
			if restart {
				m = open()
				id = admitTestPeer(t, m, peer)
			}
			tryAccess{t, m, id}.want(false, "github:contents:read", "acme/demo")
			tryAccess{t, m, id}.want(true, "sign:commit", "")
			list, err := m.ListIntents(t.Context(), id)
			if err != nil || len(list.Intents) != 1 || list.Intents[0].Text != task || list.Intents[0].Policy != "" || !list.Intents[0].ExpiresAt.IsZero() {
				t.Fatal("manual policy expiry affected the message or retained the manual policy")
			}
		})
	}
}
