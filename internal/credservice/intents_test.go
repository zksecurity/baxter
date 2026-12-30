package credservice

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

type fakeDeciderState struct {
	mu       sync.Mutex
	calls    int
	lastBody []byte
	handler  func(r *http.Request, body []byte) (int, string)
}

func newFakeDeciderServer(t *testing.T, handler func(r *http.Request, body []byte) (int, string)) (*httptest.Server, *fakeDeciderState) {
	t.Helper()
	st := &fakeDeciderState{handler: handler}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		st.mu.Lock()
		st.calls++
		st.lastBody = raw
		fn := st.handler
		st.mu.Unlock()
		status, respBody := fn(r, raw)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, respBody)
	}))
	t.Cleanup(srv.Close)
	return srv, st
}

func (s *fakeDeciderState) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// request returns the last request the fake decider received, taken apart.
type lockedAuditBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedAuditBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedAuditBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newIntentTestManager(t *testing.T, cfg *config.Config, decClient *http.Client, nowFn func() time.Time) (*Manager, *lockedAuditBuffer, Identity) {
	t.Helper()
	auditBuf := &lockedAuditBuffer{}
	log := auditlog.New(auditBuf, 200)
	var opts []ManagerOption
	opts = append(opts,
		WithGitHubRepoResolver(githubrepo.Resolve),
		WithDeciderHTTPClient(decClient),
	)
	if nowFn != nil {
		opts = append(opts, WithClock(nowFn))
	}
	mgr, err := newTestManager(t, cfg, log, opts...)
	if err != nil {
		t.Fatalf("newTestManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	id := newTestIdentity(t, mgr)
	return mgr, auditBuf, id
}

func intentTestConfig(t *testing.T, endpoint string) *config.Config {
	t.Helper()
	cfg := testConfig()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Signing = sshpolicy.SigningConfig{Key: secret.New(string(pem.EncodeToMemory(block)))}
	cfg.Owner = "alice"
	cfg.PolicyAgent = &config.PolicyAgentConfig{Intents: true, APIKey: secret.New("luna-key"), DeciderPolicy: config.DeciderPolicy{Endpoint: strings.TrimSuffix(endpoint, "/v1/responses") + "/v1/responses"}}
	testPolicy(cfg, `auto() :- request("gh.read",R), matches(R,"acme/.*").
auto() :- request("git.push","github.com/acme/app").
auto() :- request("sign.commit").
approval() :- request("gh.read",R), matches(R,"acme/.*").`)
	return cfg
}

func policyResponse(text string, policy string) string {
	if text != "" {
		policy = "# @quote user: " + text + "\n" + policy
	}
	data, _ := json.Marshal(map[string]any{"status": "completed", "output": []any{
		map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": policy}}}}})
	return string(data)
}

func approveIntentForTest(t *testing.T, mgr *Manager, requestID, actor string) *ApproveRequestResult {
	t.Helper()
	view, err := mgr.ReviewRequest(t.Context(), requestID, actor, nil)
	if err != nil {
		t.Fatalf("ReviewRequest(%s, %s): %v", requestID, actor, err)
	}
	if view.Intent == nil {
		t.Fatalf("expected Intent on ApprovePageView")
	}
	ctx := WithActorIdentity(viewApproveCtx(t.Context(), view), "https://idp.example.com", actor)
	res, err := mgr.ApproveRequest(ctx, requestID, actor, nil)
	if err != nil {
		t.Fatalf("ApproveRequest(%s, %s): %v", requestID, actor, err)
	}
	return res
}

func TestPolicyAgentGuidance(t *testing.T) {
	const task = "Implement the relay fix."
	const guidance = "Sign the commits for each requested change."
	const changed = "Ask before signing any commit."
	const policy = `allow() :- request("sign.commit").`
	srv, state := newFakeDeciderServer(t, func(_ *http.Request, body []byte) (int, string) {
		switch {
		case bytes.Contains(body, []byte(guidance)):
			return http.StatusOK, policyResponse(task, policy)
		case bytes.Contains(body, []byte(changed)):
			// A model cannot cite operator guidance as a user message.
			return http.StatusOK, policyResponse(changed, policy)
		default:
			t.Error("missing guidance")
			return http.StatusOK, policyResponse("", "deny().")
		}
	})
	cfg := intentTestConfig(t, srv.URL)
	client := cfg.Clients[enrolled.Client]
	client.Guidance = guidance
	cfg.Clients[enrolled.Client] = client
	mgr, core := reloadTestCore(t, cfg, WithDeciderHTTPClient(srv.Client()))
	peer, id := enrollTestPeer(t, mgr)
	tryAccess{t, mgr, id}.want(false, "sign:commit", "")
	if state.callCount() != 0 {
		t.Fatal("guidance alone prompted a policy update")
	}
	it, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: task})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, it.RequestID, "alice")
	tryAccess{t, mgr, id}.want(false, "sign:tag", "")
	if state.callCount() != 0 {
		t.Fatal("model consulted outside the client's auto rules")
	}
	sign, err := authorizeTool(t, mgr, id, "sign:commit", "")
	if err != nil {
		t.Fatal(err)
	}
	before := state.callCount()
	next := *mgr.Config()
	next.Clients = maps.Clone(next.Clients)
	client = next.Clients[enrolled.Client]
	client.Guidance = changed
	next.Clients[enrolled.Client] = client
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	if !isClosed(sign.Done) {
		t.Error("old signing grant survived a change to the guidance")
	}
	tryAccess{t, mgr, admitTestPeer(t, mgr, peer)}.want(false, "sign:commit", "")
	if state.callCount() <= before {
		t.Error("no policy update with the new guidance")
	}
}

func TestServeCreateIntentRejectsScopeField(t *testing.T) {
	decSrv, _ := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		return http.StatusOK, policyResponse("Read acme/app", `allow() :- request("gh.read","acme/app").`)
	})
	cfg := intentTestConfig(t, decSrv.URL+"/v1/responses")
	mgr, _, id := newIntentTestManager(t, cfg, decSrv.Client(), nil)
	core, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, routeIntents, strings.NewReader(`{"text":"Fix tests","scope":["acme/app"]}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	status := core.serveCreateIntent(rec, req, id, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("POST %s with scope field = HTTP %d (%s), want 400", routeIntents, status, rec.Body.String())
	}
}

func TestIntentIdleExtensionHardMaxAndClamping(t *testing.T) {
	decSrv, decState := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		for _, text := range []string{"Work on acme/app release", "Fixed intent test", "Revoke after extension"} {
			if bytes.Contains(body, []byte(text)) {
				return http.StatusOK, policyResponse(text, `allow() :- request("gh.read","acme/app").`)
			}
		}
		return http.StatusBadRequest, ""
	})
	baseTime := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	curTime := baseTime
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	cfg := intentTestConfig(t, decSrv.URL+"/v1/responses")
	cfg.Lifetimes.Idle = new(config.Lifetime(time.Hour))
	cfg.Lifetimes.Max = new(config.Lifetime(3 * time.Hour))
	mgr, auditBuf, id := newIntentTestManager(t, cfg, decSrv.Client(), nowFn)
	core, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}

	// Validation: never and > max (3h) are rejected.
	if _, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "ok", Lifetime: "never"}); err == nil {
		t.Fatalf("expected error for lifetime=never")
	}
	if _, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "ok", Lifetime: "4h"}); err == nil {
		t.Fatalf("expected error for lifetime=4h exceeding max 3h")
	}

	// 1. Default idle intent: 1h idle, 3h hard max, refresh=true.
	created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Work on acme/app release"})
	if err != nil {
		t.Fatalf("CreateIntent: %v", err)
	}
	if created.Lifetime != "1h" || created.MaxLifetime != "3h" || !created.Refresh {
		t.Fatalf("CreateIntentResult = %+v, want 1h / 3h / refresh=true", created)
	}
	approved := approveIntentForTest(t, mgr, created.RequestID, "alice")
	if !approved.ExpiresAt.Equal(baseTime.Add(time.Hour)) {
		t.Fatalf("initial intent expiry = %v, want %v", approved.ExpiresAt, baseTime.Add(time.Hour))
	}

	listOne := func() IntentView {
		t.Helper()
		l, err := mgr.ListIntents(t.Context(), id)
		if err != nil || len(l.Intents) != 1 {
			t.Fatalf("ListIntents = %+v, err=%v", l, err)
		}
		return l.Intents[0]
	}
	iv0 := listOne()
	if !iv0.Refreshable || iv0.MaxLifetime != "3h" || !iv0.Deadline.Equal(baseTime.Add(3*time.Hour)) || !iv0.ExpiresAt.Equal(baseTime.Add(time.Hour)) {
		t.Fatalf("initial IntentView = %+v", iv0)
	}

	// 2. Idle extension on fresh automatic decision at T0+40m + grant clamping follows extension!
	advance(40 * time.Minute)
	res1, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || res1 == nil || decState.callCount() != 1 {
		t.Fatalf("Read at +40m: res=%+v err=%v calls=%d", res1, err, decState.callCount())
	}
	// Intent extended to T0+1h40m, so the 50m grant got its full 50m (not clamped to old 20m remaining).

	iv1 := listOne()
	if !iv1.ExpiresAt.Equal(baseTime.Add(100 * time.Minute)) {
		t.Fatalf("extended intent expiry = %v, want %v", iv1.ExpiresAt, baseTime.Add(100*time.Minute))
	}
	// Extending is not logged per use.
	mgr.core.audit.wait()
	if strings.Contains(auditBuf.String(), "intent_extended") {
		t.Fatalf("unexpected per-use extension audit entry:\n%s", auditBuf.String())
	}

	// 3. Cache hit at T0+1h20m (past original T0+1h expiry) extends intent to T0+2h20m!
	if _, err := core.release(t.Context(), id, releaseInput{GrantIDs: []string{res1.GrantID}}); err != nil {
		t.Fatalf("release: %v", err)
	}
	advance(40 * time.Minute) // now T0+1h20m
	res2, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || res2 == nil || decState.callCount() != 1 {
		t.Fatalf("cache-hit Read at +1h20m: res=%+v err=%v calls=%d", res2, err, decState.callCount())
	}
	iv2 := listOne()
	if !iv2.ExpiresAt.Equal(baseTime.Add(140 * time.Minute)) {
		t.Fatalf("cache-hit extended expiry = %v, want %v", iv2.ExpiresAt, baseTime.Add(140*time.Minute))
	}

	// Only successful use extends the idle deadline.
	advance(40 * time.Minute)
	if _, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/other"); err == nil {
		t.Fatal("uncovered repository was allowed")
	}
	if got := listOne().ExpiresAt; !got.Equal(iv2.ExpiresAt) {
		t.Fatalf("a rejection extended the policy to %v", got)
	}
	if _, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app"); err != nil {
		t.Fatal(err)
	}
	if got := listOne().ExpiresAt; !got.Equal(baseTime.Add(3 * time.Hour)) {
		t.Fatalf("expected hard maximum, got %v", got)
	}
	// 5. Hard max cap: at T0+2h40m (res2 already expired at T0+1h50m), cache hit CANNOT extend past T0+3h, and a 45m grant is clamped to 20m!

	advance(40 * time.Minute) // now T0+2h40m
	res3, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || res3 == nil {
		t.Fatalf("RequestAccess near hard max: res=%+v err=%v", res3, err)
	}
	if !res3.ExpiresAt.Equal(baseTime.Add(3 * time.Hour)) {
		t.Fatal(res3.ExpiresAt)
	}
	iv4 := listOne()
	if !iv4.ExpiresAt.Equal(baseTime.Add(3 * time.Hour)) {
		t.Fatalf("intent exceeded hard max: expiry=%v want=%v", iv4.ExpiresAt, baseTime.Add(3*time.Hour))
	}

	// 6. At T0+3h00m (hard max), intent expires and emits intent_expired.
	advance(20 * time.Minute) // now T0+3h00m
	lAfterMax, err := mgr.ListIntents(t.Context(), id)
	if err != nil || len(lAfterMax.Intents) != 0 {
		t.Fatalf("expected 0 intents at hard max, got %+v err=%v", lAfterMax, err)
	}
	mgr.core.audit.wait()
	if !strings.Contains(auditBuf.String(), `"msg":"intent_expired"`) {
		t.Fatalf("missing intent_expired audit event:\n%s", auditBuf.String())
	}

	// 7. Expiry when idle (before hard max): approve at T1, do not use, advance 1h -> expires.
	t1 := nowFn()
	cIdle, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Idle expiry test"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, cIdle.RequestID, "alice")
	advance(59 * time.Minute)
	if l, _ := mgr.ListIntents(t.Context(), id); len(l.Intents) != 1 || !l.Intents[0].ExpiresAt.Equal(t1.Add(time.Hour)) {
		t.Fatalf("idle intent should still be live at +59m: %+v", l)
	}
	advance(time.Minute) // T1+1h
	if l, _ := mgr.ListIntents(t.Context(), id); len(l.Intents) != 0 {
		t.Fatalf("idle intent should have expired at +1h (before 3h max): %+v", l)
	}

	// 8. Fixed intent (Refresh=false) does NOT extend on use; grant clamped to fixed remaining time.
	t2 := nowFn()
	cFixed, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Fixed intent test", Lifetime: "1h", Refresh: new(false)})
	if err != nil {
		t.Fatal(err)
	}
	if cFixed.Refresh {
		t.Fatalf("expected Refresh=false on fixed intent, got %+v", cFixed)
	}
	approveIntentForTest(t, mgr, cFixed.RequestID, "alice")
	advance(40 * time.Minute)
	resFixed, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || resFixed == nil {
		t.Fatalf("fixed intent RequestAccess: res=%+v err=%v", resFixed, err)
	}
	if !resFixed.ExpiresAt.Equal(t2.Add(time.Hour)) {
		t.Fatal(resFixed.ExpiresAt)
	}
	if l, _ := mgr.ListIntents(t.Context(), id); len(l.Intents) != 1 || !l.Intents[0].ExpiresAt.Equal(t2.Add(time.Hour)) || l.Intents[0].Refreshable {
		t.Fatalf("fixed intent unexpectedly extended: %+v", l)
	}
	if _, err := core.release(t.Context(), id, releaseInput{GrantIDs: []string{resFixed.GrantID}}); err != nil {
		t.Fatal(err)
	}

	// 9. Revoke is still immediate even after an idle intent has been extended.
	advance(30 * time.Minute) // expire fixed intent
	cRev, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Revoke after extension"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, cRev.RequestID, "alice")
	advance(30 * time.Minute)
	resRev, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || resRev == nil {
		t.Fatalf("pre-revoke auto-approve failed: res=%+v err=%v", resRev, err)
	}
	if _, err := core.release(t.Context(), id, releaseInput{GrantIDs: []string{resRev.GrantID}}); err != nil {
		t.Fatal(err)
	}
	snap, err := mgr.StatusSnapshot(t.Context())
	if err != nil || len(snap.Sessions) != 1 {
		t.Fatalf("StatusSnapshot: %+v err=%v", snap, err)
	}
	if err := mgr.RevokeIntent(WithActorIdentity(t.Context(), "https://idp.example.com", "alice"), snap.Sessions[0].ID, cRev.IntentID, "alice", nil); err != nil {
		t.Fatalf("RevokeIntent: %v", err)
	}
	if l, _ := mgr.ListIntents(t.Context(), id); len(l.Intents) != 0 {
		t.Fatalf("revoked intent still listed: %+v", l)
	}
	resAfterRev, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err == nil || resAfterRev != nil {
		t.Fatalf("expected escalation after immediate intent revoke, got res=%+v err=%v", resAfterRev, err)
	}
}
func TestApprovedMessageLifecycle(t *testing.T) {
	var decCalls atomic.Int32
	decSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, policyResponse("Step 1: read acme/app", `allow() :- request("gh.read","acme/app").`))
	}))
	defer decSrv.Close()

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	cfg := intentTestConfig(t, decSrv.URL+"/v1/responses")
	cfg.Lifetimes = config.LifetimesConfig{
		LifetimeBounds: config.LifetimeBounds{
			Idle: new(config.Lifetime(1 * time.Hour)),
			Max:  new(config.Lifetime(3 * time.Hour)),
		},
	}

	mgr, auditBuf, id := newIntentTestManager(t, cfg, decSrv.Client(), nowFn)
	core, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Approve intent 1 at T=0 (idle 1h, max 3h -> hard deadline T+3h).
	it1, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Step 1: read acme/app"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, it1.RequestID, "alice")

	// Issue grant G1 under intent 1 and check the initial policy write.
	g1Res, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || g1Res == nil || decCalls.Load() != 1 {
		t.Fatalf("initial auto-grant: res=%+v calls=%d err=%v", g1Res, decCalls.Load(), err)
	}

	// 2. Advance 30m. Submit another message and DECLINE it -> intent 1 stays unchanged.
	advance(30 * time.Minute)
	declReq, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Step 1: read acme/app\nStep 2: declined expansion"})
	if err != nil {
		t.Fatal(err)
	}
	declView, err := mgr.ReviewRequest(t.Context(), declReq.RequestID, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	if declView.Intent == nil || declView.SessionID == "" || !strings.Contains(declView.Intent.Text, "declined expansion") {
		t.Fatalf("review missing draft or history link: %+v", declView.Intent)
	}
	declCtx := WithActorIdentity(WithRequestNonce(t.Context(), declView.RequestNonce), "https://idp.example.com", "alice")
	if err := mgr.DeclineRequest(declCtx, declReq.RequestID, "alice", nil); err != nil {
		t.Fatal(err)
	}
	listAfterDecl, err := mgr.ListIntents(t.Context(), id)
	if err != nil || len(listAfterDecl.Intents) != 1 || listAfterDecl.Intents[0].ID != it1.IntentID || isClosed(g1Res.Done) {
		t.Fatalf("after decline, intent 1 must be unchanged with its existing decision: %+v err=%v", listAfterDecl, err)
	}

	// 3. Submit message 2 at T+30m and APPROVE it.
	it2Text := "Step 1: read acme/app\nStep 2: push fix to agent branch"
	it2, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: it2Text, Lifetime: "2h"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, it2.RequestID, "alice")

	// Both messages are active, each with its own lifetime.
	listAfterRep, err := mgr.ListIntents(t.Context(), id)
	if err != nil || len(listAfterRep.Intents) != 2 || listAfterRep.Intents[0].ID != it1.IntentID {
		t.Fatalf("expected both messages, got %+v err=%v", listAfterRep, err)
	}
	gotIt2 := listAfterRep.Intents[1]
	if gotIt2.ID != it2.IntentID || gotIt2.Text != it2Text {
		t.Fatalf("new message state = %+v", gotIt2)
	}
	if !gotIt2.ApprovedAt.Equal(now) || !gotIt2.ExpiresAt.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("new message lifetime did not start fresh: approved=%v expires=%v now=%v", gotIt2.ApprovedAt, gotIt2.ExpiresAt, now)
	}

	// Each message has its own approval in the audit log.
	auditText := auditBuf.String()
	if strings.Count(auditText, `"msg":"intent_approved"`) != 2 ||
		!strings.Contains(auditText, `"intent":"`+it1.IntentID+`"`) ||
		!strings.Contains(auditText, `"intent":"`+it2.IntentID+`"`) {
		t.Fatal("missing message approvals")
	}
	caps, err := core.Capabilities(t.Context(), id)
	if err != nil || len(caps.LiveGrantTerms) != 0 || !isClosed(g1Res.Done) {
		t.Fatalf("old grant survived a change in instructions: %v, %v", caps, err)
	}

	// 6. Stale review terms check: if the active intent is revoked while another message is pending,
	//    approving with the pre-revoke review terms fails with ErrApprovalTermsChanged.
	it3, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Step 3: clean up"})
	if err != nil {
		t.Fatal(err)
	}
	staleView, err := mgr.ReviewRequest(t.Context(), it3.RequestID, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.DeleteIntent(t.Context(), id, it2.IntentID); err != nil {
		t.Fatal(err)
	}
	staleCtx := WithActorIdentity(WithApprovalTerms(WithRequestNonce(t.Context(), staleView.RequestNonce), staleView.Terms), "https://idp.example.com", "alice")
	if _, err := mgr.ApproveRequest(staleCtx, it3.RequestID, "alice", nil); !errors.Is(err, ErrApprovalTermsChanged) {
		t.Fatalf("expected ErrApprovalTermsChanged after active intent revoked before approval, got %v", err)
	}
}

func authorizeTool(t *testing.T, m *Manager, id Identity, permission, target string) (*AuthorizationResult, error) {
	t.Helper()
	pair, err := grants.ParsePair(permission, target, m.core.catalog)
	if err != nil {
		t.Fatal(err)
	}
	return m.Authorize(t.Context(), id, pair)
}

// TestSubmittedIntentTextIsLoggedOnOneLine checks that the agent's intent text
// reaches the log when the intent is submitted, and that line breaks, tabs,
// quotes and backslashes in it cannot split or forge a log line.
func TestSubmittedIntentTextIsLoggedOnOneLine(t *testing.T) {
	decSrv, _ := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		return http.StatusOK, policyResponse("Read acme/app", `allow() :- request("gh.read","acme/app").`)
	})
	cfg := intentTestConfig(t, decSrv.URL+"/v1/responses")
	mgr, auditBuf, id := newIntentTestManager(t, cfg, decSrv.Client(), nil)

	const text = "Fix the \"flaky\" test in acme/app.\n\n- read CI logs\n-\tpush C:\\work to my branch\n" +
		`{"msg":"grant_approved","grant":"gr_forged"}`
	created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: text})
	if err != nil {
		t.Fatal(err)
	}

	var logged []string
	for _, line := range strings.Split(strings.TrimSpace(auditBuf.String()), "\n") {
		var rec struct {
			Msg        string  `json:"msg"`
			Intent     string  `json:"intent"`
			IntentText *string `json:"intent_text"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line is not one JSON object: %q: %v", line, err)
		}
		if rec.Msg == "grant_approved" {
			t.Fatalf("intent text forged a log entry: %q", line)
		}
		if rec.IntentText == nil {
			continue
		}
		if rec.Msg != "request_created" || rec.Intent != created.IntentID {
			t.Fatalf("intent text logged on %q for intent %q", rec.Msg, rec.Intent)
		}
		logged = append(logged, *rec.IntentText)
	}
	want := `Fix the "flaky" test in acme/app.\x0a\x0a- read CI logs\x0a-\x09push C:\\work to my branch\x0a` +
		`{"msg":"grant_approved","grant":"gr_forged"}`
	if len(logged) != 1 || logged[0] != want {
		t.Fatalf("logged intent text = %q, want one entry %q", logged, want)
	}
	// Approval refers to the intent by ID and does not repeat the text.
	approveIntentForTest(t, mgr, created.RequestID, "alice")
	if n := strings.Count(auditBuf.String(), `"intent_text"`); n != 1 {
		t.Fatalf("intent text logged %d times, want 1", n)
	}
}
