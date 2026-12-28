package credservice

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/zksecurity/baxter/internal/bearer"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// A request can need several grants. The end of any of them has to cancel it
// before the revoke returns, not in a goroutine soon after.
func TestBindContextEndsWithEveryGrant(t *testing.T) {
	for i := range 3 {
		var ctxs []context.Context
		var cancels []context.CancelFunc
		for range 3 {
			ctx, cancel := newGrantContext(t.Context())
			defer cancel()
			ctxs, cancels = append(ctxs, ctx), append(cancels, cancel)
		}
		bound, unbind := BindContext(t.Context(), ctxs...)
		defer unbind()
		child, cancelChild := context.WithCancel(bound)
		defer cancelChild()
		if child.Err() != nil {
			t.Fatal("bound context ended before its grants")
		}
		cancels[i]()
		if child.Err() == nil || !errors.Is(context.Cause(child), ErrAccessDenied) {
			t.Fatalf("grant %d ended, request has cause %v", i, context.Cause(child))
		}
		late, unbindLate := BindContext(t.Context(), ctxs...)
		defer unbindLate()
		if late.Err() == nil {
			t.Fatal("bound a request to an ended grant")
		}
	}
}

func TestBindContextReleasesGrant(t *testing.T) {
	grant, cancel := newGrantContext(t.Context())
	defer cancel()
	parent, cancelParent := context.WithCancel(t.Context())
	bound, unbind := BindContext(parent, grant)
	if !hasBoundRequests(grant) {
		t.Fatal("request is not bound")
	}
	cancelParent()
	if !errors.Is(context.Cause(bound), context.Canceled) {
		t.Fatalf("cause = %v, want that of the parent", context.Cause(bound))
	}
	unbind()
	if hasBoundRequests(grant) || grant.Err() != nil {
		t.Fatal("the request left something on the grant, or ended it")
	}
}

// Requests come and go while the grant ends. None may pass its last check
// after the revoke has returned.
func TestConcurrencyBindContextAndRevoke(t *testing.T) {
	for range 200 {
		first, cancelFirst := newGrantContext(t.Context())
		second, cancelSecond := newGrantContext(t.Context())
		var revoked atomic.Bool
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for {
					ctx, unbind := BindContext(t.Context(), first, second)
					after := revoked.Load()
					live := ctx.Err() == nil
					unbind()
					if after && live {
						t.Error("a request started after the revoke returned")
					}
					if !live {
						return
					}
				}
			})
		}
		wg.Go(func() { cancelFirst(); revoked.Store(true) })
		wg.Go(func() { cancelSecond(); revoked.Store(true) })
		wg.Wait()
	}
}

func TestBearerContextEndsWithRevoke(t *testing.T) {
	cfg := testConfig()
	testPolicy(cfg, `allow() :- request("secret.use","openai").`)
	mgr, err := newTestManager(t, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	peer, identity := enrollTestPeer(t, mgr)
	b := controlResult[bearerOutput](t, control(mgr, t.Context(), peer, http.MethodPost, routeBearers,
		`{"audience":"token/openai@https://api.openai.com"}`), http.StatusOK)
	ctx := forwardingContext(bearer.RequestContext(httptest.NewRequest(http.MethodGet, enrolled.Origin+"/", nil)), identity)
	auth, err := mgr.AuthorizeToken(ctx, b.Token, "https://api.openai.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	bound, unbind := BindContext(t.Context(), auth.Ctx)
	defer unbind()
	if err := mgr.RevokeGrant(t.Context(), auth.SessionID, auth.GrantID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	if bound.Err() == nil {
		t.Fatal("the revoke returned before the bearer's request was cancelled")
	}
}

// A git push is first admitted by the intent alone, before a grant exists.
func TestPushAdmissionEndsWithIntent(t *testing.T) {
	cfg := intentTestConfig(t, "https://luna.invalid/v1/decisions")
	mgr, _, id := newIntentTestManager(t, cfg, nil, nil)
	created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "push to my feature branches on acme/app"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, created.RequestID, "alice")
	snap, err := mgr.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	session := snap.Sessions[0]
	auth, err := mgr.AuthorizeGitPush(t.Context(), session.ID, "acme", "app")
	if err != nil || auth.GrantID != "" {
		t.Fatalf("push admission: %+v, %v", auth, err)
	}
	bound, unbind := auth.BindContext(t.Context())
	defer unbind()
	if bound.Err() != nil {
		t.Fatal("a live intent did not admit the push")
	}
	if err := mgr.RevokeIntent(t.Context(), session.ID, session.Intents[0].ID, "alice", nil); err != nil {
		t.Fatal(err)
	}
	if bound.Err() == nil {
		t.Fatal("the revoke returned before the push was cancelled")
	}
}

func TestPushAdmissionEndsWithReviewedPolicy(t *testing.T) {
	cfg := intentTestConfig(t, "https://luna.invalid/v1/decisions")
	testPolicy(cfg, `approval() :- request("git.push").`)
	mgr, _, id := newIntentTestManager(t, cfg, nil, nil)
	review, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Policy: `allow() :- request("git.push","github.com/acme/app","release").`})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, review.RequestID, "alice")
	snap, err := mgr.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	sessionID := snap.Sessions[0].ID
	auth, err := mgr.AuthorizeGitPush(t.Context(), sessionID, "acme", "app")
	if err != nil {
		t.Fatal(err)
	}
	bound, unbind := auth.BindContext(t.Context())
	defer unbind()
	if bound.Err() != nil {
		t.Fatal("policy failed to admit a push")
	}
	if err := mgr.RevokeIntent(t.Context(), sessionID, review.IntentID, "alice", nil); err != nil {
		t.Fatal(err)
	}
	if bound.Err() == nil {
		t.Fatal("push admission survived policy revocation")
	}
}
