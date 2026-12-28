package credservice

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

func branchRef(owner, repo, branch string, del bool) grants.Target {
	return grants.Target{Kind: grants.TargetRepoBranch, Owner: owner, Repo: repo, Branch: branch, AllowDelete: del}
}

func tagRef(owner, repo, tag string, del, upd bool) grants.Target {
	return grants.Target{Kind: grants.TargetRepoTag, Owner: owner, Repo: repo, Tag: tag, AllowDelete: del, AllowUpdate: upd}
}

// Bind an authorized use to the immutable provider ID. Looking at or
// approving a Datalog rule alone never contacts GitHub.
func TestGitHubPolicyBindsRepositoryOnUse(t *testing.T) {
	var current atomic.Int64
	var lookups atomic.Int32
	m := newConcManager(t, concConfig(t), WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
		lookups.Add(1)
		if current.Load() == 0 {
			return 0, githubpolicy.ErrRepoNotFound
		}
		return current.Load(), nil
	}))
	id := newTestIdentity(t, m)
	pair := concPair(t, "github:contents:read", "Acme/Widgets")
	if _, err := m.Authorize(t.Context(), id, pair); err == nil {
		t.Fatal("unapproved access")
	}
	approveRules(t, m, id, readWidgets)
	if lookups.Load() != 0 {
		t.Fatal("lookup before authorized use")
	}
	if _, err := m.Authorize(t.Context(), id, pair); err == nil {
		t.Fatal("missing repository allowed")
	}
	current.Store(100)
	first, err := m.Authorize(t.Context(), id, pair)
	if err != nil || first.RepoID != 100 {
		t.Fatalf("first: %+v, %v", first, err)
	}
	current.Store(200)
	var changed *RepositoryError
	if _, err := m.Authorize(t.Context(), id, pair); !errors.As(err, &changed) || changed.Cause != RepositoryIdentityChanged {
		t.Fatalf("repository replacement: %v", err)
	}
	if err := m.RevokeGrant(t.Context(), first.SessionID, first.GrantID, concApprover, nil); err != nil {
		t.Fatal(err)
	}
	if fresh, err := m.Authorize(t.Context(), id, pair); err != nil || fresh.RepoID != 200 {
		t.Fatalf("fresh binding: %+v, %v", fresh, err)
	}
}

func TestAuthorizeGitPushBranchesTagsAndOptions(t *testing.T) {
	cfg := concConfig(t)
	testPolicy(cfg, `allow() :- request("git.push","github.com/acme/widgets",B),matches(B,"agent/{agent}/.*").
approval() :- request("git.push","github.com/acme/widgets","main").
approval() :- request("git.create_tag","github.com/acme/widgets").
approval() :- request("git.move_tag","github.com/acme/widgets").`)
	mgr := newConcManager(t, cfg)
	id := newTestIdentity(t, mgr)
	stream, err := openTestStream(t, id)
	if err != nil {
		t.Fatal(err)
	}
	sid := stream.SessionID
	own := id.BranchPrefix().String() + "work"
	branch := func(b string, del bool) grants.Target { return branchRef("acme", "widgets", b, del) }
	tag := func(name string, del, upd bool) grants.Target { return tagRef("acme", "widgets", name, del, upd) }
	check := func(want bool, refs ...grants.Target) {
		t.Helper()
		_, err := mgr.AuthorizeGitPush(t.Context(), sid, "acme", "widgets", refs...)
		if (err == nil) != want {
			t.Errorf("%v: got %v, want allow=%t", refs, err, want)
		}
	}
	check(true, branch(own, false))
	check(false, branch(own, true))
	check(false, branch("main", false))
	check(false, branch("agent/other/work", false))
	check(false, branch(own, false), tag("v1", false, false))
	if _, err := mgr.AuthorizeSession(t.Context(), sid, concPair(t, "github:contents:read", "acme/widgets")); err == nil {
		t.Fatal("a push allowed a read")
	}
	key := approveRules(t, mgr, id, `allow() :- request("git.push","github.com/acme/widgets","main").
allow() :- request("git.create_tag","github.com/acme/widgets",Tag), matches(Tag,"v.*").
allow() :- request("git.move_tag","github.com/acme/widgets","v1").`)
	check(true, branch(own, false), branch("main", false), tag("v1", false, false))
	check(false, branch("main", true))
	check(false, tag("v1", true, false))
	check(true, tag("v1", false, true))
	check(false, tag("v2", false, true))
	check(true, tag("v2", false, false))
	check(false, tag("other", false, false))
	check(false, branch("v1", false))
	if err := mgr.RevokeIntent(t.Context(), sid, key, concApprover, nil); err != nil {
		t.Fatal(err)
	}
	check(false, branch(own, false), branch("main", false))
	check(true, branch(own, false))
}

func TestAuthorizeGitPushBindsAllMatchedGrants(t *testing.T) {
	cfg := testConfig()
	mgr, err := newTestManager(t, cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := t.Context()
	identity := newTestIdentity(t, mgr)
	grantBranch := func(branch string) (sid, policyID string) {
		t.Helper()
		proposal := propose(t, mgr, identity, fmt.Sprintf(`allow() :- request("git.push","github.com/acme/widgets",%q).`, branch))
		view, err := mgr.ApprovePageView(ctx, proposal.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		return view.SessionID, approveRequest(t, mgr, proposal.RequestID).IntentID
	}
	sid, _ := grantBranch("branch-a")
	_, grantB := grantBranch("branch-b")

	auth, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", branchRef("acme", "widgets", "branch-a", false), branchRef("acme", "widgets", "branch-b", false))
	if err != nil {
		t.Fatalf("AuthorizeGitPush: %v", err)
	}
	if len(auth.GrantDone) != 2 {
		t.Fatalf("len(GrantDone) = %d, want 2", len(auth.GrantDone))
	}

	boundCtx, cancelBound := auth.BindContext(ctx)
	defer cancelBound()
	if boundCtx.Err() != nil {
		t.Fatalf("boundCtx cancelled prematurely: %v", boundCtx.Err())
	}

	// Revoke ONLY the second branch grant while the first stays live.
	if err := mgr.RevokeIntent(ctx, sid, grantB, "approver-1", nil); err != nil {
		t.Fatalf("RevokeIntent(branch-b): %v", err)
	}
	select {
	case <-boundCtx.Done():
	default:
		t.Fatal("boundCtx was not cancelled when the second branch grant was revoked")
	}
}
