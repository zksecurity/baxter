package credservice

import (
	"context"
	"errors"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/zksecurity/baxter/internal/gitgw/gitpolicy"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/sshtest"
)

const publicReads = `allow() :- request("gh.read", R), public_repo(R).
allow() :- request("git.fetch", R), public_repo(R).`

func TestGitLabVisibilityLookup(t *testing.T) {
	// With the API down, only policies independent of visibility can run.
	api := httptest.NewTLSServer(nil)
	api.Close()
	const host = "gitlab.example.test"
	const scoped = `allow() :- request("git.fetch", "gitlab.example.test/team/lib").`
	const manual = `approval() :- request(_).`
	key, pin := sshtest.GenerateEd25519KeyPair(t)
	for _, tt := range []struct {
		name, client, approved string
		lookup                 bool
	}{
		{"named repository", scoped, "", false},
		{"comment", "# public_repo(R)\n" + scoped, "", false},
		{"approved repository", manual, scoped, false},
		{"public only", publicReads, "", true},
		{"approved public only", manual, publicReads, true},
		{"negated", `allow() :- request("git.fetch", R), !public_repo(R).`, "", true},
		{"indirect", `visible(R) :- public_repo(R). allow() :- request("git.fetch", R), visible(R).`, "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := concConfig(t)
			cfg.Git = map[string]gitpolicy.Remote{host: {SSHKey: secret.New(key), HostKeys: []string{pin}, GitLabAPIURL: api.URL}}
			testPolicy(cfg, tt.client)
			m := newConcManager(t, cfg)
			id := newTestIdentity(t, m)
			if tt.approved != "" {
				approveRules(t, m, id, tt.approved)
			}
			pair := grants.Pair{Permission: gitpolicy.PermFetch, Target: grants.Target{Kind: grants.TargetRepo, Owner: host, Repo: "team/lib"}}
			_, err := m.Authorize(WithGitHubOperation(t.Context(), "git.fetch", nil), id, pair)
			if tt.lookup && !errors.Is(err, gitpolicy.ErrGitLabLookup) || !tt.lookup && err != nil {
				t.Fatalf("want visibility lookup %t, got %v", tt.lookup, err)
			}
		})
	}
}

func TestPublicRepoGrantsFollowVisibility(t *testing.T) {
	for _, manual := range []bool{false, true} {
		name := "client"
		if manual {
			name = "approved"
		}
		t.Run(name, func(t *testing.T) {
			cfg := concConfig(t)
			if manual {
				testPolicy(cfg, `approval() :- request(_).`)
			} else {
				testPolicy(cfg, publicReads)
			}
			var public, unavailable atomic.Bool
			var calls, current atomic.Int64
			current.Store(71)
			m := newConcManager(t, cfg, WithGitHubRepoIdentityResolver(func(_ context.Context, slug string) (githubpolicy.RepoIdentity, error) {
				calls.Add(1)
				if unavailable.Load() {
					return githubpolicy.RepoIdentity{}, githubpolicy.ErrRepoLookupFailed
				}
				return githubpolicy.RepoIdentity{ID: current.Load(), Public: public.Load() && slug == "acme/widgets"}, nil
			}))
			id := newTestIdentity(t, m)
			if manual {
				approveRules(t, m, id, publicReads)
			}
			if calls.Load() != 0 {
				t.Fatal("lookup before first request")
			}
			read := func(ctx context.Context, op, permission, repo string, want bool) *AuthorizationResult {
				t.Helper()
				pair := concPair(t, permission, repo)
				res, err := m.Authorize(WithGitHubOperation(ctx, op, nil), id, pair)
				var missing *MissingGrantError
				if want && (err != nil || res == nil || res.RepoID != current.Load()) || !want && !errors.As(err, &missing) {
					t.Fatalf("%s %s allowed=%v, error %v, want %v", op, repo, res != nil, err, want)
				}
				return res
			}
			fetch := func(want bool) *AuthorizationResult {
				t.Helper()
				return read(t.Context(), "git.fetch", githubpolicy.PermContentsRead, "Acme/Widgets", want)
			}
			fetch(false)
			public.Store(true)
			first := fetch(true)
			if second := fetch(true); second.GrantID != first.GrantID || !first.SameGitAccess(second) {
				t.Error("could not reuse grant for an unchanged public repository")
			}
			ctx := first.WithKnownRepo(t.Context())
			n := calls.Load()
			read(ctx, "gh.issue.view", githubpolicy.PermIssuesRead, "acme/widgets", true)
			if calls.Load() != n {
				t.Error("same operation looked up the same repository twice")
			}
			read(ctx, "gh.issue.view", githubpolicy.PermIssuesRead, "acme/other", false)
			if calls.Load() != n+1 {
				t.Error("related repository did not get its own lookup")
			}
			public.Store(false)
			fetch(false)
			read(t.Context(), "gh.issue.view", githubpolicy.PermIssuesRead, "acme/widgets", false)
			public.Store(true)
			fetch(true)
			unavailable.Store(true)
			if _, err := m.Authorize(WithGitHubOperation(t.Context(), "git.fetch", nil), id, concPair(t, githubpolicy.PermContentsRead, "acme/widgets")); !errors.Is(err, githubpolicy.ErrRepoLookupFailed) {
				t.Fatalf("reuse after lookup failure: %v", err)
			}
			unavailable.Store(false)
			current.Store(72)
			public.Store(false)
			if _, err := m.Authorize(WithGitHubOperation(t.Context(), "git.fetch", nil), id, concPair(t, githubpolicy.PermContentsRead, "acme/widgets")); !errors.Is(err, &RepositoryError{Cause: RepositoryIdentityChanged}) {
				t.Errorf("different ID and visibility: %v", err)
			}
		})
	}
}

func TestPublicRepoPolicyAgent(t *testing.T) {
	const fromAgent = `# @goal: Public repositories only
# @quote user: Read public repositories only
allow() :- request("gh.read", R), public_repo(R).
deny() :- request("gh.read", R), !public_repo(R).`
	const auto = `auto() :- request("gh.read").`
	for _, tt := range []struct {
		name, client string
		wantCalls    int64
	}{
		{"client skips agent", publicReads + "\n" + auto, 0},
		{"agent writes policy", auto, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var answer atomic.Value
			answer.Store(fromAgent)
			m, _, id, calls := clientPolicyFixture(t, tt.client, &answer)
			var public atomic.Bool
			m.core.mu.Lock()
			m.core.repoResolver = func(context.Context, string) (githubpolicy.RepoIdentity, error) {
				return githubpolicy.RepoIdentity{ID: 8, Public: public.Load()}, nil
			}
			m.core.unlock()
			intent, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Read public repositories only"})
			if err != nil {
				t.Fatal(err)
			}
			approveIntentForTest(t, m, intent.RequestID, "alice")
			a := tryAccess{t, m, id}
			public.Store(true)
			a.want(true, githubpolicy.PermIssuesRead, "acme/widgets")
			if calls.Load() != tt.wantCalls {
				t.Fatalf("public read called the policy agent %d times, want %d", calls.Load(), tt.wantCalls)
			}
			public.Store(false)
			a.want(false, githubpolicy.PermIssuesRead, "acme/widgets")
			public.Store(true)
			a.want(true, githubpolicy.PermIssuesRead, "acme/widgets")
			if calls.Load() != 1 {
				t.Errorf("expected a single policy update, got %d", calls.Load())
			}
		})
	}
}

func TestGitReadHandoff(t *testing.T) {
	cfg := concConfig(t)
	testPolicy(cfg, `allow() :- request("git.fetch", R).`)
	var public atomic.Bool
	m := newConcManager(t, cfg, WithGitHubRepoIdentityResolver(func(context.Context, string) (githubpolicy.RepoIdentity, error) {
		return githubpolicy.RepoIdentity{ID: 42, Public: public.Load()}, nil
	}))
	id := newTestIdentity(t, m)
	fetch := func() *AuthorizationResult {
		t.Helper()
		ctx := WithGitHubOperation(t.Context(), "git.fetch", nil)
		auth, err := m.Authorize(ctx, id, concPair(t, githubpolicy.PermContentsRead, "acme/widgets"))
		if err != nil {
			t.Fatal(err)
		}
		return auth
	}
	public.Store(true)
	before := fetch()
	public.Store(false)
	if before.SameGitAccess(fetch()) {
		t.Error("carried public authorization into a private fetch")
	}
}

func TestPublicRepoPrecheckAndDenial(t *testing.T) {
	cfg := concConfig(t)
	testPolicy(cfg, `allow() :- request("gh.read",R), public_repo(R), gh_owner(R,"acme").
allow() :- request("gh.read","other/inside").
deny() :- request("gh.read","acme/blocked").
deny() :- request("gh.read","other/inside"), public_repo("other/inside").`)
	var public atomic.Bool
	var calls atomic.Int64
	m := newConcManager(t, cfg, WithGitHubRepoIdentityResolver(func(_ context.Context, slug string) (githubpolicy.RepoIdentity, error) {
		calls.Add(1)
		return githubpolicy.RepoIdentity{ID: 42, Public: public.Load()}, nil
	}))
	id := newTestIdentity(t, m)
	a := tryAccess{t, m, id}
	a.want(false, githubpolicy.PermIssuesRead, "acme/blocked")
	a.want(false, githubpolicy.PermContentsRead, "other/blocked")
	a.want(false, githubpolicy.PermIssuesWrite, "acme/widgets")
	if calls.Load() != 0 {
		t.Errorf("lookups for unauthorized requests: %d", calls.Load())
	}
	a.want(true, githubpolicy.PermContentsRead, "other/inside")
	public.Store(true)
	a.want(false, githubpolicy.PermContentsRead, "other/inside")
	a.want(true, githubpolicy.PermContentsRead, "acme/widgets")
}
