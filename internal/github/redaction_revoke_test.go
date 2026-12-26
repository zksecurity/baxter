package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	api "github.com/zksecurity/baxter/internal/github/githubapi"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// hookedAuth calls after with every authorization it gives.
type hookedAuth struct {
	Authorizer
	after func(pair string, auth *credservice.AuthorizationResult)
}

func (a *hookedAuth) Authorize(ctx context.Context, id credservice.Identity, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	auth, err := a.Authorizer.Authorize(ctx, id, pair)
	if err == nil {
		a.after(pair.Permission+" "+pair.Target.String(), auth)
	}
	return auth, err
}

func redactionManager(t *testing.T, standing string) *credservice.Manager {
	t.Helper()
	cfg := &config.Config{
		Instance:         "gw1",
		CredentialGroups: map[string][]string{"github": {"github:* *", "github:projects:read *", "github:projects:write *"}},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermRevoke: {Principals: []string{"user:" + liveApprover}},
			"github":                 {Principals: []string{"user:" + liveApprover}},
		},
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
		GitHub:    githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken)},
	}
	if standing != "" {
		cfg.CredentialGroups["standing"] = []string{standing}
		cfg.Access["standing"] = &config.AccessEntry{None: true}
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), nil, credservice.WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
		return 1001, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	return mgr
}

// redactionGitHub answers with content of several repositories and projects:
// a project of two item pages, an issue with a parent in acme/docs, and issues
// and pull requests on the projects acme/1 and acme/2.
func redactionGitHub(t *testing.T, r *http.Request, body []byte) *http.Response {
	var req struct {
		Query     string
		Variables map[string]any
	}
	repo := func(name string) any { return map[string]any{"id": 1001, "full_name": name} }
	run := map[string]any{"id": 43, "name": "CI", "workflow_id": 45, "run_number": 1, "run_attempt": 1, "event": "push", "status": "completed",
		"head_branch": "feature", "head_sha": strings.Repeat("a", 40), "html_url": "https://github.com/acme/widgets/actions/runs/43",
		"created_at": fixtureDate, "updated_at": fixtureDate, "repository": repo("acme/widgets"), "head_repository": repo("acme/widgets")}
	switch path := r.URL.Path; {
	case strings.HasSuffix(path, "/actions/runs"):
		run["head_repository"] = repo("hidden/fork")
		return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 1, "workflow_runs": []any{run}})
	case strings.HasSuffix(path, "/actions/runs/43"):
		run["pull_requests"] = []any{map[string]any{"number": 12, "head": map[string]any{"ref": "feature", "repo": repo("acme/widgets")},
			"base": map[string]any{"ref": "main", "repo": repo("acme/widgets")}}}
		return jsonResponse(r, http.StatusOK, run)
	case strings.HasSuffix(path, "/actions/workflows"):
		return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 0, "workflows": []any{}})
	case strings.HasSuffix(path, "/actions/workflows/45"):
		return jsonResponse(r, http.StatusOK, map[string]any{"id": 45, "name": "CI"})
	case strings.HasSuffix(path, "/jobs"):
		return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 0, "jobs": []any{}})
	case strings.HasSuffix(path, "/artifacts"):
		return jsonResponse(r, http.StatusOK, map[string]any{"artifacts": []any{}})
	}
	if r.Method == http.MethodGet {
		return jsonResponse(r, http.StatusOK, []any{}) // review comments
	}
	if err := json.Unmarshal(body, &req); err != nil {
		t.Error(err)
	}
	project := func(n int) any {
		return map[string]any{"id": "PVTI_" + itoa(n), "status": nil, "project": map[string]any{"id": "PVT_" + itoa(n),
			"title": "Roadmap " + itoa(n), "number": n, "owner": map[string]any{"__typename": "Organization", "login": "acme"}}}
	}
	switch {
	case strings.Contains(req.Query, "GatewayProject"):
		fake := &fakeProjects{linkedPRs: true}
		r.Body = io.NopCloser(bytes.NewReader(body))
		rec := httptest.NewRecorder()
		fake.ServeHTTP(rec, r)
		if !strings.Contains(req.Query, "itemPage") {
			return rec.Result()
		}
		var resp map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Error(err)
		}
		if req.Variables["after"] == nil {
			p := resp["data"].(map[string]any)["owner"].(map[string]any)["projectV2"].(map[string]any)
			p["itemPage"] = graphPage(5, "page-2", p["itemPage"].(map[string]any)["nodes"].([]any)...)
		}
		return jsonResponse(r, http.StatusOK, resp)
	case strings.Contains(req.Query, "list:"):
		repo := map[string]any{"databaseId": 1001, "nameWithOwner": "acme/widgets"}
		item := map[string]any{"id": "I_42", "number": 42, "state": "OPEN", "headRefName": "feature", "baseRefName": "main",
			"isDraft": false, "repository": repo, "scope": repo, "projectPage": graphPage(2, "", project(1), project(2))}
		return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"repository": map[string]any{
			"databaseId": 1001, "nameWithOwner": "acme/widgets", "hasIssuesEnabled": true, "list": graphPage(1, "", item)}}})
	default:
		var view graphTestRequest
		if err := json.Unmarshal(body, &view); err != nil {
			t.Error(err)
		}
		resp := graphViewResponse(view, 1001)
		item := resp["data"].(map[string]any)["repository"].(map[string]any)["item"].(map[string]any)
		if view.Variables.Cursor == "" {
			item["headRepository"] = map[string]any{"databaseId": 1001, "id": "R_2", "name": "fork", "nameWithOwner": "hidden/fork"}
			item["parent"] = linkedIssueNode("acme/docs", 3)
			item["projectPage"] = graphPage(1, "", project(1))
		}
		return jsonResponse(r, http.StatusOK, resp)
	}
}

// TestRedactedReadRefusedAfterRevoke: what a read shows of another repository
// or project is under that one's own access. When it ends before the answer,
// by a revoke or because a standing rule went away, the read is refused, also
// though the access to what the agent named goes on.
func TestRedactedReadRefusedAfterRevoke(t *testing.T) {
	view := func(id credservice.Identity) IssueViewInput {
		return IssueViewInput{Identity: id, Repo: "acme/widgets", Number: 7, IncludeComments: true}
	}
	items := func(ctx context.Context, s *Service, id credservice.Identity) (any, error) {
		return s.ProjectItemList(ctx, id, api.ProjectListPageInput{Owner: "acme", Number: 1, Limit: 30})
	}
	for _, tc := range []struct {
		name    string
		root    [2]string // what the agent names
		other   [2]string // ends during the read
		also    [2]string // more access, if any
		request int       // the GitHub request other ends in; 0: right after the authorization of last
		last    string
		shown   string // needs other
		read    func(ctx context.Context, s *Service, id credservice.Identity) (any, error)
	}{
		{name: "project items", root: [2]string{githubpolicy.PermProjectsRead, "acme/1"}, other: [2]string{githubpolicy.PermIssuesRead, "acme/widgets"},
			request: 3, shown: "Readable issue", read: items},
		{name: "linked pull requests", root: [2]string{githubpolicy.PermProjectsRead, "acme/1"}, other: [2]string{githubpolicy.PermPullRequestsRead, "other/repo"},
			also: [2]string{githubpolicy.PermIssuesRead, "acme/widgets"}, request: 3, shown: "other/repo/pull/5", read: items},
		{name: "project item edit", root: [2]string{githubpolicy.PermProjectsWrite, "acme/1"}, other: [2]string{githubpolicy.PermIssuesRead, "acme/widgets"},
			last: "github:issues:read acme/widgets", shown: "Readable issue",
			read: func(ctx context.Context, s *Service, id credservice.Identity) (any, error) {
				return s.ProjectItemEdit(ctx, id, api.ProjectItemEditInput{ProjectID: "PVT_1", ItemID: "PVTI_1", FieldID: "F_1", Text: new("x")})
			}},
		{name: "issue view links", root: [2]string{githubpolicy.PermIssuesRead, "acme/widgets"}, other: [2]string{githubpolicy.PermIssuesRead, "acme/docs"},
			request: 2, shown: "acme/docs",
			read: func(ctx context.Context, s *Service, id credservice.Identity) (any, error) {
				return s.IssueView(ctx, view(id))
			}},
		{name: "pull request view projects", root: [2]string{githubpolicy.PermPullRequestsRead, "acme/widgets"}, other: [2]string{githubpolicy.PermProjectsRead, "acme/1"},
			request: 3, shown: "Roadmap 1",
			read: func(ctx context.Context, s *Service, id credservice.Identity) (any, error) {
				return s.PRView(ctx, view(id))
			}},
		{name: "pull request view head", root: [2]string{githubpolicy.PermPullRequestsRead, "acme/widgets"}, other: [2]string{githubpolicy.PermContentsRead, "hidden/fork"},
			request: 3, shown: "hidden/fork",
			read: func(ctx context.Context, s *Service, id credservice.Identity) (any, error) {
				return s.PRView(ctx, view(id))
			}},
		{name: "run list of a fork", root: [2]string{githubpolicy.PermActionsRead, "acme/widgets"}, other: [2]string{githubpolicy.PermContentsRead, "hidden/fork"},
			request: 2, shown: "feature",
			read: func(ctx context.Context, s *Service, id credservice.Identity) (any, error) {
				return s.CIRuns(ctx, CIRunsInput{Identity: id, Repo: "acme/widgets"})
			}},
		{name: "run pull request", root: [2]string{githubpolicy.PermActionsRead, "acme/widgets"}, other: [2]string{githubpolicy.PermPullRequestsRead, "acme/widgets"},
			request: 4, shown: `"pull_request":12`,
			read: func(ctx context.Context, s *Service, id credservice.Identity) (any, error) {
				return s.CIRunView(ctx, id, api.CIRunViewInput{Repo: "acme/widgets", RunID: 43, IncludeDetails: true})
			}},
		{name: "issue list projects", root: [2]string{githubpolicy.PermIssuesRead, "acme/widgets"}, other: [2]string{githubpolicy.PermProjectsRead, "acme/1"},
			also: [2]string{githubpolicy.PermProjectsRead, "acme/2"}, last: "github:projects:read acme/2", shown: "Roadmap 1",
			read: func(ctx context.Context, s *Service, id credservice.Identity) (any, error) {
				return s.IssueList(ctx, id, api.IssueListInput{Repo: "acme/widgets", Fields: []string{"number", "projectItems"}})
			}},
		{name: "pull request list projects", root: [2]string{githubpolicy.PermPullRequestsRead, "acme/widgets"}, other: [2]string{githubpolicy.PermProjectsRead, "acme/1"},
			also: [2]string{githubpolicy.PermProjectsRead, "acme/2"}, last: "github:projects:read acme/2", shown: "Roadmap 1",
			read: func(ctx context.Context, s *Service, id credservice.Identity) (any, error) {
				return s.PRList(ctx, id, api.PRListInput{Repo: "acme/widgets", Fields: []string{"number", "projectItems"}})
			}},
	} {
		for _, access := range []string{"grant", "standing"} {
			for _, end := range []bool{false, true} {
				name := tc.name + "/" + access + "/goes on"
				if end {
					name = tc.name + "/" + access + "/ends"
				}
				t.Run(name, func(t *testing.T) {
					other := tc.other[0] + " " + tc.other[1]
					standing := ""
					if access == "standing" {
						standing = other
					}
					mgr := redactionManager(t, standing)
					id := grantLive(t, mgr, credservice.Identity{}, tc.root).identity
					if standing == "" {
						grantLive(t, mgr, id, tc.other)
					}
					if tc.also[0] != "" {
						grantLive(t, mgr, id, tc.also)
					}
					var held *credservice.AuthorizationResult
					ended := false
					revoke := func() {
						if held == nil {
							t.Fatalf("%s not authorized yet", other)
						}
						ended = true
						if !end {
							return
						}
						// A reload that removes a standing rule ends its record the same way.
						if err := mgr.RevokeGrant(context.Background(), held.SessionID, held.GrantID, liveApprover, nil); err != nil {
							t.Error(err)
						}
					}
					requests := 0
					svc := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						var body []byte
						if r.Body != nil {
							body, _ = io.ReadAll(r.Body)
						}
						if requests++; requests == tc.request {
							revoke()
						}
						return redactionGitHub(t, r, body), nil
					})}))
					svc.auth = &hookedAuth{Authorizer: mgr, after: func(pair string, auth *credservice.AuthorizationResult) {
						if pair == other {
							held = auth
						}
						if pair == tc.last {
							revoke()
						}
					}}
					out, err := tc.read(t.Context(), svc, id)
					if !ended {
						t.Fatalf("access did not end in %d requests: %v", requests, err)
					}
					raw, _ := json.Marshal(out)
					if end {
						if !errors.Is(err, credservice.ErrAccessDenied) || strings.Contains(string(raw), tc.shown) {
							t.Fatalf("read = %s, %v; want a refusal", raw, err)
						}
						return
					}
					if err != nil || !strings.Contains(string(raw), tc.shown) {
						t.Fatalf("read = %s, %v; want %q", raw, err, tc.shown)
					}
				})
			}
		}
	}
}
