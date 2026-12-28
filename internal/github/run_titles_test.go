package github

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/ghproxy/wire"
	api "github.com/zksecurity/baxter/internal/github/githubapi"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

// The title of a run is that of the pull request or issue it is for, and a
// custom run-name puts it in the name too.
func TestRunTitlesNeedTheirSource(t *testing.T) {
	const slug, fork, title = "acme/widgets", "hidden/fork", "Secret title"
	pulls, issues := githubpolicy.PermPullRequestsRead, githubpolicy.PermIssuesRead
	for _, tc := range []struct {
		name, event, head string
		granted           []string
		want              bool
	}{
		{"push", "push", slug, nil, true},
		{"dispatch", "workflow_dispatch", slug, nil, true},
		{"pull request", "pull_request", slug, nil, false},
		{"pull request, issues only", "pull_request", slug, []string{issues}, false},
		{"pull request, readable", "pull_request", slug, []string{pulls}, true},
		{"pull request, writable", "pull_request", slug, []string{githubpolicy.PermPullRequestsWrite}, false},
		{"review", "pull_request_review", slug, nil, false},
		{"unknown event", "dynamic", slug, nil, false},
		{"unknown event, pull requests only", "dynamic", slug, []string{pulls}, false},
		{"unknown event, both", "dynamic", slug, []string{pulls, issues}, true},
		{"after another run", "workflow_run", slug, []string{pulls}, false},
		{"discussion", "discussion", slug, []string{pulls, issues}, false},
		{"fork", "pull_request_target", fork, nil, false},
		{"fork, readable pull requests", "pull_request_target", fork, []string{pulls}, true},
		{"fork, other event", "push", fork, nil, false},
		{"fork, other event, readable pull requests", "push", fork, []string{pulls, issues}, false},
		{"issue", "issues", slug, []string{pulls}, false},
		{"issue, readable", "issues", slug, []string{issues}, true},
		{"comment, pull requests only", "issue_comment", slug, []string{pulls}, false},
		{"comment, issues only", "issue_comment", slug, []string{issues}, false},
		{"comment, both", "issue_comment", slug, []string{pulls, issues}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var lookups atomic.Int32
			mgr := newLiveManager(t, credservice.WithGitHubRepoResolver(func(ctx context.Context, repo string) (int64, error) {
				lookups.Add(1)
				return githubrepo.Resolve(ctx, repo)
			}))
			identity := enrollGitHub(t, mgr)
			pairs := [][2]string{{githubpolicy.PermActionsRead, slug}}
			for _, perm := range tc.granted {
				pairs = append(pairs, [2]string{perm, slug})
			}
			grantLive(t, mgr, identity, pairs...)
			run := map[string]any{
				"id": 43, "name": title, "display_title": title, "workflow_id": 45, "run_number": 1, "run_attempt": 1,
				"event": tc.event, "status": "completed", "head_branch": "main", "head_sha": strings.Repeat("a", 40),
				"html_url": "https://github.com/acme/widgets/actions/runs/43", "created_at": fixtureDate, "updated_at": fixtureDate,
				"repository":      map[string]any{"id": githubrepo.ID(slug), "full_name": slug},
				"head_repository": map[string]any{"id": githubrepo.ID(tc.head), "full_name": tc.head},
			}
			svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/actions/runs"):
					return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 1, "workflow_runs": []any{run}}), nil
				case strings.HasSuffix(r.URL.Path, "/actions/runs/43"):
					return jsonResponse(r, http.StatusOK, run), nil
				case strings.HasSuffix(r.URL.Path, "/actions/workflows"):
					// The workflow was deleted, so its name is taken from the run.
					return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 0, "workflows": []any{}}), nil
				}
				return jsonResponse(r, http.StatusNotFound, map[string]any{}), nil
			})}))
			t.Cleanup(svc.CloseIdleConnections)

			check := func(call, body string) {
				t.Helper()
				if !strings.Contains(body, `"event":"`+tc.event+`"`) || strings.Contains(body, `"display_title":"`+title+`"`) != tc.want || !tc.want && strings.Contains(body, title) {
					t.Errorf("%s: title shown must be %t: %s", call, tc.want, body)
				}
				if n := lookups.Swap(0); n != 1 {
					t.Errorf("%s looked up %d repositories, want 1", call, n)
				}
			}
			encode := func(v any, err error) string {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
				data, _ := json.Marshal(v)
				return string(data)
			}
			lookups.Store(0)
			check("ci-runs", encode(svc.CIRuns(t.Context(), CIRunsInput{Identity: identity, Repo: slug})))
			if tc.head == slug { // ci-run-view refuses the run of a fork
				check("ci-run-view", encode(svc.CIRunView(t.Context(), identity, api.CIRunViewInput{Repo: slug, RunID: 43, MetadataOnly: true})))
			}
			for _, target := range []string{"/actions/runs?per_page=30", "/actions/runs/43"} {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, nil)
				req.Header.Set(wire.HostHeader, wire.APIHost)
				req.Header.Set(wire.MethodHeader, http.MethodGet)
				req.Header.Set(wire.TargetHeader, "/repos/"+slug+target)
				req.Header.Set(wire.ModeHeader, wire.ScopedReads)
				reply := httptest.NewRecorder()
				svc.serveProxy(reply, req, identity)
				check(target, reply.Body.String())
			}
		})
	}
}
