package github

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/auditlog"
	api "github.com/zksecurity/baxter/internal/github/githubapi"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

const (
	widgetsSlug = "acme/widgets"
	forkSlug    = "hidden/fork"
)

var forkSHA = strings.Repeat("f", 40)

// forkFixture is a service whose GitHub has runs, a run with a pull request,
// and pull requests of acme/widgets and of a fork. It counts GraphQL requests.
func forkFixture(t *testing.T, granted ...[2]string) (*Service, CIRunsInput, *int) {
	mgr := newLiveManager(t)
	identity := enrollGitHub(t, mgr)
	grantLive(t, mgr, identity, granted...)
	repo := func(slug string) map[string]any {
		return map[string]any{"id": githubrepo.ID(slug), "full_name": slug}
	}
	run := func(id int, head string) map[string]any {
		return map[string]any{
			"id": id, "name": "CI", "workflow_id": 45, "run_number": id, "run_attempt": 1, "event": "push", "status": "completed",
			"head_branch": "secret-branch", "head_sha": forkSHA, "head_commit": map[string]any{"message": "Secret commit"},
			"html_url": "https://github.com/acme/widgets/actions/runs/" + strconv.Itoa(id), "created_at": fixtureDate, "updated_at": fixtureDate,
			"repository": repo(widgetsSlug), "head_repository": repo(head),
			"pull_requests": []any{map[string]any{"number": 12, "head": map[string]any{"ref": "secret-branch", "repo": repo(widgetsSlug)},
				"base": map[string]any{"ref": "main", "repo": repo(widgetsSlug)}}},
		}
	}
	runs := []any{run(43, widgetsSlug)}
	for id := 100; id < 111; id++ {
		runs = append([]any{run(id, forkSlug)}, runs...)
	}
	graphs := new(int)
	svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		path := r.URL.Path
		switch {
		case strings.HasSuffix(path, "/actions/runs"):
			q := r.URL.Query()
			size, _ := strconv.Atoi(q.Get("per_page"))
			page, _ := strconv.Atoi(q.Get("page"))
			start := min((page-1)*size, len(runs))
			end := min(start+size, len(runs))
			resp := jsonResponse(r, http.StatusOK, map[string]any{"total_count": len(runs), "workflow_runs": runs[start:end]})
			if end < len(runs) {
				resp.Header.Set("Link", `<https://irrelevant.example>; rel="next"`)
			}
			return resp, nil
		case strings.HasSuffix(path, "/actions/runs/43"):
			return jsonResponse(r, http.StatusOK, run(43, widgetsSlug)), nil
		case strings.HasSuffix(path, "/actions/workflows"):
			return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 1, "workflows": []any{map[string]any{"id": 45, "name": "CI"}}}), nil
		case strings.HasSuffix(path, "/actions/workflows/45"):
			return jsonResponse(r, http.StatusOK, map[string]any{"id": 45, "name": "CI"}), nil
		case strings.HasSuffix(path, "/jobs"):
			return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 0, "jobs": []any{}}), nil
		case strings.HasSuffix(path, "/artifacts"):
			return jsonResponse(r, http.StatusOK, map[string]any{"artifacts": []any{}}), nil
		}
		*graphs++
		var req graphTestRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		id := githubrepo.ID(widgetsSlug)
		own := map[string]any{"databaseId": id, "nameWithOwner": widgetsSlug}
		pull := func(number int, head string) map[string]any {
			_, name, _ := strings.Cut(head, "/")
			return map[string]any{"id": "PR_" + strconv.Itoa(number), "number": number, "state": "OPEN", "headRefName": "feature", "baseRefName": "main",
				"isDraft": false, "repository": own, "headRepository": map[string]any{
					"databaseId": strconv.FormatInt(githubrepo.ID(head), 10), "id": "R_" + name, "name": name, "nameWithOwner": head}}
		}
		if strings.Contains(req.Query, "list:") {
			return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"repository": map[string]any{
				"databaseId": id, "nameWithOwner": widgetsSlug, "list": graphPage(2, "", pull(8, widgetsSlug), pull(7, forkSlug))}}}), nil
		}
		resp := graphViewResponse(req, id)
		item := resp["data"].(map[string]any)["repository"].(map[string]any)["item"].(map[string]any)
		item["headRepository"] = pull(7, forkSlug)["headRepository"]
		return jsonResponse(r, http.StatusOK, resp), nil
	})}))
	t.Cleanup(svc.CloseIdleConnections)
	return svc, CIRunsInput{Identity: identity, Repo: widgetsSlug}, graphs
}

// A run of a fork shows its branch and commit only with contents:read on the
// fork. A commit filter would tell the commit, so it leaves such runs out.
func TestRunListOfForks(t *testing.T) {
	actions, contents := [2]string{githubpolicy.PermActionsRead, widgetsSlug}, [2]string{githubpolicy.PermContentsRead, forkSlug}
	for _, tc := range []struct {
		name          string
		granted       [][2]string
		branch, sha   string
		limit         int
		ids           []int64
		total, source int // runs known, and runs that show their source
	}{
		{"hidden", [][2]string{actions}, "", "", 2, []int64{110, 109}, 12, 0},
		{"readable", [][2]string{actions, contents}, "", "", 2, []int64{110, 109}, 12, 2},
		{"own", [][2]string{actions}, "", "", 12, []int64{110, 109, 108, 107, 106, 105, 104, 103, 102, 101, 100, 43}, 12, 1},
		// More hidden runs than pages of this limit must not fail the list.
		{"commit, hidden", [][2]string{actions}, "", forkSHA, 1, []int64{43}, 1, 1},
		{"commit, readable", [][2]string{actions, contents}, "", forkSHA, 1, []int64{110}, 1, 1},
		{"branch", [][2]string{actions}, "secret-branch", "", 1, []int64{43}, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, in, _ := forkFixture(t, tc.granted...)
			in.Branch, in.Commit, in.PerPage = tc.branch, tc.sha, tc.limit
			out, err := svc.CIRuns(t.Context(), in)
			if err != nil {
				t.Fatal(err)
			}
			var ids []int64
			source := 0
			for _, run := range out.Runs {
				ids = append(ids, run.ID)
				if run.HeadBranch == "secret-branch" && run.HeadSHA == forkSHA && run.HeadCommitMessage == "Secret commit" {
					source++
				} else if run.HeadBranch != "" || run.HeadSHA != "" || run.HeadCommitMessage != "" {
					t.Errorf("run shows part of its source: %+v", run)
				}
			}
			if !slices.Equal(ids, tc.ids) || out.TotalCount != tc.total || source != tc.source {
				t.Errorf("runs %v, total %d, %d with source; want %v, %d, %d", ids, out.TotalCount, source, tc.ids, tc.total, tc.source)
			}
		})
	}
}

func TestRunPullRequestNeedsPullRequestsRead(t *testing.T) {
	actions, pulls := [2]string{githubpolicy.PermActionsRead, widgetsSlug}, [2]string{githubpolicy.PermPullRequestsRead, widgetsSlug}
	for _, tc := range []struct {
		name    string
		granted [][2]string
		want    int
	}{
		{"actions only", [][2]string{actions}, 0},
		{"pull requests", [][2]string{actions, pulls}, 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, in, graphs := forkFixture(t, tc.granted...)
			out, err := svc.CIRunView(t.Context(), in.Identity, api.CIRunViewInput{Repo: widgetsSlug, RunID: 43, IncludeDetails: true})
			if err != nil {
				t.Fatal(err)
			}
			if out.Details.PullRequest != tc.want || *graphs != 0 {
				t.Errorf("pull request %d after %d more requests, want %d after none", out.Details.PullRequest, *graphs, tc.want)
			}
		})
	}
}

func TestPullRequestHeadRepositoryNeedsContentsRead(t *testing.T) {
	pulls, contents := [2]string{githubpolicy.PermPullRequestsRead, widgetsSlug}, [2]string{githubpolicy.PermContentsRead, forkSlug}
	for _, tc := range []struct {
		name    string
		granted [][2]string
		want    string
	}{
		{"hidden", [][2]string{pulls}, ""},
		{"readable", [][2]string{pulls, contents}, forkSlug},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, in, _ := forkFixture(t, tc.granted...)
			name := func(repo *api.Repository) string {
				if repo == nil {
					return ""
				}
				return repo.NameWithOwner
			}
			view, err := svc.PRView(t.Context(), IssueViewInput{Identity: in.Identity, Repo: widgetsSlug, Number: 7})
			if err != nil {
				t.Fatal(err)
			}
			if got := name(view.HeadRepository); got != tc.want {
				t.Errorf("pr-view head repository %q, want %q", got, tc.want)
			}
			list, err := svc.PRList(t.Context(), in.Identity, api.PRListInput{Repo: widgetsSlug, Fields: []string{"number", "headRepository"}})
			if err != nil || len(list.PullRequests) != 2 {
				t.Fatalf("pr-list: %+v, %v", list, err)
			}
			if own, fork := name(list.PullRequests[0].HeadRepository), name(list.PullRequests[1].HeadRepository); own != widgetsSlug || fork != tc.want {
				t.Errorf("pr-list head repositories %q and %q, want %q and %q", own, fork, widgetsSlug, tc.want)
			}
		})
	}
}
