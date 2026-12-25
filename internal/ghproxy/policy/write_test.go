package policy

import (
	"fmt"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/strictjson"
)

func TestScopedActionPolicy(t *testing.T) {
	const base = "/repos/acme/widgets/actions/"
	const path = base + "workflows/45/dispatches"
	const dispatch = `{"ref":"dev","inputs":{"suite":"smoke"},"return_run_details":true}`
	rules := map[string]githubpolicy.RepoPolicy{"acme/widgets": {Dispatches: []githubpolicy.DispatchRule{{WorkflowID: 45, Ref: "dev", Inputs: map[string]string{"suite": "smoke"}}}}}
	if _, err := PlanAction(path, []byte(dispatch), nil); err == nil {
		t.Fatal("dispatch without operator policy")
	}
	for _, tc := range []struct {
		path, body string
		want       Operation
	}{
		{path, dispatch, WorkflowDispatch},
		{base + "runs/22/rerun", "", RunRerun},
		{base + "runs/22/rerun-failed-jobs", "", RunRerun},
		{base + "runs/22/rerun", `{"enable_debug_logging":true}`, ""},
		{base + "runs/22/cancel", "", ""},
		{base + "runs/022/rerun", "", ""},
		{base + "workflows/46/dispatches", dispatch, ""},
		{base + "workflows/checks.yml/dispatches", dispatch, ""},
		{base + "workflows/45.yml/dispatches", dispatch, ""},
		{"/repos/other/widgets/actions/workflows/45/dispatches", dispatch, ""},
		{path, `{"ref":"dev","ref":"dev","inputs":{"suite":"smoke"}}`, ""},
		{path, `{"ref":"dev","inputs":{"suite":"smoke"},"extra":false}`, ""},
		{path, `{"ref":"dev","inputs":{}}`, ""},
	} {
		p, err := PlanAction(tc.path, []byte(tc.body), rules)
		if tc.want == "" {
			if err == nil {
				t.Errorf("accepted %s %s", tc.path, tc.body)
			}
			continue
		}
		if err != nil || p.Operation != tc.want || p.Grant.Permission != githubpolicy.PermActionsWrite || p.Grant.Target.String() != "acme/widgets" {
			t.Errorf("%s: %v %v", tc.path, p, err)
		}
	}
}

// gh 2.46 does not ask for run details, and Baxter must not add the field.
func TestDispatchKeepsReturnDetails(t *testing.T) {
	rules := map[string]githubpolicy.RepoPolicy{"acme/widgets": {Dispatches: []githubpolicy.DispatchRule{{WorkflowID: 45, Ref: "dev", Inputs: map[string]string{"suite": "smoke"}}}}}
	for _, body := range []string{
		`{"ref":"dev","inputs":{"suite":"smoke"}}`,
		`{"ref":"dev","inputs":{"suite":"smoke"},"return_run_details":true}`,
	} {
		p, err := PlanAction("/repos/acme/widgets/actions/workflows/45/dispatches", []byte(body), rules)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := strictjson.Marshal(p.Dispatch); err != nil || string(got) != body {
			t.Errorf("sent %s, %v, want %s", got, err, body)
		}
	}
}

func TestScopedMutationRouting(t *testing.T) {
	for _, tc := range []struct{ query, hint, perm string }{
		{createIssue, "acme/widgets:repo.view:", githubpolicy.PermIssuesWrite},
		{createPR, "acme/widgets:pr.list:", githubpolicy.PermPullRequestsWrite},
		{addComment, "acme/widgets:issue.view:7", githubpolicy.PermIssuesWrite},
		{addComment, "acme/widgets:pr.view:7", githubpolicy.PermPullRequestsWrite},
		{updatePR, "acme/widgets:pr.view:7", githubpolicy.PermPullRequestsWrite},
		{updatePR, "acme/widgets:issue.view:7", ""},
		{updatePR, "acme/widgets:pr.list:", ""},
		{updatePR, "acme/widgets:pr.list:8.PR_8,7.PR_7", githubpolicy.PermPullRequestsWrite},
		{addComment, "acme/widgets:pr.list:8.PR_8,7.PR_7", githubpolicy.PermPullRequestsWrite},
		{addComment, "acme/widgets:pr.list:8.PR_8", ""},
		{addComment, "acme/widgets:pr.list:07.PR_7", ""},
		{addComment, "acme/widgets:pr.list:7", ""},
		{addComment, "acme/widgets:issue.list:7.PR_7", ""},
		{"mutation PullRequestUpdate($input:UpdatePullRequestInput!){updatePullRequest(input:$input){pullRequest{body}}}", "acme/widgets:pr.view:7", ""},
		{addComment, "acme/widgets:repo.view:7", ""},
		{addComment, "acme/widgets:pr.view:-1", ""},
		{createPR, "", ""},
		{createIssue + " " + createPR, "acme/widgets:repo.view:", ""},
		{"mutation IssueCreate($input:CreateIssueInput!){createIssue(input:$input){issue{id url body}}}", "acme/widgets:repo.view:", ""},
		{"mutation IssueCreate($input:AddCommentInput!){addComment(input:$input){clientMutationId}}", "acme/widgets:issue.view:7", ""},
	} {
		p, err := PlanMutation(Request{Query: tc.query, Variables: map[string]any{"input": map[string]any{"subjectId": "PR_7", "pullRequestId": "PR_7"}}}, tc.hint)
		if tc.perm == "" {
			if err == nil {
				t.Errorf("accepted %s %q", tc.query, tc.hint)
			}
			continue
		}
		if err != nil || p.Grant.Permission != tc.perm || p.Grant.Target.String() != "acme/widgets" {
			t.Errorf("%s: %v %v", tc.hint, p, err)
			continue
		}
		if (tc.query == addComment || tc.query == updatePR) && p.Number != "7" {
			t.Errorf("%s: number %q", tc.hint, p.Number)
		}
	}
}

func TestListedPullRequests(t *testing.T) {
	const query = `{repository(owner:"acme",name:"widgets"){pullRequests(first:30,headRefName:"dev"){nodes{number id}}}}`
	graph := scopedQuery(t, query)
	const list = `{"data":{"repository":{"pullRequests":{"nodes":[%s]}}}}`
	for _, tc := range []struct{ nodes, want string }{
		{`{"id":"PR_8","number":8},{"id":"MDExOlB1bGw3+/==","number":7}`, "8.PR_8,7.MDExOlB1bGw3+/=="},
		{`{"number":8},{"id":"PR_7"},{"id":"PR_0","number":0}`, ""},
		{`{"id":"PR_8,7.PR_7","number":8},{"id":"PR:8","number":8},{"id":"PR\r\n","number":8}`, ""},
		{"", ""},
	} {
		if got := graph.ListedPullRequests(fmt.Appendf(nil, list, tc.nodes)); got != tc.want {
			t.Errorf("%s: hint %q, want %q", tc.nodes, got, tc.want)
		}
	}
	if got := graph.ListedPullRequests([]byte("[]")); got != "" {
		t.Errorf("hint %q from an invalid response", got)
	}
}

// The hint reads response keys. An alias must not put another field there.
func TestListedPullRequestsAliases(t *testing.T) {
	const response = `{"data":{"repository":{"pullRequests":{"nodes":[{"id":"PR_7","number":7,"ID":"title","Number":9}]}}}}`
	for _, tc := range []struct{ list, want string }{
		{`pullRequests(first:1){nodes{number id}}`, "7.PR_7"},
		{`pullRequests(first:1){totalCount nodes{...pr}}`, "7.PR_7"},
		{`pullRequests(first:1){nodes{number id ID:title Number:additions}}`, "7.PR_7"},
		{`pullRequests(first:1){nodes{number id:title}}`, ""},
		{`pullRequests(first:1){nodes{number id:headRefName node:id}}`, ""},
		{`pullRequests(first:1){nodes{number:additions id}}`, ""},
		{`pullRequests(first:1){nodes{...aliased}}`, ""},
		{`pullRequests(first:1){nodes{number}}`, ""},
		{`pullRequests(first:1){totalCount}`, ""},
		{`list:pullRequests(first:1){nodes{number id}}`, ""},
		{`pullRequests(first:1){list:nodes{number id}}`, ""},
	} {
		query := `{repository(owner:"acme",name:"widgets"){` + tc.list + `}}`
		if strings.Contains(tc.list, "...pr") {
			query += `fragment pr on PullRequest{number,id}`
		}
		if strings.Contains(tc.list, "...aliased") {
			query += `fragment aliased on PullRequest{number,id:title}`
		}
		if got := scopedQuery(t, query).ListedPullRequests([]byte(response)); got != tc.want {
			t.Errorf("%s: hint %q, want %q", tc.list, got, tc.want)
		}
	}
}
