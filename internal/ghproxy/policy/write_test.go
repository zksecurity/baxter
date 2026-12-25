package policy

import (
	"fmt"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"testing"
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
	const list = `{"data":{"repository":{"pullRequests":{"nodes":[%s]}}}}`
	for _, tc := range []struct{ nodes, want string }{
		{`{"id":"PR_8","number":8},{"id":"MDExOlB1bGw3+/==","number":7}`, "8.PR_8,7.MDExOlB1bGw3+/=="},
		{`{"number":8},{"id":"PR_7"},{"id":"PR_0","number":0}`, ""},
		{`{"id":"PR_8,7.PR_7","number":8},{"id":"PR:8","number":8},{"id":"PR\r\n","number":8}`, ""},
		{"", ""},
	} {
		if got := ListedPullRequests(fmt.Appendf(nil, list, tc.nodes)); got != tc.want {
			t.Errorf("%s: hint %q, want %q", tc.nodes, got, tc.want)
		}
	}
	if got := ListedPullRequests([]byte("[]")); got != "" {
		t.Errorf("hint %q from an invalid response", got)
	}
}
