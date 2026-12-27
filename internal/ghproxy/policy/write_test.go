package policy

import (
	"errors"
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
		{createIssue, "acme/widgets:github.repo.view:", githubpolicy.PermIssuesWrite},
		{createPR, "acme/widgets:github.pr.list:", githubpolicy.PermPullRequestsWrite},
		{addComment, "acme/widgets:github.issue.view:7", githubpolicy.PermIssuesWrite},
		{addComment, "acme/widgets:github.pr.view:7", githubpolicy.PermPullRequestsWrite},
		{updatePR, "acme/widgets:github.pr.view:7", githubpolicy.PermPullRequestsWrite},
		{updatePR, "acme/widgets:github.issue.view:7", ""},
		{updatePR, "acme/widgets:github.pr.list:", ""},
		{updatePR, "acme/widgets:github.pr.list:8.PR_8,7.PR_7", githubpolicy.PermPullRequestsWrite},
		{addComment, "acme/widgets:github.pr.list:8.PR_8,7.PR_7", githubpolicy.PermPullRequestsWrite},
		{addComment, "acme/widgets:github.pr.list:8.PR_8", ""},
		{addComment, "acme/widgets:github.pr.list:07.PR_7", ""},
		{addComment, "acme/widgets:github.pr.list:7", ""},
		{addComment, "acme/widgets:github.issue.list:7.PR_7", ""},
		{"mutation PullRequestUpdate($input:UpdatePullRequestInput!){updatePullRequest(input:$input){pullRequest{body}}}", "acme/widgets:github.pr.view:7", ""},
		{addComment, "acme/widgets:github.repo.view:7", ""},
		{addComment, "acme/widgets:github.pr.view:-1", ""},
		{createPR, "", ""},
		{createIssue + " " + createPR, "acme/widgets:github.repo.view:", ""},
		{"mutation IssueCreate($input:CreateIssueInput!){createIssue(input:$input){issue{id url body}}}", "acme/widgets:github.repo.view:", ""},
		{"mutation IssueCreate($input:AddCommentInput!){addComment(input:$input){clientMutationId}}", "acme/widgets:github.issue.view:7", ""},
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

// Only ErrUnmapped can lead to a decision about account-wide access.
func TestRefusalKinds(t *testing.T) {
	action := func(path, body string) error {
		_, err := PlanAction("/repos/acme/widgets/"+path, []byte(body), nil)
		return err
	}
	rest := func(path string) error {
		path, query, _ := strings.Cut(path, "?")
		_, err := PlanREST("GET", "/repos/acme/widgets"+path, query)
		return err
	}
	mutation := func(query, hint string, variables map[string]any) error {
		_, err := PlanMutation(Request{Query: query, Variables: variables}, hint)
		return err
	}
	input := map[string]any{"input": map[string]any{"subjectId": "PR_7", "pullRequestId": "PR_7"}}
	const otherDocument = "mutation($input:CreateIssueInput!){createIssue(input:$input){issue{id url body}}}"
	for name, tc := range map[string]struct{ got, want error }{
		"rerun with debug":        {action("actions/runs/43/rerun", `{"enable_debug_logging":true}`), ErrUnmapped},
		"rerun with bad options":  {action("actions/runs/43/rerun", `{`), ErrInvalid},
		"rerun of bad ID":         {action("actions/runs/x/rerun", ""), ErrInvalid},
		"rerun of job":            {action("actions/jobs/46/rerun", ""), ErrUnmapped},
		"cancel":                  {action("actions/runs/43/cancel", ""), ErrUnmapped},
		"dispatch without rule":   {action("actions/workflows/45/dispatches", `{"ref":"dev"}`), ErrDispatchDenied},
		"dispatch without ref":    {action("actions/workflows/45/dispatches", `{}`), ErrInvalid},
		"mutation without hint":   {mutation(addComment, "", input), ErrInvalid},
		"mutation of other item":  {mutation(addComment, "acme/widgets:github.pr.list:8.PR_8", input), ErrInvalid},
		"edit of issue":           {mutation(updatePR, "acme/widgets:github.issue.view:7", input), ErrInvalid},
		"mutation with variables": {mutation(addComment, "acme/widgets:github.pr.view:7", map[string]any{"input": input["input"], "a": 1}), ErrInvalid},
		"other document":          {mutation(otherDocument, "", input), ErrUnmapped},
		"job":                     {rest("/actions/jobs/x"), ErrInvalid},
		"annotations":             {rest("/check-runs/0/annotations"), ErrInvalid},
		"runs of workflow file":   {rest("/actions/workflows/ci.yml/runs"), ErrUnmapped},
		"runs of bad workflow":    {rest("/actions/workflows/ci/runs"), ErrInvalid},
		"release":                 {rest("/releases/x"), ErrInvalid},
		"empty tag":               {rest("/releases/tags/"), ErrInvalid},
		"hidden route":            {rest("/actions/runs/43%2Fjobs"), ErrInvalid},
		"dots":                    {rest("/actions/x/../runs"), ErrInvalid},
		"escaped branch":          {rest("/branches/a%2Fb"), ErrUnmapped},
		"attempt":                 {rest("/actions/runs/43/attempts/1"), ErrUnmapped},
		"bad option":              {rest("/actions/runs?exclude_pull_requests=x"), ErrInvalid},
		"bad and unknown option":  {rest("/actions/runs?a=b&per_page=0"), ErrInvalid},
	} {
		if !errors.Is(tc.got, tc.want) {
			t.Errorf("%s: %v, want %v", name, tc.got, tc.want)
		}
	}
}

// A repository query whose fields are all supported never needs account-wide
// access, whatever its form.
func TestRepositoryQueryFormsAreInvalid(t *testing.T) {
	const args = `repository(owner:"acme",name:"widgets")`
	const directive, fragment = "directives are not supported", "a fragment is not supported at this place"
	const twice = "a response key or fragment is used more than once"
	const native = `{` + args + `{issue:issueOrPullRequest(number:7)%s{__typename%s ...on Issue%s{title} ...on PullRequest%s{title}}}}`
	for query, want := range map[string]string{
		`{repository(owner:"acme",name:"widgets",followRenames:false){name}}`: "followRenames is not supported",
		`{repository(owner:"acme",name:"widgets",followRenames:true){name}}`:  "followRenames is not supported",
		`{repo:` + args + `{name}}`:                                                        "the repository field cannot have an alias",
		`query @include(if:true){` + args + `{name}}`:                                      directive,
		`{` + args + `@include(if:true){name}}`:                                            directive,
		`{` + args + `{name @include(if:true)}}`:                                           directive,
		`{` + args + `{issue(number:7){...on Issue @skip(if:false){title}}}}`:              directive,
		`{` + args + `{issue(number:7){...F @skip(if:false)}}} fragment F on Issue{title}`: directive,
		fmt.Sprintf(native, " @skip(if:false)", "", "", ""):                                directive,
		fmt.Sprintf(native, "", " @skip(if:false)", "", ""):                                directive,
		fmt.Sprintf(native, "", "", " @skip(if:false)", ""):                                directive,
		fmt.Sprintf(native, "", "", "", " @skip(if:false)"):                                directive,
		`{` + args + `{...F}} fragment F on Repository{name}`:                              fragment,
		`{` + args + `{name ...on Repository{id}}}`:                                        fragment,
		`{` + args + `{pullRequest(number:7){closingIssuesReferences(first:100){...F}}}} fragment F on IssueConnection{totalCount}`: fragment,
		`{` + args + `{issue(number:7){author{login} author{login}}}}`:                                                              twice,
		`{` + args + `{issue(number:7){...F ...F}}} fragment F on Issue{title}`:                                                     twice,
	} {
		plan, err := PlanGraphQL(Request{Query: query})
		if err == nil {
			_, err = plan.Scoped()
		}
		if !errors.Is(err, ErrInvalid) || err.Error() != "invalid GitHub request: "+want {
			t.Errorf("%s: %v, want %s", query, err, want)
		}
	}
	// Other data still has no scoped form.
	for _, query := range []string{
		`{` + args + `{discussions(first:1){totalCount}}}`,
		`{` + args + `{issue(number:7){timelineItems(first:1)@include(if:true){totalCount}}}}`,
		`query @include(if:true){viewer{login}}`,
		`{` + args + `{name} viewer{login}}`,
	} {
		if _, err := PlanGraphQL(Request{Query: query}); !errors.Is(err, ErrUnmapped) {
			t.Errorf("%s: %v, want %v", query, err, ErrUnmapped)
		}
	}
}

func TestRepositoryCountsNameField(t *testing.T) {
	for selection, want := range map[string]string{
		"id issues(states:OPEN){totalCount}": "unmapped GitHub operation: Repository.issues",
		"id prs:pullRequests{totalCount}":    "unmapped GitHub operation: Repository.pullRequests",
		"issues(first:0){totalCount}":        "invalid GitHub request",
		"issues{nodes{title}}":               "invalid GitHub request",
	} {
		_, err := PlanGraphQL(Request{Query: `{repository(owner:"acme",name:"widgets"){` + selection + `}}`})
		if err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %s", selection, err, want)
		}
	}
}
