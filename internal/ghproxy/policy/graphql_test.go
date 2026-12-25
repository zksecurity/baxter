package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/github/githubpolicy"
)

func TestGraphQLReadRegistration(t *testing.T) {
	for _, tc := range []struct {
		name, selection string
		operation       Operation
		perm            string
		related         []RelatedScope
		wantErr         error
	}{
		{"issue union", `hasIssuesEnabled issue:issueOrPullRequest(number:7){__typename ...on Issue{number state author{login ...on User{name}}} ...on PullRequest{number state}}`, IssueView, githubpolicy.PermIssuesRead, nil, nil},
		{"issue dependencies", `issue(number:7){title parent{number repository{id}} projectItems(first:10){nodes{project{id title}}}}`, IssueView, githubpolicy.PermIssuesRead, []RelatedScope{LinkedIssues, Projects}, nil},
		{"PR dependencies", `pullRequest(number:42){title fork:headRepository{id name} commits(last:1){nodes{commit{statusCheckRollup{contexts(first:10){pageInfo{endCursor}}}}}}}`, PullRequestView, githubpolicy.PermPullRequestsRead, []RelatedScope{HeadRepository, StatusChecks}, nil},
		{"PR linked issues", `pullRequest(number:42){closingIssuesReferences(first:100){nodes{number}}}`, PullRequestView, githubpolicy.PermPullRequestsRead, []RelatedScope{LinkedIssues}, nil},
		{"issue closing PRs", `issue(number:7){closedByPullRequestsReferences(first:100){nodes{number repository{name}}}}`, IssueView, githubpolicy.PermIssuesRead, []RelatedScope{LinkedPullRequests}, nil},
		{"issue list", `hasIssuesEnabled issues(first:10,after:"cursor"){nodes{number title} pageInfo{hasNextPage endCursor}}`, IssueList, githubpolicy.PermIssuesRead, nil, nil},
		{"PR list", `pullRequests(first:10,baseRefName:"main"){nodes{number title} pageInfo{hasNextPage endCursor}}`, PullRequestList, githubpolicy.PermPullRequestsRead, nil, nil},
		{"repo dependencies", `name parent{id name owner{login}}`, RepositoryView, githubpolicy.PermContentsRead, []RelatedScope{ForkParent}, nil},
		{"draft release lookup", `release(tagName:"v1"){databaseId isDraft}`, ReleaseView, githubpolicy.PermContentsRead, nil, nil},
		{"PR assignees as actors", `pullRequest(number:42){assignedActors(first:10){nodes{...on User{id login name __typename} ...on Bot{id login __typename}} totalCount}}`, PullRequestView, githubpolicy.PermPullRequestsRead, nil, nil},
		{"unregistered release assets", `release(tagName:"v1"){releaseAssets(first:1){nodes{name}}}`, "", "", nil, ErrUnmapped},
		{"PR without limit", `pullRequests{nodes{number}}`, "", "", nil, ErrInvalid},
		{"PR beyond limit", `pullRequests(first:101){nodes{number}}`, "", "", nil, ErrInvalid},
		{"mixed permissions", `issue(number:7){number} pullRequest(number:42){number}`, "", "", nil, ErrUnmapped},
		{"unmapped selection under alias", `pullRequest(number:42){title fake:timelineItems(first:1){totalCount}}`, "", "", nil, ErrUnmapped},
		{"unmapped selection under fragment", `pullRequest(number:42){...on PullRequest{timelineItems(first:1){totalCount}}}`, "", "", nil, ErrUnmapped},
		{"other repository join", `pullRequest(number:42){headRepository{issues(first:1){nodes{title}}}}`, "", "", nil, ErrUnmapped},
		{"invalid field", `pullRequest(number:42){outOfSchema}`, "", "", nil, ErrInvalid},
		{"non-native union shape", `issue:issueOrPullRequest(number:7){__typename ...on PullRequest{number}}`, "", "", nil, ErrUnmapped},
		{"reserved alias", `pullRequest(number:42){gwProxyTeamName:title}`, "", "", nil, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := PlanGraphQL(Request{Query: `query Native { repository(owner:"Acme", name:"Widgets"){` + tc.selection + `} }`})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v, want %v", err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if plan.Operation != tc.operation || plan.Grant.Permission != tc.perm || plan.Grant.Target.Owner != "acme" || plan.Grant.Target.Repo != "widgets" || !slices.Equal(plan.Related, tc.related) {
				t.Fatalf("unexpected registration: %+v", plan.Read)
			}
			if !strings.Contains(plan.Request.Query, "followRenames: false") {
				t.Fatal("the rewritten query may follow a repository rename")
			}
			if tc.name == "issue union" && strings.Contains(plan.Request.Query, "PullRequest") {
				t.Fatal("Issues read selected a pull request")
			}
		})
	}
}

// The cases include commits reached through a merge or a review. Those show
// only their SHA.
func TestGraphQLNamesRefusedField(t *testing.T) {
	for _, tc := range []struct{ selection, field string }{
		{`pullRequest(number:42){title secret:timelineItems(first:1){totalCount}}`, "PullRequest.timelineItems"},
		{`pullRequest(number:42){author{avatarUrl}}`, "Actor.avatarUrl"},
		{`pullRequest(number:42){commits(first:1){nodes{commit{history(first:1){totalCount}}}}}`, "Commit.history"},
		{`pullRequest(number:42){commits(first:1){nodes{commit{authors(first:1){nodes{date}}}}}}`, "GitActor.date"},
		{`pullRequest(number:42){files(first:1){nodes{viewerViewedState}}}`, "PullRequestChangedFile.viewerViewedState"},
		{`pullRequest(number:42){mergeCommit{oid messageBody}}`, "Commit.messageBody"},
		{`pullRequest(number:42){potentialMergeCommit{...on Commit{authors(first:1){nodes{email}}}}}`, "Commit.authors"},
		{`pullRequest(number:42){reviews(first:1){nodes{commit{messageHeadline}}}}`, "Commit.messageHeadline"},
		{`pullRequest(number:42){latestReviews(first:1){nodes{commit{messageHeadline}}}}`, "Commit.messageHeadline"},
		{`pullRequest(number:42){closingIssuesReferences(first:100){nodes{repository{issues(first:1){totalCount}}}}}`, "Repository.issues"},
		{`issue(number:7){closedByPullRequestsReferences(first:100){nodes{timelineItems(first:1){totalCount}}}}`, "PullRequest.timelineItems"},
		{`issue(number:7){closedByPullRequestsReferences(first:100){nodes{repository{description}}}}`, "Repository.description"},
		{`pullRequest(number:42){repository{defaultBranchRef{name}}}`, "Repository.defaultBranchRef"},
		{`pullRequest(number:42){headRepositoryOwner{...on User{databaseId}}}`, "User.databaseId"},
		{`pullRequest(number:42){headRepositoryOwner{repositories(first:1){totalCount}}}`, "RepositoryOwner.repositories"},
		{`issue(number:7){closedByPullRequestsReferences(first:100){nodes{mergeCommit{messageBody}}}}`, "Commit.messageBody"},
	} {
		_, err := PlanGraphQL(Request{Query: `{repository(owner:"Acme",name:"Widgets"){` + tc.selection + `}}`})
		var unmapped *UnmappedFieldError
		if !errors.Is(err, ErrUnmapped) || !errors.As(err, &unmapped) || unmapped.Type+"."+unmapped.Field != tc.field {
			t.Errorf("%s: got %v, want %s", tc.selection, err, tc.field)
		}
	}
}

func TestGraphQLRejectsOtherRootsAndInvalidVariables(t *testing.T) {
	for _, request := range []Request{
		{Query: `mutation { addComment(input:{subjectId:"x",body:"y"}){clientMutationId} }`},
		{Query: `query { node(id:"OtherRepo"){id} }`},
		{Query: `query { repository(owner:"Acme",name:"Widgets"){id} other:repository(owner:"Acme",name:"Other"){id} }`},
		{Query: `query { repository(owner:"Acme",name:"Widgets",followRenames:true){id} }`},
		{Query: `query Repo { repository(owner:"Acme",name:"Widgets"){id} }`, OperationName: "Different"},
		{Query: `query List($limit:Int!){repository(owner:"Acme",name:"Widgets"){issues(first:$limit){totalCount}}}`, Variables: map[string]any{"limit": json.Number("1.5")}},
	} {
		if plan, err := PlanGraphQL(request); err == nil {
			t.Errorf("unexpectedly registered %s as %+v", request.Query, plan.Read)
		}
	}
}

func TestGraphQLRepositoryNetwork(t *testing.T) {
	// The documents of gh 2.46 and gh 2.107.
	query := func(id string, remotes int) string {
		var repos strings.Builder
		for i := range remotes {
			fmt.Fprintf(&repos, "repo_%03d: repository(owner: \"Acme\", name: \"widgets%d\") {\n...repo\nparent {\n...repo\n}\n}\n", i, i)
		}
		return "fragment repo on Repository {\nid\n" + id + "name\nowner { login }\nviewerPermission\ndefaultBranchRef {\nname\n}\nisPrivate\n}\nquery RepositoryNetwork {\nviewer { login }\n" + repos.String() + "}"
	}
	for _, id := range []string{"", "databaseId\n"} {
		for _, remotes := range []int{1, 3} {
			if _, err := PlanGraphQL(Request{Query: query(id, remotes)}); !errors.Is(err, ErrRepositoryNetwork) || errors.Is(err, ErrUnmapped) {
				t.Errorf("%d remotes: got %v", remotes, err)
			}
		}
	}
	native := query("", 2)
	for _, other := range []string{
		query("", 0),
		strings.Replace(native, "viewer { login }", "viewer { login email }", 1),
		strings.Replace(native, "viewer { login }", "", 1),
		strings.Replace(native, "isPrivate", "isPrivate url", 1),
		strings.Replace(native, "\n}\n}", "\n}\n}\nnode(id: \"R1\") { id }", 1),
		strings.Replace(native, "\n}\n}\nrepo_001", "\n}\nurl\n}\nrepo_001", 1),
	} {
		if _, err := PlanGraphQL(Request{Query: other}); !errors.Is(err, ErrUnmapped) {
			t.Errorf("%s: got %v", other, err)
		}
	}
}

func TestReviewerNormalization(t *testing.T) {
	const reviewers = `requestedReviewer{__typename ...on User{login name} ...on Team{name slug}}`
	selection := `repository(owner:"Acme",name:"Widgets"){pullRequest(number:42){reviewRequests(first:5){nodes{` + reviewers + `}}}}`
	plan, err := PlanGraphQL(Request{Query: `{` + selection + `}`})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.Request.Query, teamNameAlias+": name") {
		t.Fatal("missing compatibility alias")
	}
	const response = `{"data":{"repository":{"pullRequest":{"reviewRequests":{"nodes":[{"requestedReviewer":{"__typename":"User","name":null}},{"requestedReviewer":{"__typename":"Team","gwProxyTeamName":"Maintainers"}}]}}}},"errors":[{"message":"fixture","path":["repository","pullRequest","reviewRequests","nodes",1,"requestedReviewer","gwProxyTeamName"]}]}`
	body, err := plan.RestoreResponse([]byte(response))
	if err != nil || strings.Contains(string(body), teamNameAlias) || !strings.Contains(string(body), `"name":"Maintainers"`) || !strings.Contains(string(body), `"name":null`) || !strings.Contains(string(body), `"requestedReviewer","name"]`) {
		t.Fatalf("wrong restored payload %s: %v", body, err)
	}
	if _, err := plan.RestoreResponse([]byte(strings.Replace(response, `"__typename":"Team"`, `"__typename":"User"`, 1))); err == nil {
		t.Fatal("rewrote a non-Team field")
	}
	// The same conflict outside the registered response path remains invalid.
	if _, err := PlanGraphQL(Request{Query: `{` + strings.Replace(selection, `reviewRequests(first`, `another:reviewRequests(first`, 1) + `}`}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unexpected validation result for unrelated alias: %v", err)
	}
}

func TestRESTReadRegistration(t *testing.T) {
	for _, path := range []string{"/repos/Acme/Widgets", "/repos/Acme/Widgets/readme"} {
		plan, err := PlanREST(http.MethodGet, path, "")
		if err != nil || plan.Grant.Permission != githubpolicy.PermContentsRead || plan.Grant.Target.Owner != "acme" || plan.Grant.Target.Repo != "widgets" {
			t.Fatalf("wrong REST registration %+v: %v", plan, err)
		}
	}
	for _, request := range []struct{ method, path, query string }{
		{http.MethodPost, "/repos/Acme/Widgets/readme", ""},
		{http.MethodGet, "/repos/Acme/Widgets", "ref=main"},
		{http.MethodGet, "/repos/Acme/Widgets/readme", "ref=bad..branch"},
		{http.MethodGet, "/repos/Acme/Widgets/readme", "ref=main&ref=other"},
		{http.MethodGet, "/repos/Acme/Widgets/readme/extra", ""},
		{http.MethodGet, "/repos/Acme%2fother/Widgets/readme", ""},
	} {
		if _, err := PlanREST(request.method, request.path, request.query); err == nil {
			t.Errorf("unexpected REST registration %+v", request)
		}
	}
}

func TestRESTReleaseTagPath(t *testing.T) {
	const root = "/repos/Acme/Widgets"
	for _, tt := range []struct{ escaped, tag string }{
		{"/releases/tags/v1", "v1"},
		{"/releases/tags/v1.2.3+build.4", "v1.2.3+build.4"},
		{"/releases/tags/sdk%2Fv1.2.3", "sdk/v1.2.3"},
		{"/releases/tags/sdk%2Fpr%C3%A9%25", "sdk/pré%"},
		// Raw slashes, as gh 2.46 sends them. The tag may look like a route.
		{"/releases/tags/sdk/v1.2.3", "sdk/v1.2.3"},
		{"/releases/tags/a/b/c", "a/b/c"},
		{"/releases/tags/sdk/pr%C3%A9", "sdk/pré"},
		{"/releases/tags/latest/x", "latest/x"},
		{"/releases/tags/tags/v1", "tags/v1"},
		{"/releases/tags/v1/assets", "v1/assets"},
		// One character that needs an escape makes net/http escape others too.
		{"/releases/tags/sdk/v1,2;(3)", "sdk/v1,2;(3)"},
		{"/releases/tags/sdk%2Fv1%2C2%3B%283%29", "sdk/v1,2;(3)"},
		{"/releases/tags/sdk/%C3%A9,2;%283%29", "sdk/é,2;(3)"},
		{"/releases/tags/sdk%2F%C3%A9%2C2%3B%283%29", "sdk/é,2;(3)"},
	} {
		plan, err := PlanREST(http.MethodGet, root+tt.escaped, "")
		if err != nil || plan.Operation != ReleaseView || plan.Grant.Permission != githubpolicy.PermContentsRead ||
			plan.Grant.Target.String() != "acme/widgets" || !slices.Equal(plan.Suffix, []string{"releases", "tags", tt.tag}) {
			t.Errorf("%s registered as %+v: %v", tt.escaped, plan, err)
		}
	}
	for _, path := range []string{
		root + "/releases/tags/sdk%2F..%2Fv1.2.3",
		root + "/releases/tags/sdk%2F%252e%252e%2Fv1.2.3",
		root + "/releases/tags/sdk%252Fv1.2.3",
		root + "/releases/tags/sdk%2fv1.2.3",
		root + "/releases/tags",
		root + "/releases/tags/",
		root + "/releases/tags//v1.2.3",
		root + "/releases/tags/sdk/",
		root + "/releases/tags/sdk//v1.2.3",
		root + "/releases/tags/sdk/v1.2.3/",
		root + "/releases/tags/./v1.2.3",
		root + "/releases/tags/sdk/./v1.2.3",
		root + "/releases/tags/sdk/../v1.2.3",
		root + "/releases/tags/../latest",
		root + "/releases/tags/sdk/..",
		root + "/releases/tags/sdk/%2E%2E/v1.2.3",
		root + "/releases/tags/sdk/%252e%252e/v1.2.3",
		root + "/releases/tags/sdk/v1%252F2",
		root + "/releases/tags/sdk/v1%2f2",
		root + "/releases/tags/sdk/v1%2F2",
		root + "/releases/tags/sdk%2Fv1/2",
		root + "/releases/tags/sdk/%761.2.3",
		root + "/releases/tags/sdk/v1%00",
		root + "/releases/tags/sdk/v1%FF",
		root + "/releases/tags/sdk/v1%",
		root + "/releases/tags/sdk/" + strings.Repeat("a", 253),
		// Neither form: only some of the characters are escaped.
		root + "/releases/tags/v1%2C2,3",
		root + "/releases/tags/v1%2C2(3)",
		root + "/releases/tags/v1,2%283%29",
		root + "/releases/tags/sdk/v1%2C2",
		root + "/releases/tags/sdk%2Fv1,2",
		root + "/releases/tags/v1%2c2",
		root + "/releases/tags/%C3%A9(1)",
		root + "/releases/tags/é",
		// gh 2.46 sends these for a tag typed with an escape in it.
		root + "/releases/tags/v%31",
		root + "/releases/tags/sdk/v1%252",
		root + "/releases/tags/sdk/pr%C3%A9%25",
		root + "/releases/tags/v1%252,3",
		root + "/releases/tags%2Fsdk/v1.2.3",
		root + "/releases/Tags/sdk/v1.2.3",
		root + "/releases/latest/x",
		root + "/releases/17/assets",
		root + "/git/ref/tags/sdk/v1.2.3",
		root + "/releases%2Flatest",
		root + "/actions/runs/43%2Fjobs",
		root + "/%72eleases/tags/sdk%2Fv1.2.3",
		"/repos/Acme%2FWidgets/release/releases/tags/sdk%2Fv1.2.3",
	} {
		if _, err := PlanREST(http.MethodGet, path, ""); err == nil {
			t.Errorf("registered ambiguous REST path %q", path)
		}
	}
}

// The paths are what gh 2.46 and gh 2.107 send for "v1" + char + "2".
func TestRESTReleaseTagPunctuation(t *testing.T) {
	const root = "/repos/Acme/Widgets/releases/tags/"
	paths := map[byte][2]string{
		'!': {"v1!2", "v1%212"}, '"': {"v1%222", "v1%222"}, '$': {"v1$2", "v1$2"},
		'&': {"v1&2", "v1&2"}, '\'': {"v1'2", "v1%272"}, '(': {"v1(2", "v1%282"},
		')': {"v1)2", "v1%292"}, '+': {"v1+2", "v1+2"}, ',': {"v1,2", "v1%2C2"},
		'-': {"v1-2", "v1-2"}, '.': {"v1.2", "v1.2"}, '/': {"v1/2", "v1%2F2"},
		';': {"v1;2", "v1%3B2"}, '<': {"v1%3C2", "v1%3C2"}, '=': {"v1=2", "v1=2"},
		'>': {"v1%3E2", "v1%3E2"}, '@': {"v1@2", "v1@2"}, ']': {"v1]2", "v1%5D2"},
		'_': {"v1_2", "v1_2"}, '`': {"v1%602", "v1%602"}, '{': {"v1%7B2", "v1%7B2"},
		'|': {"v1%7C2", "v1%7C2"}, '}': {"v1%7D2", "v1%7D2"},
		// gh 2.46 cuts the tag at # and refuses this one with a percent sign.
		'#': {"", "v1%232"}, '%': {"", "v1%252"},
	}
	for c := byte(' '); c <= '~'; c++ {
		if c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' {
			continue
		}
		tag := "v1" + string(rune(c)) + "2"
		sent, valid := paths[c]
		if !valid {
			// Git allows none of these in a tag.
			if !strings.ContainsRune(" *:?[\\^~", rune(c)) {
				t.Errorf("no expectation for %q", tag)
			}
			sent = [2]string{tag, url.PathEscape(tag)}
		}
		for _, path := range sent {
			if path == "" {
				continue
			}
			plan, err := PlanREST(http.MethodGet, root+path, "")
			if valid && (err != nil || !slices.Equal(plan.Suffix, []string{"releases", "tags", tag})) {
				t.Errorf("%s registered as %q: %v", path, plan.Suffix, err)
			}
			if !valid && err == nil {
				t.Errorf("%s registered as %q", path, plan.Suffix)
			}
		}
	}
	// A character that has to be escaped is not accepted raw.
	for _, c := range "\"#%<>`{|}" {
		if plan, err := PlanREST(http.MethodGet, root+"v1"+string(c)+"2", ""); err == nil {
			t.Errorf("raw %q registered as %q", c, plan.Suffix)
		}
	}
	// A tag with ? arrives as a query.
	for _, query := range []string{"2", "ref=main", "page=2"} {
		if _, err := PlanREST(http.MethodGet, root+"v1", query); err == nil {
			t.Errorf("registered release tag with query %q", query)
		}
	}
}

func TestRESTWorkflowFilename(t *testing.T) {
	const root = "/repos/Acme/Widgets/actions/workflows/"
	for sent, want := range map[string]string{
		"checks.yml": "checks.yml", "CHECKS.YAML": "CHECKS.YAML", "my%20file.yml": "my file.yml",
		"%C3%A6.yml": "æ.yml", "a%23b%3Fc.yml": "a#b?c.yml", "100%25.yml": "100%.yml", "..yml": "..yml",
		strings.Repeat("a", 251) + ".yml": strings.Repeat("a", 251) + ".yml",
	} {
		plan, err := PlanREST(http.MethodGet, root+sent, "")
		if err != nil || plan.Operation != WorkflowView || plan.ID != 0 || !slices.Equal(plan.Suffix, []string{"actions", "workflows", want}) {
			t.Errorf("%s registered as %+v: %v", sent, plan, err)
		}
	}
	for _, sent := range []string{
		"a%2Fb.yml", "..%2Fb.yml", "a%5Cb.yml", // more than one component
		"a%252Fb.yml", "a%2520b.yml", // changes on a second decode
		"a%0Ab.yml", "a%00.yml", "a%7Fb.yml", "%C2%85.yml", "%FF.yml", // control characters and invalid UTF-8
		"%61.yml", "my%20file%2eyml", "%c3%a6.yml", "a b.yml", "a!b.yml", "a%.yml", // not the escaped form
		"checks.txt", "checks.yml%20", "yml", ".", "..", "", strings.Repeat("a", 252) + ".yml",
	} {
		if plan, err := PlanREST(http.MethodGet, root+sent, ""); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q registered as %q: %v", sent, plan.Suffix, err)
		}
	}
	// A raw slash makes it another route.
	if plan, err := PlanREST(http.MethodGet, root+"a/b.yml", ""); !errors.Is(err, ErrUnmapped) {
		t.Errorf("registered as %q: %v", plan.Suffix, err)
	}
}

func TestRESTActionReadRegistration(t *testing.T) {
	const root = "/repos/Acme/Widgets"
	for _, tt := range []struct {
		path, query string
		op          Operation
		id          int64
	}{
		{"/actions/runs", "exclude_pull_requests=true&per_page=2&status=completed", RunList, 0},
		{"/actions/runs/43", "exclude_pull_requests=true", RunView, 43},
		{"/actions/runs/43/jobs", "per_page=100&page=3", RunJobs, 43},
		{"/actions/jobs/46", "", RunJob, 46},
		{"/check-runs/46/annotations", "per_page=100", RunAnnotations, 46},
		{"/actions/runs/43/artifacts", "per_page=100", RunArtifacts, 43},
		{"/actions/workflows/45", "", WorkflowView, 45},
		{"/actions/workflows", "per_page=100&page=1", WorkflowList, 0},
		{"/actions/workflows/45.yml", "", WorkflowView, 0},
		{"/releases/latest", "", ReleaseView, 0},
		{"/releases/tags/v1", "", ReleaseView, 0},
		{"/releases/17", "", ReleaseView, 17},
	} {
		plan, err := PlanREST(http.MethodGet, root+tt.path, tt.query)
		if err != nil || plan.Operation != tt.op || plan.ID != tt.id {
			t.Fatalf("%s registered as %+v: %v", tt.path, plan, err)
		}
		want := githubpolicy.PermActionsRead
		if tt.op == ReleaseView {
			want = githubpolicy.PermContentsRead
		}
		if plan.Grant.Permission != want {
			t.Errorf("%s requires %q, want %q", tt.path, plan.Grant.Permission, want)
		}
		if tt.op == RunList {
			got, err := plan.NextQuery()
			if err != nil || got != "exclude_pull_requests=true&page=2&per_page=2&status=completed" {
				t.Errorf("next page %q: %v", got, err)
			}
		}
	}
	for _, tt := range []struct {
		path, query string
		want        error
	}{
		{"/actions/runs/43/logs", "", ErrUnmapped},
		{"/actions/runs/43/jobs", "exclude_pull_requests=true", ErrUnmapped},
		{"/actions/runs", "exclude_pull_requests=false", ErrUnmapped},
		{"/actions/runs", "actor=@me", ErrInvalid},
		{"/actions/runs", "page=1&page=2", ErrInvalid},
		{"/actions/runs", "page=11", ErrListTooLong},
		{"/actions/runs/43/jobs", "per_page=100&page=11", ErrListTooLong},
		{"/actions/runs", "per_page=101", ErrInvalid},
		{"/actions/runs", "unknown=value", ErrUnmapped},
		{"/actions/runs", "branch=bad..ref", ErrInvalid},
		{"/actions/runs", "head_sha=f00", ErrInvalid},
		{"/actions/runs/043", "", ErrInvalid},
		{"/releases/assets/17", "", ErrUnmapped},
		{"/releases/tags/v1", "page=2", ErrUnmapped},
	} {
		if _, err := PlanREST(http.MethodGet, root+tt.path, tt.query); !errors.Is(err, tt.want) {
			t.Errorf("%s?%s returned %v, want %v", tt.path, tt.query, err, tt.want)
		}
	}
}
