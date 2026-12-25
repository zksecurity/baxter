package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants/grantval"
)

func TestScopedProjectionPinsRootAndFiltersRelatedIssues(t *testing.T) {
	plan := scopedQuery(t, `{repository(owner:"acme",name:"widgets"){issue(number:7){number parent{title repository{nameWithOwner}} subIssues(first:100){totalCount nodes{title repository{nameWithOwner}} pageInfo{hasNextPage endCursor}} subIssuesSummary{total} projectItems(first:1){nodes{project{title}}}}}}`)
	for _, field := range []string{repoIDField + ": fullDatabaseId", itemRepoField + ": repository", "projectItems(first: 1) @skip(if: true)", "subIssuesSummary @skip(if: true)"} {
		if !strings.Contains(plan.Request.Query, field) {
			t.Errorf("missing evidence or suppression %q in %s", field, plan.Request.Query)
		}
	}
	const raw = `{"data":{"repository":{"gwProxyRepositoryID":"123","gwProxyRepositoryName":"Acme/Widgets","issue":{"number":7,"gwProxyItemRepository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets"},"parent":{"title":"private parent","gwProxyItemRepository":{"gwProxyRepositoryID":"456","gwProxyRepositoryName":"other/private"}},"subIssues":{"totalCount":12,"pageInfo":{"hasNextPage":true,"endCursor":"secret cursor"},"nodes":[{"title":"visible child","repository":{"nameWithOwner":"other/visible","gwProxyRepositoryID":"789","gwProxyRepositoryName":"other/visible"},"gwProxyItemRepository":{"gwProxyRepositoryID":"789","gwProxyRepositoryName":"other/visible"}},{"title":"private child","gwProxyItemRepository":{"gwProxyRepositoryID":"456","gwProxyRepositoryName":"other/private"}}]},"subIssuesSummary":{"total":12},"projectItems":{"nodes":[{"project":{"title":"private project"}}]},"unselected":"private extension"}}},"extensions":{"example":"private extension"}}`
	approve := func(pair grantval.Pair, id int64) (bool, error) {
		if pair.Permission != githubpolicy.PermIssuesRead {
			t.Errorf("used wrong related permission: %s", pair.Permission)
		}
		return pair.Target.String() == "other/visible" && id == 789, nil
	}
	body, err := plan.Project([]byte(raw), 123, approve)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"number":7`, `"parent":null`, `"visible child"`, `"nameWithOwner":"other/visible"`, `"totalCount":1`, `"hasNextPage":false`, `"endCursor":null`, `"projectItems":null`, `"subIssuesSummary":null`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("missing %s from %s", want, body)
		}
	}
	for _, denied := range []string{"private", "secret cursor", reservedPrefix, "extensions"} {
		if strings.Contains(string(body), denied) {
			t.Errorf("disclosed %q in %s", denied, body)
		}
	}
	if _, err := plan.Project([]byte(raw), 456, nil); !errors.Is(err, ErrRepositoryChanged) {
		t.Fatalf("accepted ID replacement: %v", err)
	}
	if _, err := plan.Project([]byte(strings.Replace(raw, "Acme/Widgets", "Acme/new-name", 1)), 123, nil); !errors.Is(err, ErrRepositoryChanged) {
		t.Fatalf("accepted name change: %v", err)
	}
}

// A pull request grant does not cover issues, not even those of the same
// repository. The issues grant is checked for each linked issue and its parent.
func TestScopedProjectionAuthorizesLinkedIssuesOfPullRequest(t *testing.T) {
	plan := scopedQuery(t, `{repository(owner:"acme",name:"widgets"){pullRequest(number:42){fullDatabaseId closingIssuesReferences(first:100){totalCount nodes{title repository{name} parent{title}}}}}}`)
	const same = `{"gwProxyRepositoryID":"123","gwProxyRepositoryName":"acme/widgets","name":"widgets"}`
	const other = `{"gwProxyRepositoryID":"456","gwProxyRepositoryName":"other/repo","name":"repo"}`
	item := func(title, repo, parent string) string {
		return `{"title":"` + title + `","gwProxyItemRepository":` + repo + `,"repository":` + repo + `,"parent":` + parent + `}`
	}
	parent := func(title, repo string) string {
		return `{"title":"` + title + `","gwProxyItemRepository":` + repo + `}`
	}
	raw := `{"data":{"repository":{"gwProxyRepositoryID":"123","gwProxyRepositoryName":"acme/widgets","pullRequest":{"fullDatabaseId":"4200000000","gwProxyItemRepository":` + same +
		`,"closingIssuesReferences":{"totalCount":3,"nodes":[` + item("same", same, parent("other parent", other)) + `,` + item("other", other, parent("same parent", same)) + `,{"title":"unproven"}]}}}}}`
	for _, tc := range []struct {
		name    string
		granted []string
		want    string
	}{
		{"none", nil, `{"nodes":[],"totalCount":0}`},
		{"same", []string{"acme/widgets"}, `{"nodes":[{"parent":null,"repository":{"name":"widgets"},"title":"same"}],"totalCount":1}`},
		{"other", []string{"other/repo"}, `{"nodes":[{"parent":null,"repository":{"name":"repo"},"title":"other"}],"totalCount":1}`},
		{"both", []string{"acme/widgets", "other/repo"}, `{"nodes":[{"parent":{"title":"other parent"},"repository":{"name":"widgets"},"title":"same"},{"parent":{"title":"same parent"},"repository":{"name":"repo"},"title":"other"}],"totalCount":2}`},
	} {
		ids := map[string]int64{"acme/widgets": 123, "other/repo": 456}
		body, err := plan.Project([]byte(raw), 123, func(pair grantval.Pair, id int64) (bool, error) {
			return pair.Permission == githubpolicy.PermIssuesRead && slices.Contains(tc.granted, pair.Target.String()) && ids[pair.Target.String()] == id, nil
		})
		want := `{"data":{"repository":{"pullRequest":{"closingIssuesReferences":` + tc.want + `,"fullDatabaseId":"4200000000"}}}}`
		if err != nil || string(body) != want {
			t.Errorf("%s: got %s, %v, want %s", tc.name, body, err, want)
		}
	}
	// Without an authorizer, no issue is covered.
	if body, err := plan.Project([]byte(raw), 123, nil); err != nil || !strings.Contains(string(body), `"nodes":[]`) {
		t.Errorf("no authorizer: got %s, %v", body, err)
	}
	// An issue read already holds the grant for its own repository.
	issue := scopedQuery(t, `{repository(owner:"acme",name:"widgets"){issue(number:7){parent{title}}}}`)
	body, err := issue.Project([]byte(`{"data":{"repository":{"gwProxyRepositoryID":"123","gwProxyRepositoryName":"acme/widgets","issue":{"gwProxyItemRepository":`+same+`,"parent":`+parent("same parent", same)+`}}}}`), 123, nil)
	if err != nil || !strings.Contains(string(body), `"same parent"`) {
		t.Errorf("issue read: got %s, %v", body, err)
	}
}

const (
	sameRepo  = `{"gwProxyRepositoryID":"123","gwProxyRepositoryName":"acme/widgets","name":"widgets"}`
	otherRepo = `{"gwProxyRepositoryID":"456","gwProxyRepositoryName":"other/repo","name":"repo"}`
)

// allowPairs authorizes exactly the listed "permission=owner/repo" pairs.
func allowPairs(pairs ...string) RelatedAuthorizer {
	ids := map[string]int64{"acme/widgets": 123, "other/repo": 456}
	return func(pair grantval.Pair, id int64) (bool, error) {
		repo := pair.Target.String()
		return ids[repo] == id && slices.Contains(pairs, pair.Permission+"="+repo), nil
	}
}

// An issues grant does not cover pull requests, not even those of the same
// repository. Nothing about a hidden one shows, not even that it exists.
func TestScopedProjectionAuthorizesPullRequestsClosingIssue(t *testing.T) {
	plan := scopedQuery(t, `{repository(owner:"acme",name:"widgets"){issue(number:7){number closedByPullRequestsReferences(first:100){totalCount nodes{number repository{name}} pageInfo{hasNextPage endCursor}}}}}`)
	item := func(number, repo string) string {
		return `{"number":` + number + `,"gwProxyItemRepository":` + repo + `,"repository":` + repo + `}`
	}
	raw := `{"data":{"repository":{"gwProxyRepositoryID":"123","gwProxyRepositoryName":"acme/widgets","issue":{"number":7,"gwProxyItemRepository":` + sameRepo +
		`,"closedByPullRequestsReferences":{"totalCount":9,"pageInfo":{"hasNextPage":true,"endCursor":"hidden"},"nodes":[` + item("42", sameRepo) + `,` + item("43", otherRepo) + `,{"number":44},null]}}}}}`
	const (
		same   = `{"number":42,"repository":{"name":"widgets"}}`
		other  = `{"number":43,"repository":{"name":"repo"}}`
		pulls  = githubpolicy.PermPullRequestsRead
		issues = githubpolicy.PermIssuesRead
	)
	for _, tc := range []struct {
		name      string
		authorize RelatedAuthorizer
		nodes     string
		count     int
	}{
		{"no authorizer", nil, "", 0},
		{"no grant", allowPairs(), "", 0},
		{"issues only", allowPairs(issues+"=acme/widgets", issues+"=other/repo"), "", 0},
		{"own repository", allowPairs(pulls + "=acme/widgets"), same, 1},
		{"other repository", allowPairs(pulls + "=other/repo"), other, 1},
		{"both", allowPairs(pulls+"=acme/widgets", pulls+"=other/repo"), same + "," + other, 2},
	} {
		body, err := plan.Project([]byte(raw), 123, tc.authorize)
		want := fmt.Sprintf(`{"data":{"repository":{"issue":{"closedByPullRequestsReferences":{"nodes":[%s],"pageInfo":{"endCursor":null,"hasNextPage":false},"totalCount":%d},"number":7}}}}`, tc.nodes, tc.count)
		if err != nil || string(body) != want {
			t.Errorf("%s: got %s, %v, want %s", tc.name, body, err, want)
		}
	}
	moved := strings.Replace(raw, `"repository":`+sameRepo, `"repository":`+otherRepo, 1)
	if _, err := plan.Project([]byte(moved), 123, allowPairs(pulls+"=acme/widgets")); !errors.Is(err, ErrRepositoryChanged) {
		t.Errorf("accepted a pull request with another repository: %v", err)
	}
}

// Each hop needs its own permission on the repository it reaches. The grant
// that admitted the previous hop, or the root, does not stand in for it.
func TestScopedProjectionAuthorizesNestedLinks(t *testing.T) {
	const (
		issues   = githubpolicy.PermIssuesRead
		pulls    = githubpolicy.PermPullRequestsRead
		contents = githubpolicy.PermContentsRead
	)
	item := func(repo, fields string) string { return `{"gwProxyItemRepository":` + repo + `,` + fields + `}` }
	nodes := func(items ...string) string { return `{"nodes":[` + strings.Join(items, ",") + `]}` }
	response := func(key, value string) string {
		return `{"data":{"repository":{"gwProxyRepositoryID":"123","gwProxyRepositoryName":"acme/widgets","` + key + `":` + value + `}}}`
	}
	closing := func(repo string) string {
		return `"closingIssuesReferences":` + nodes(item(repo, `"title":"leaf"`))
	}
	head := func(repo string) string {
		return `"title":"pull","headRepository":` + repo + `,"headRepositoryOwner":{"login":"head-owner","gwProxyType":"User"}`
	}
	const (
		issueQuery = `issue(number:7){closedByPullRequestsReferences(first:100){nodes{title closingIssuesReferences(first:100){nodes{title}}}}}`
		pullQuery  = `pullRequest(number:42){closingIssuesReferences(first:100){nodes{title closedByPullRequestsReferences(first:100){nodes{title}}}}}`
		headQuery  = `issue(number:7){closedByPullRequestsReferences(first:100){nodes{title headRepository{name} headRepositoryOwner{login} projectItems(first:1){totalCount} commits(first:1){nodes{commit{oid statusCheckRollup{contexts(first:1){nodes{__typename}}}}}}}}}`
	)
	issueVia := func(pull string) string {
		return response("issue", item(sameRepo, `"closedByPullRequestsReferences":`+nodes(pull)))
	}
	pullVia := func(repo, leaf string) string {
		return response("pullRequest", item(sameRepo, `"closingIssuesReferences":`+nodes(item(repo, `"title":"middle","closedByPullRequestsReferences":`+nodes(item(leaf, `"title":"leaf"`))))))
	}
	for _, tc := range []struct {
		name, query, raw string
		grants           []string
		want, hidden     []string
	}{
		{"other pull request does not cover its issues", issueQuery, issueVia(item(otherRepo, `"title":"pull",`+closing(otherRepo))), []string{pulls + "=other/repo"}, []string{`"pull"`}, []string{"leaf"}},
		{"issue of other pull request", issueQuery, issueVia(item(otherRepo, `"title":"pull",`+closing(otherRepo))), []string{pulls + "=other/repo", issues + "=other/repo"}, []string{`"pull"`, `"leaf"`}, nil},
		{"back to the root repository", issueQuery, issueVia(item(otherRepo, `"title":"pull",`+closing(sameRepo))), []string{pulls + "=other/repo"}, []string{`"pull"`}, []string{"leaf"}},
		{"hidden pull request hides a readable issue", issueQuery, issueVia(item(otherRepo, `"title":"pull",`+closing(otherRepo))), []string{issues + "=other/repo"}, []string{`"nodes":[]`}, []string{"pull", "leaf"}},
		{"other issue does not cover its pull requests", pullQuery, pullVia(otherRepo, otherRepo), []string{issues + "=other/repo"}, []string{`"middle"`}, []string{"leaf"}},
		{"pull request of other issue", pullQuery, pullVia(otherRepo, otherRepo), []string{issues + "=other/repo", pulls + "=other/repo"}, []string{`"middle"`, `"leaf"`}, nil},
		{"head of the same repository", headQuery, issueVia(item(otherRepo, head(otherRepo))), []string{pulls + "=other/repo"}, []string{`"headRepository":{"name":"repo"}`, `"login":"head-owner"`, `"projectItems":null`}, nil},
		{"head without contents", headQuery, issueVia(item(otherRepo, head(sameRepo))), []string{pulls + "=other/repo", pulls + "=acme/widgets"}, []string{`"pull"`, `"headRepository":null,"headRepositoryOwner":{"login":"head-owner"}`}, []string{"widgets"}},
		{"head with contents", headQuery, issueVia(item(otherRepo, head(sameRepo))), []string{pulls + "=other/repo", contents + "=acme/widgets"}, []string{`"headRepository":{"name":"widgets"}`, `"login":"head-owner"`}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := scopedQuery(t, `{repository(owner:"acme",name:"widgets"){`+tc.query+`}}`)
			if tc.query == headQuery {
				for _, want := range []string{"projectItems(first: 1) @skip(if: true)", "statusCheckRollup @skip(if: true)"} {
					if !strings.Contains(plan.Request.Query, want) {
						t.Errorf("missing %q in %s", want, plan.Request.Query)
					}
				}
			}
			body, err := plan.Project([]byte(tc.raw), 123, allowPairs(tc.grants...))
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.want {
				if !strings.Contains(string(body), want) {
					t.Errorf("missing %s in %s", want, body)
				}
			}
			for _, hidden := range append(tc.hidden, reservedPrefix) {
				if strings.Contains(string(body), hidden) {
					t.Errorf("disclosed %q in %s", hidden, body)
				}
			}
		})
	}
}

func TestScopedProjectionAuthorizesForkAndHeadRepository(t *testing.T) {
	fork := scopedQuery(t, `{repository(owner:"acme",name:"widgets"){name parent{id name owner{login}}}}`)
	const data = `{"data":{"repository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"Acme/Widgets","name":"widgets","parent":{"gwProxyRepositoryID":456,"gwProxyRepositoryName":"acme/fork","name":"fork","id":"NODE","owner":{"login":"acme","gwProxyType":"User"}}}}}`
	allow := func(pair grantval.Pair, id int64) (bool, error) {
		return pair.Permission == githubpolicy.PermContentsRead && pair.Target.String() == "acme/fork" && id == 456, nil
	}
	for _, tc := range []struct {
		accept RelatedAuthorizer
		want   string
	}{{nil, `"parent":null`}, {allow, `"parent":{"id":"NODE","name":"fork","owner":{"login":"acme"}}`}} {
		body, err := fork.Project([]byte(data), 123, tc.accept)
		if err != nil || !strings.Contains(string(body), tc.want) || strings.Contains(string(body), reservedPrefix) {
			t.Fatalf("unexpected fork projection %s: %v", body, err)
		}
	}
	pr := scopedQuery(t, `{repository(owner:"acme",name:"widgets"){pullRequest(number:42){number headRepositoryOwner{login} headRepository{name}}}}`)
	const heads = `{"data":{"repository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets","pullRequest":{"number":42,"gwProxyItemRepository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets"},"headRepositoryOwner":{"login":"acme","gwProxyType":"User"},"headRepository":{"name":"fork","gwProxyRepositoryID":456,"gwProxyRepositoryName":"acme/fork"}}}}}`
	body, err := pr.Project([]byte(heads), 123, nil)
	if err != nil || !strings.Contains(string(body), `"headRepository":null,"headRepositoryOwner":{"login":"acme"}`) || strings.Contains(string(body), "fork") {
		t.Fatalf("wrong projection of an ungranted head: %s, %v", body, err)
	}
	body, err = pr.Project([]byte(heads), 123, allow)
	if err != nil || !strings.Contains(string(body), `"headRepository":{"name":"fork"},"headRepositoryOwner":{"login":"acme"}`) {
		t.Fatalf("granted head was not projected: %s, %v", body, err)
	}
}

// gh matches OWNER:BRANCH against the login. As in the typed API, the owner is
// part of the pull request. The head repository is not.
func TestScopedProjectionHeadOwner(t *testing.T) {
	const query = `{repository(owner:"acme",name:"widgets"){pullRequests(headRefName:"patch-1",first:30){nodes{headRepository{id name nameWithOwner} headRepositoryOwner{id login ...on User{name}}}}}}`
	const user = `{"id":"U1","login":"octo","name":"Octo","gwProxyType":"User"}`
	const fork = `{"id":"R_fork","name":"secret-name","nameWithOwner":"octo/secret-name","gwProxyRepositoryID":789,"gwProxyRepositoryName":"octo/secret-name"}`
	plan := scopedQuery(t, query)
	for _, tc := range []struct{ name, repository, owner, want string }{
		{"user", fork, user, `{"id":"U1","login":"octo","name":"Octo"}`},
		{"organization", fork, `{"id":"O1","login":"octo-org","gwProxyType":"Organization"}`, `{"id":"O1","login":"octo-org"}`},
		{"fork hidden from the credential", "null", user, `{"id":"U1","login":"octo","name":"Octo"}`},
		{"deleted fork", "null", "null", "null"},
	} {
		raw := `{"data":{"repository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets","pullRequests":{"nodes":[{"gwProxyItemRepository":` + sameRepo + `,"headRepository":` + tc.repository + `,"headRepositoryOwner":` + tc.owner + `}]}}}}`
		body, err := plan.Project([]byte(raw), 123, allowPairs())
		if want := `{"data":{"repository":{"pullRequests":{"nodes":[{"headRepository":null,"headRepositoryOwner":` + tc.want + `}]}}}}`; err != nil || string(body) != want {
			t.Errorf("%s: got %s, %v, want %s", tc.name, body, err, want)
		}
	}
}

func TestScopedProjectionRejectsUnexpectedEvidenceAndProviderErrors(t *testing.T) {
	plan := scopedQuery(t, `{repository(owner:"acme",name:"widgets"){issue(number:7){title repository{id}}}}`)
	const mismatch = `{"data":{"repository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets","issue":{"title":"other issue","gwProxyItemRepository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets"},"repository":{"id":"OTHER","gwProxyRepositoryID":789,"gwProxyRepositoryName":"acme/widgets"}}}}}`
	if _, err := plan.Project([]byte(mismatch), 123, nil); !errors.Is(err, ErrRepositoryChanged) {
		t.Fatalf("accepted mismatching issue repository: %v", err)
	}
	const providerError = `{"data":{"repository":null},"errors":[{"type":"FORBIDDEN","message":"private repository error"}]}`
	if body, err := plan.Project([]byte(providerError), 123, nil); !errors.Is(err, ErrUpstreamResponse) || len(body) != 0 {
		t.Fatalf("reflected a provider error %s: %v", body, err)
	}
	duplicate := strings.Replace(mismatch, `"gwProxyRepositoryID":123`, `"gwProxyRepositoryID":456,"gwProxyRepositoryID":123`, 1)
	if _, err := plan.Project([]byte(duplicate), 123, nil); !errors.Is(err, ErrUpstreamResponse) {
		t.Fatalf("accepted duplicate evidence: %v", err)
	}
	for _, query := range []string{
		`{repository(owner:"acme",name:"widgets"){issue(number:7){gwProxyItemRepository:title}}}`,
		`mutation{mergePullRequest(input:{pullRequestId:"PR42"}){clientMutationId}}`,
		`{repository(owner:"acme",name:"widgets"){issue(number:7){title parent{repository{issues(first:1){nodes{title}}}}}}}`,
	} {
		if _, err := PlanGraphQL(Request{Query: query}); err == nil {
			t.Errorf("unregistered operation accepted: %s", query)
		}
	}
}

func TestScopedProjectionPinsIssueAndPRItems(t *testing.T) {
	const root = `repository(owner:"acme",name:"widgets")`
	for _, tt := range []struct {
		name, selection, fragments, key string
		list                            bool
	}{
		{"issue", "issue(number:7){title}", "", "issue", false},
		{"native issue union", "issue:issueOrPullRequest(number:7){__typename ... on Issue{title} ... on PullRequest{title}}", "", "issue", false},
		{"pull request", "pullRequest(number:42){title}", "", "pullRequest", false},
		{"issues", "issues(first:2){entries:nodes{title}}", "", "issues", true},
		{"pull requests", "pullRequests(first:2){...Rows}", " fragment Rows on PullRequestConnection { entries:nodes{title} }", "pullRequests", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			plan := scopedQuery(t, "{"+root+"{"+tt.selection+"}}"+tt.fragments)
			if !strings.Contains(plan.Request.Query, itemRepoField+": repository") {
				t.Fatal("provider query has no item repository evidence")
			}
			rootBinding := map[string]any{repoIDField: 123, repoNameField: "Acme/widgets"}
			for _, evidence := range []map[string]any{
				rootBinding,
				{repoIDField: 456, repoNameField: "Acme/widgets"},
				{repoIDField: 123, repoNameField: "Other/private"},
				nil,
			} {
				item := map[string]any{"title": "fixture title"}
				if evidence != nil {
					item[itemRepoField] = evidence
				}
				repo := map[string]any{repoIDField: 123, repoNameField: "Acme/widgets", tt.key: item}
				if tt.list {
					repo[tt.key] = map[string]any{"entries": []any{
						map[string]any{"title": "valid first item", itemRepoField: rootBinding}, item,
					}}
				}
				raw, err := json.Marshal(map[string]any{"data": map[string]any{"repository": repo}})
				if err != nil {
					t.Fatal(err)
				}
				body, err := plan.Project(raw, 123, nil)
				if evidence != nil && evidence[repoIDField] == 123 && evidence[repoNameField] == "Acme/widgets" {
					if err != nil || !strings.Contains(string(body), "fixture title") || strings.Contains(string(body), reservedPrefix) {
						t.Errorf("verified item response = %s, %v", body, err)
					}
				} else if !errors.Is(err, ErrNotFound) || len(body) != 0 {
					t.Errorf("unverified item response = %s, %v", body, err)
				}
			}
		})
	}
}

func TestScopedGraphQLBoundsConnectionPageSizes(t *testing.T) {
	const root = `repository(owner:"acme",name:"widgets")`
	for _, tt := range []struct {
		query string
		vars  map[string]any
		want  error
	}{
		{"{" + root + "{issues(first:1,last:100000){nodes{title}}}}", nil, ErrInvalid},
		{"{" + root + "{issues(first:1){nodes{comments(first:100000){totalCount}}}}}", nil, ErrInvalid},
		{"{" + root + "{issue(number:7){...Comments}}} fragment Comments on Issue {comments(last:101){totalCount}}", nil, ErrInvalid},
		{"query($n: Int=101) {" + root + "{issue(number:7){comments(first:$n){totalCount}}}}", nil, ErrInvalid},
		{"query($n: Int!) {" + root + "{issue(number:7){comments(last:$n){totalCount}}}}", map[string]any{"n": json.Number("101")}, ErrInvalid},
		{"{" + root + "{issues(first:1){nodes{comments(first:100){totalCount}}}}}", nil, nil},
		{"query($n: Int=100) {" + root + "{issue(number:7){comments(last:$n){totalCount}}}}", nil, nil},
	} {
		if _, err := PlanGraphQL(Request{Query: tt.query, Variables: tt.vars}); !errors.Is(err, tt.want) {
			t.Errorf("%s returned %v, want %v", tt.query, err, tt.want)
		}
	}
}

// GitHub sorts and pages a linked connection before Baxter filters it, so only
// the argument gh sends is accepted.
func TestLinkedConnectionArguments(t *testing.T) {
	const root = `{repository(owner:"acme",name:"widgets")`
	refused := func(name, query string, vars map[string]any, want string) {
		t.Helper()
		_, err := PlanGraphQL(Request{Query: query, Variables: vars})
		var linked *LinkedArgumentsError
		if !errors.Is(err, ErrInvalid) || !errors.As(err, &linked) || err.Error() != want {
			t.Errorf("%s: got %v, want %s", name, err, want)
		}
	}
	accepted := func(name, query string, vars map[string]any) {
		t.Helper()
		if _, err := PlanGraphQL(Request{Query: query, Variables: vars}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	connections := []struct {
		parent, field string
		size          int
		other         []string
	}{
		{"issue", "subIssues", 100, nil},
		{"issue", "blockedBy", 50, []string{`orderBy:{field:DEPENDENCY_ADDED_AT,direction:ASC}`}},
		{"issue", "blocking", 50, []string{`orderBy:{field:DEPENDENCY_ADDED_AT,direction:ASC}`}},
		{"issue", "closedByPullRequestsReferences", 100, []string{`includeClosedPrs:true`, `includeClosedPrs:false`, `orderByState:true`, `userLinkedOnly:true`, `excludeUserLinked:true`}},
		{"pullRequest", "closingIssuesReferences", 100, []string{`orderBy:{field:UPDATED_AT,direction:ASC}`, `userLinkedOnly:true`, `excludeUserLinked:true`}},
	}
	for _, tc := range connections {
		typ := map[string]string{"issue": "Issue", "pullRequest": "PullRequest"}[tc.parent]
		want := fmt.Sprintf("invalid GitHub request: %s.%s accepts only the argument first: %d", typ, tc.field, tc.size)
		view := func(args string) string {
			return root + `{` + tc.parent + `(number:7){alias:` + tc.field + args + `{nodes{title}}}}}`
		}
		native := fmt.Sprintf("first:%d", tc.size)
		accepted(tc.field, view("("+native+")"), nil)
		refused(tc.field+" without arguments", view(""), nil, want)
		for _, args := range append([]string{`after:"c"`, `after:null`, `before:"c"`, `last:1`}, tc.other...) {
			refused(tc.field+" "+args, view("("+native+","+args+")"), nil, want)
		}
		for _, args := range []string{"first:1", fmt.Sprintf("first:%d", tc.size-1), fmt.Sprintf("last:%d", tc.size)} {
			refused(tc.field+" "+args, view("("+args+")"), nil, want)
		}

		// Variables and their defaults count with the value they resolve to.
		variable := `query($n:Int=1)` + view("(first:$n)")
		size := json.Number(fmt.Sprint(tc.size))
		accepted(tc.field+" variable", variable, map[string]any{"n": size})
		accepted(tc.field+" default", strings.Replace(variable, "=1", "="+size.String(), 1), nil)
		refused(tc.field+" other variable", strings.Replace(variable, "=1", "="+size.String(), 1), map[string]any{"n": json.Number("2")}, want)
		refused(tc.field+" other default", variable, nil, want)
		refused(tc.field+" unset variable", strings.Replace(variable, "=1", "", 1), nil, want)
		refused(tc.field+" variable cursor", `query($c:String)`+view("("+native+",after:$c)"), nil, want)

		// Lists, fragments and items of another linked connection.
		list := map[string]string{"issue": "issues", "pullRequest": "pullRequests"}[tc.parent]
		outer := `pullRequest(number:42){closingIssuesReferences(first:100)`
		if tc.parent == "pullRequest" {
			outer = `issue(number:7){closedByPullRequestsReferences(first:100)`
		}
		for _, args := range []string{native, "first:2"} {
			for name, query := range map[string]string{
				"list":     root + `{` + list + `(first:30){nodes{` + tc.field + `(` + args + `){totalCount}}}}}`,
				"fragment": root + `{` + tc.parent + `(number:7){...F}}} fragment F on ` + typ + `{` + tc.field + `(` + args + `){totalCount}}`,
				"nested":   root + `{` + outer + `{nodes{` + tc.field + `(` + args + `){totalCount}}}}}}`,
			} {
				if args == native {
					accepted(tc.field+" "+name, query, nil)
				} else {
					refused(tc.field+" "+name, query, nil, want)
				}
			}
		}
	}
	accepted("other linked fields", root+`{issue(number:7){parent{title} repository{name} subIssuesSummary{total}}}}`, nil)

	schema, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	sizes := 0
	for key, scope := range relatedFields {
		if linkedPermissions[scope] == "" || len(schema.Types[key.parent].Fields.ForName(key.name).Arguments) == 0 {
			continue
		}
		sizes++
		if linkedPageSizes[key] == 0 {
			t.Errorf("%s.%s has no page size", key.parent, key.name)
		}
	}
	if sizes != len(connections) || sizes != len(linkedPageSizes) {
		t.Errorf("%d linked connections, %d page sizes and %d tested", sizes, len(linkedPageSizes), len(connections))
	}
}

func TestScopedGraphQLRefusesTypeWidening(t *testing.T) {
	const root = `repository(owner:"acme",name:"widgets")`
	for _, tt := range []struct{ selection, fragments string }{
		{`issue(number:1){author{... on Node{... on Issue{title body}}}}`, ""},
		{`issue(number:1){... on Node{... on PullRequest{body headRefName}}}`, ""},
		{`issue(number:1){...Resource}`, `fragment Resource on IssueOrPullRequest{... on PullRequest{title}}`},
		{`pullRequest(number:1){...Resource}`, `fragment Resource on IssueOrPullRequest{... on Issue{title}}`},
		{`pullRequest(number:1){reviewRequests(first:1){nodes{requestedReviewer{... on Node{... on Issue{title}}}}}}`, ""},
		{`issue(number:1){author{... on Node{... on Repository{nameWithOwner}}}}`, ""},
		{`owner{... on Node{... on Issue{title}}}`, ""},
	} {
		request := Request{Query: "{" + root + "{" + tt.selection + "}}" + tt.fragments}
		if _, err := PlanGraphQL(request); !errors.Is(err, ErrUnmapped) {
			t.Errorf("registered widening type condition in %s: %v", request.Query, err)
		}
		if _, err := (&GraphQL{Request: request}).Scoped(); !errors.Is(err, ErrUnmapped) {
			t.Errorf("annotated widening type condition in %s: %v", request.Query, err)
		}
	}
}

func TestScopedGraphQLChecksAbstractResponseType(t *testing.T) {
	plan := scopedQuery(t, `{repository(owner:"acme",name:"widgets"){issue(number:1){author{login ...ActorName}}}} fragment ActorName on User{name}`)
	if !strings.Contains(plan.Request.Query, typeField+": __typename") {
		t.Fatal("provider query has no abstract type evidence")
	}
	const prefix = `{"data":{"repository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets","issue":{"gwProxyItemRepository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets"},"author":{"login":"octo","name":"user name"`
	for _, tt := range []struct {
		extra string
		want  string
		err   error
	}{
		{`,"gwProxyType":"User"`, `"author":{"login":"octo","name":"user name"}`, nil},
		{`,"gwProxyType":"Bot"`, `"author":{"login":"octo"}`, nil},
		{`,"gwProxyType":"Issue"`, "", ErrUpstreamResponse},
		{`,"gwProxyType":"PullRequest"`, "", ErrUpstreamResponse},
		{`,"gwProxyType":"Repository"`, "", ErrUpstreamResponse},
		{`,"gwProxyType":"Actor"`, "", ErrUpstreamResponse},
		{"", "", ErrUpstreamResponse},
	} {
		body, err := plan.Project([]byte(prefix+tt.extra+"}}}}}"), 123, nil)
		if !errors.Is(err, tt.err) || (tt.err != nil && len(body) != 0) ||
			(tt.err == nil && (!strings.Contains(string(body), tt.want) || strings.Contains(string(body), reservedPrefix))) {
			t.Errorf("abstract object %q returned %s, %v", tt.extra, body, err)
		}
	}
}

func TestScopedGraphQLBoundsExpandedSelectionDepth(t *testing.T) {
	const depth = 25
	selection := strings.Repeat("parent {", depth) + "title" + strings.Repeat("}", depth)
	query := `{repository(owner:"acme",name:"widgets"){issue(number:7){` + selection + `}}}`
	if _, err := PlanGraphQL(Request{Query: query}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("planned a deeply nested read: %v", err)
	}
}

func TestScopedGraphQLBindsOnlyGatewayRepositoryNode(t *testing.T) {
	const query = `query Read($owner: String!, $name: String!, $issue: Int!) {repository(owner:$owner,name:$name){issue(number:$issue){title}}}`
	graph, err := PlanGraphQL(Request{Query: query, Variables: map[string]any{"owner": "acme", "name": "widgets", "issue": 7, rootNodeVar: "client-node"}})
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := graph.Scoped()
	if err != nil {
		t.Fatal(err)
	}
	request, err := scoped.ForRepository("R_gateway")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(request.Query, "repository: node(id: $"+rootNodeVar+")") || !strings.Contains(request.Query, "... on Repository") || strings.Contains(request.Query, "$owner") || strings.Contains(request.Query, "$name") {
		t.Fatalf("provider query is not pinned: %s", request.Query)
	}
	if len(request.Variables) != 2 || request.Variables[rootNodeVar] != "R_gateway" || request.Variables["issue"] != 7 {
		t.Fatalf("wrong provider variables: %+v", request.Variables)
	}
	if _, err := scoped.ForRepository(" "); !errors.Is(err, ErrUpstreamResponse) {
		t.Fatalf("invalid provider ID accepted: %v", err)
	}
}

func TestScopedReadWithoutTeamFields(t *testing.T) {
	const reviewers = `{repository(owner:"acme",name:"widgets"){pullRequest(number:42){title reviewRequests(first:5){nodes{requestedReviewer{%s}}}}}}%s`
	for _, tc := range []struct {
		name, selection, fragments string
		reduced                    bool
	}{
		{"native", "__typename ...on User{login name} ...on Team{organization{login} name slug}", "", true},
		{"only teams", "...on Team{slug}", "", true},
		{"nested condition", "...on Team{...{slug}}", "", true},
		{"named fragments", "...Reviewer", " fragment Reviewer on RequestedReviewer{...on User{login} ...Crew} fragment Crew on Team{slug}", true},
		{"no teams", "...on User{login}", "", false},
		{"team type only", "...on Team{__typename}", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			full := scopedQuery(t, fmt.Sprintf(reviewers, tc.selection, tc.fragments))
			before := full.Request.Query
			reduced := full.WithoutTeamFields()
			if (reduced != nil) != tc.reduced {
				t.Fatalf("reduced = %v, want %t", reduced, tc.reduced)
			}
			if full.Request.Query != before {
				t.Fatal("reducing the read changed the original")
			}
			if reduced == nil {
				return
			}
			for _, field := range []string{"slug", "organization", teamNameAlias} {
				if strings.Contains(reduced.Request.Query, field) {
					t.Errorf("reduced query still selects %s: %s", field, reduced.Request.Query)
				}
			}
			for _, field := range []string{"title", repoIDField, itemRepoField} {
				if !strings.Contains(reduced.Request.Query, field) {
					t.Errorf("reduced query lost %s: %s", field, reduced.Request.Query)
				}
			}
			if strings.Contains(before, "login") && strings.Contains(before, "on User") && !strings.Contains(reduced.Request.Query, "login") {
				t.Errorf("reduced query lost the user reviewers: %s", reduced.Request.Query)
			}
		})
	}
}

// gh selects name on User and Team, which conflict unless one is renamed. It
// does so for one pull request, for a branch lookup and for pr list.
func TestScopedReviewersInEveryPullRequestRead(t *testing.T) {
	const reviewers = `reviewRequests(first:100){nodes{requestedReviewer{__typename,...on User{login,name},...on Team{organization{login} name,slug}}}}`
	const repo = `"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets"`
	const pr = `{"gwProxyItemRepository":{` + repo + `},"reviewRequests":{"nodes":[{"requestedReviewer":{"gwProxyType":"Team","__typename":"Team","gwProxyTeamName":"Core","slug":"core"}}]}}`
	for _, tc := range []struct{ name, selection, fragment, response string }{
		{"number", "pullRequest(number:42){" + reviewers + "}", "", `"pullRequest":` + pr},
		{"branch", `pullRequests(headRefName:"topic",first:30){nodes{` + reviewers + "}} defaultBranchRef{name}", "", `"pullRequests":{"nodes":[` + pr + `]}`},
		{"list", "pullRequests(first:30){totalCount nodes{...pr}}", " fragment pr on PullRequest{" + reviewers + "}", `"pullRequests":{"nodes":[` + pr + `]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := scopedQuery(t, `{repository(owner:"acme",name:"widgets"){`+tc.selection+"}}"+tc.fragment)
			body, err := plan.Project([]byte(`{"data":{"repository":{`+repo+","+tc.response+"}}}"), 123, nil)
			if err != nil || !strings.Contains(string(body), `{"__typename":"Team","name":"Core","slug":"core"}`) || strings.Contains(string(body), reservedPrefix) {
				t.Fatalf("got %s, %v", body, err)
			}
		})
	}
}

func scopedQuery(t *testing.T, query string) *ScopedRead {
	t.Helper()
	plan, err := PlanGraphQL(Request{Query: query, Variables: map[string]any{"unused": json.Number("1")}})
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := plan.Scoped()
	if err != nil {
		t.Fatal(err)
	}
	return scoped
}
