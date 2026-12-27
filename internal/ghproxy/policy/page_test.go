package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/github/githubpolicy"
)

// The documents gh sends, as its GraphQL client formats them.
const (
	nativeComments      = `comments(first: 100, after: $endCursor){nodes{id,author{login},authorAssociation,body,createdAt,includesCreatedEdit,isMinimized,minimizedReason,reactionGroups{content,users{totalCount}},url,viewerDidAuthor},totalCount,pageInfo{hasNextPage,endCursor}}`
	nativeReviews       = `reviews(first: 100, after: $endCursor){nodes{id,author{login},authorAssociation,body,submittedAt,includesCreatedEdit,reactionGroups{content,users{totalCount}},state,url,commit{oid}},pageInfo{hasNextPage,endCursor},totalCount}`
	nativeIssueComments = `query CommentsForIssue($endCursor:String!$id:ID!){node(id: $id){...on Issue{` + nativeComments + `}...on PullRequest{` + nativeComments + `}}}`
	nativePRComments    = `query CommentsForPullRequest($endCursor:String!$id:ID!){node(id: $id){...on PullRequest{` + nativeComments + `}}}`
	nativePRReviews     = `query ReviewsForPullRequest($endCursor:String!$id:ID!){node(id: $id){...on PullRequest{` + nativeReviews + `}}}`
)

func TestPlanItemPage(t *testing.T) {
	const issue, pr = "acme/widgets:github.issue.view:7", "acme/widgets:github.pr.view:7"
	firstPage := strings.Replace(nativeIssueComments, "$endCursor:String!", "$endCursor:String", 1)
	vars := func(id, cursor any) map[string]any { return map[string]any{"id": id, "endCursor": cursor} }
	next := vars("N_7", "c100")
	for _, tc := range []struct {
		name, query, hint string
		vars              map[string]any
		perm, item        string
		err               error
	}{
		{"issue comments", nativeIssueComments, issue, next, githubpolicy.PermIssuesRead, "issue(number: $number)", nil},
		{"issue first page", firstPage, issue, vars("N_7", nil), githubpolicy.PermIssuesRead, "issue(number: $number)", nil},
		{"pr comments", nativePRComments, pr, next, githubpolicy.PermPullRequestsRead, "pullRequest(number: $number)", nil},
		{"pr reviews", nativePRReviews, pr, next, githubpolicy.PermPullRequestsRead, "reviews(first: 100", nil},
		{"pr by branch", nativePRReviews, "acme/widgets:github.pr.list:8.N_8,7.N_7", next, githubpolicy.PermPullRequestsRead, "pullRequest(number: $number)", nil},

		{"issue query after pr", nativeIssueComments, pr, next, "", "", ErrInvalid},
		{"issue query after pr list", nativeIssueComments, "acme/widgets:github.pr.list:7.N_7", next, "", "", ErrInvalid},
		{"pr query after issue", nativePRComments, issue, next, "", "", ErrInvalid},
		{"after repository", nativePRComments, "acme/widgets:github.repo.view:7", next, "", "", ErrInvalid},
		{"not listed", nativePRComments, "acme/widgets:github.pr.list:8.N_8", next, "", "", ErrInvalid},
		{"no number", nativeIssueComments, "acme/widgets:github.issue.view:", next, "", "", ErrInvalid},
		{"padded number", nativeIssueComments, "acme/widgets:github.issue.view:07", next, "", "", ErrInvalid},
		{"large number", nativeIssueComments, "acme/widgets:github.issue.view:4294967303", next, "", "", ErrInvalid},
		{"no hint", nativeIssueComments, "", next, "", "", ErrInvalid},
		{"bad repository", nativeIssueComments, "acme:github.issue.view:7", next, "", "", ErrInvalid},
		{"no id", nativeIssueComments, issue, vars(nil, "c100"), "", "", ErrInvalid},
		{"no cursor", nativeIssueComments, issue, map[string]any{"id": "N_7"}, "", "", ErrInvalid},
		{"numeric cursor", nativeIssueComments, issue, vars("N_7", true), "", "", ErrInvalid},
		{"extra variable", nativeIssueComments, issue, map[string]any{"id": "N_7", "endCursor": "c", "number": 8}, "", "", ErrInvalid},

		{"other field", strings.Replace(nativePRComments, "url,", "url,bodyHTML,", 1), pr, next, "", "", ErrUnmapped},
		{"other size", strings.Replace(nativePRComments, "first: 100", "first: 10", 1), pr, next, "", "", ErrUnmapped},
		{"alias", strings.Replace(nativePRComments, "node(", "other: node(", 1), pr, next, "", "", ErrUnmapped},
		{"other type", strings.Replace(nativePRComments, "on PullRequest", "on Discussion", 1), pr, next, "", "", ErrUnmapped},
		{"second root", strings.Replace(nativePRComments, "{node(", "{viewer{login}node(", 1), pr, next, "", "", ErrUnmapped},
		{"mutation", addComment, pr, next, "", "", ErrUnmapped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := PlanItemPage(Request{Query: tc.query, Variables: tc.vars}, tc.hint)
			if tc.err != nil {
				if !errors.Is(err, tc.err) {
					t.Fatalf("got %+v, %v, want %v", plan, err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if plan.Grant.Permission != tc.perm || plan.Grant.Target.String() != "acme/widgets" || plan.ItemNumber != "7" ||
				!strings.Contains(plan.Request.Query, tc.item) || strings.Contains(plan.Request.Query, "node(") || plan.Request.Variables["endCursor"] != tc.vars["endCursor"] {
				t.Fatalf("plan %+v", plan)
			}
		})
	}
}
