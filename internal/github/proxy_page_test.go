package github

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/ghproxy/policy"
	"github.com/zksecurity/baxter/internal/ghproxy/wire"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

// The documents gh sends for further comments of an issue and a pull request.
const (
	nativeCommentPage      = `comments(first: 100, after: $endCursor){nodes{id,author{login},authorAssociation,body,createdAt,includesCreatedEdit,isMinimized,minimizedReason,reactionGroups{content,users{totalCount}},url,viewerDidAuthor},totalCount,pageInfo{hasNextPage,endCursor}}`
	nativeIssueCommentPage = `query CommentsForIssue($endCursor:String!$id:ID!){node(id: $id){...on Issue{` + nativeCommentPage + `}...on PullRequest{` + nativeCommentPage + `}}}`
	nativePRCommentPage    = `query CommentsForPullRequest($endCursor:String!$id:ID!){node(id: $id){...on PullRequest{` + nativeCommentPage + `}}}`
)

func TestScopedItemPage(t *testing.T) {
	const slug = "acme/widgets"
	const issueHint, prHint = slug + ":github.issue.view:7", slug + ":github.pr.view:7"
	id := githubrepo.ID(slug)
	mgr := newLiveManager(t)
	issues := grantLive(t, mgr, enrollGitHub(t, mgr), [2]string{githubpolicy.PermIssuesRead, slug})
	prs := grantLive(t, mgr, enrollGitHub(t, mgr), [2]string{githubpolicy.PermPullRequestsRead, slug})

	for _, tc := range []struct {
		name, query, hint string
		pr                bool // use the pull request grant, not the issue grant
		node, itemRepo    string
		status, queries   int
	}{
		{name: "issue", query: nativeIssueCommentPage, hint: issueHint, status: 200, queries: 1},
		{name: "pull request", query: nativePRCommentPage, hint: prHint, pr: true, status: 200, queries: 1},
		{name: "pull request by branch", query: nativePRCommentPage, hint: slug + ":github.pr.list:8.N8,7.N7", pr: true, status: 200, queries: 1},
		{name: "issue with pull request grant", query: nativeIssueCommentPage, hint: issueHint, pr: true, status: 403},
		{name: "pull request with issue grant", query: nativePRCommentPage, hint: prHint, status: 403},
		{name: "pull request query with issue hint", query: nativePRCommentPage, hint: issueHint, status: 400},
		{name: "issue query with pull request hint", query: nativeIssueCommentPage, hint: prHint, pr: true, status: 400},
		{name: "ungranted repository", query: nativeIssueCommentPage, hint: "acme/other:github.issue.view:7", status: 403},
		{name: "no hint", query: nativeIssueCommentPage, status: 400},
		{name: "not in the list", query: nativePRCommentPage, hint: slug + ":github.pr.list:8.N8", pr: true, status: 400},
		{name: "other item", query: nativeIssueCommentPage, hint: issueHint, node: "N8", status: 404, queries: 1},
		{name: "transferred item", query: nativeIssueCommentPage, hint: issueHint, itemRepo: "acme/other", status: 404, queries: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var queries int
			svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet && r.URL.Path == fmt.Sprintf("/repositories/%d", id) {
					return jsonResponse(r, http.StatusOK, map[string]any{"id": id, "full_name": slug, "node_id": "R_widgets"}), nil
				}
				queries++
				var request policy.Request
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Error(err)
				}
				vars := request.Variables
				if vars["gwProxyRepositoryNode"] != "R_widgets" || vars["number"] != 7.0 || vars["endCursor"] != "c100" || len(vars) != 3 {
					t.Errorf("upstream variables %v", vars)
				}
				key := "issue"
				if tc.pr {
					key = "pullRequest"
				}
				node, repo := "N7", slug
				if tc.node != "" {
					node = tc.node
				}
				if tc.itemRepo != "" {
					repo = tc.itemRepo
				}
				return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"repository": map[string]any{
					"gwProxyRepositoryID": id, "gwProxyRepositoryName": slug,
					key: map[string]any{
						"id": node, "gwProxyItemRepository": map[string]any{"gwProxyRepositoryID": githubrepo.ID(repo), "gwProxyRepositoryName": repo},
						"comments": map[string]any{
							"nodes": []any{map[string]any{"id": "C101", "body": "fixture comment"}}, "totalCount": 101,
							"pageInfo": map[string]any{"hasNextPage": false, "endCursor": "c101"},
						},
					},
				}}}), nil
			})}))
			t.Cleanup(svc.CloseIdleConnections)
			identity := issues.identity
			if tc.pr {
				identity = prs.identity
			}
			req := scopedGraphRequest(t, tc.query, nil, tc.hint)
			body, err := json.Marshal(policy.Request{Query: tc.query, Variables: map[string]any{"id": "N7", "endCursor": "c100"}})
			if err != nil {
				t.Fatal(err)
			}
			req.Body, req.ContentLength = io.NopCloser(strings.NewReader(string(body))), int64(len(body))
			reply := httptest.NewRecorder()
			svc.serveProxy(reply, req, identity)
			if reply.Code != tc.status || queries != tc.queries {
				t.Fatalf("HTTP %d after %d queries, want %d after %d: %s", reply.Code, queries, tc.status, tc.queries, reply.Body)
			}
			if tc.status != http.StatusOK {
				if strings.Contains(reply.Body.String(), "fixture comment") {
					t.Fatalf("a refused page disclosed a comment: %s", reply.Body)
				}
				return
			}
			const want = `{"data":{"node":{"comments":{"nodes":[{"body":"fixture comment","id":"C101"}],"pageInfo":{"endCursor":"c101","hasNextPage":false},"totalCount":101}}}}`
			if reply.Body.String() != want {
				t.Fatalf("reply %s, want %s", reply.Body, want)
			}
			// bx keeps the hint of the lookup only if a page returns none.
			if hint := reply.Header().Get(wire.GraphTargetHeader); hint != "" {
				t.Fatalf("a page replaced the routing hint with %q", hint)
			}
		})
	}
}
