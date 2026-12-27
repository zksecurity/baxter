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
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/ghproxy/policy"
	"github.com/zksecurity/baxter/internal/ghproxy/wire"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
	"github.com/zksecurity/baxter/internal/testfixture/githubscopes"
)

// The document gh sends for pr edit.
const nativePREdit = `mutation PullRequestUpdate($input:UpdatePullRequestInput!){updatePullRequest(input: $input){__typename}}`

func scopedGraphRequest(t *testing.T, query string, input map[string]any, hint string) *http.Request {
	t.Helper()
	request := policy.Request{Query: query}
	if input != nil {
		request.Variables = map[string]any{"input": input}
	}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, strings.NewReader(string(body)))
	req.Header.Set(wire.HostHeader, wire.APIHost)
	req.Header.Set(wire.MethodHeader, http.MethodPost)
	req.Header.Set(wire.TargetHeader, "/graphql")
	req.Header.Set(wire.ModeHeader, wire.ScopedReads)
	if hint != "" {
		req.Header.Set(wire.GraphTargetHeader, hint)
	}
	return req
}

func TestScopedPREdit(t *testing.T) {
	const slug = "acme/widgets"
	const pr = `{"number":42,"node_id":"PR42","pull_request":{"url":"fixture"}}`
	const edited = `{"number":42,"node_id":"PR42"}`
	const hint = slug + ":github.pr.view:42"
	pinned := fmt.Sprintf("/repositories/%d", githubrepo.ID(slug))
	mgr := newLiveManager(t)
	writer := grantLive(t, mgr, enrollGitHub(t, mgr), [2]string{githubpolicy.PermPullRequestsWrite, slug})
	reader := grantLive(t, mgr, enrollGitHub(t, mgr), [2]string{githubpolicy.PermPullRequestsRead, slug})

	for _, tc := range []struct {
		name, hint, item, reply string
		input                   map[string]any
		readOnly                bool
		status                  int
		patch                   string
	}{
		{name: "title and body", input: map[string]any{"pullRequestId": "PR42", "title": "New", "body": "Text"}, status: 200, patch: `{"body":"Text","title":"New"}`},
		{name: "title", input: map[string]any{"pullRequestId": "PR42", "title": "New"}, status: 200, patch: `{"title":"New"}`},
		{name: "clear body", input: map[string]any{"pullRequestId": "PR42", "body": ""}, status: 200, patch: `{"body":""}`},
		{name: "read grant", input: map[string]any{"pullRequestId": "PR42", "title": "New"}, readOnly: true, status: 403},
		{name: "nothing to edit", input: map[string]any{"pullRequestId": "PR42"}, status: 403},
		{name: "no target", input: map[string]any{"title": "New", "body": "Text"}, status: 400},
		{name: "blank title", input: map[string]any{"pullRequestId": "PR42", "title": " "}, status: 400},
		{name: "null body", input: map[string]any{"pullRequestId": "PR42", "title": "New", "body": nil}, status: 400},
		{name: "base", input: map[string]any{"pullRequestId": "PR42", "title": "New", "baseRefName": "release"}, status: 403},
		{name: "state", input: map[string]any{"pullRequestId": "PR42", "title": "New", "state": "CLOSED"}, status: 403},
		{name: "maintainer access", input: map[string]any{"pullRequestId": "PR42", "title": "New", "maintainerCanModify": true}, status: 403},
		{name: "labels", input: map[string]any{"pullRequestId": "PR42", "title": "New", "labelIds": []string{"L1"}}, status: 403},
		{name: "issue hint", hint: slug + ":github.issue.view:42", input: map[string]any{"pullRequestId": "PR42", "title": "New"}, status: 400},
		{name: "ungranted repository", hint: "acme/other:github.pr.view:42", input: map[string]any{"pullRequestId": "PR42", "title": "New"}, status: 403},
		{name: "other pull request", input: map[string]any{"pullRequestId": "PR43", "title": "New"}, status: 403},
		{name: "issue", input: map[string]any{"pullRequestId": "PR42", "title": "New"}, item: `{"number":42,"node_id":"PR42"}`, status: 403},
		{name: "renumbered", input: map[string]any{"pullRequestId": "PR42", "title": "New"}, item: strings.Replace(pr, "42", "43", 1), status: 403},
		{name: "unconfirmed", input: map[string]any{"pullRequestId": "PR42", "title": "New"}, reply: `{"number":43,"node_id":"PR43"}`, status: 502, patch: `{"title":"New"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var patch string
			svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch r.Method + " " + r.URL.Path {
				case "GET " + pinned + "/issues/42":
					item := pr
					if tc.item != "" {
						item = tc.item
					}
					return jsonResponse(r, http.StatusOK, json.RawMessage(item)), nil
				case "PATCH " + pinned + "/pulls/42":
					body, _ := io.ReadAll(r.Body)
					if patch != "" {
						t.Error("the edit was sent twice")
					}
					var fields map[string]string
					if err := json.Unmarshal(body, &fields); err != nil {
						t.Error(err)
					}
					sorted, _ := json.Marshal(fields)
					patch = string(sorted)
					reply := edited
					if tc.reply != "" {
						reply = tc.reply
					}
					return jsonResponse(r, http.StatusOK, json.RawMessage(reply)), nil
				}
				t.Errorf("unexpected upstream request %s %s", r.Method, r.URL.Path)
				return jsonResponse(r, http.StatusNotFound, nil), nil
			})}))
			t.Cleanup(svc.CloseIdleConnections)
			target, identity := hint, writer.identity
			if tc.hint != "" {
				target = tc.hint
			}
			if tc.readOnly {
				identity = reader.identity
			}
			reply := httptest.NewRecorder()
			svc.serveProxy(reply, scopedGraphRequest(t, nativePREdit, tc.input, target), identity)
			if reply.Code != tc.status || patch != tc.patch {
				t.Fatalf("HTTP %d with edit %q, want %d with %q: %s", reply.Code, patch, tc.status, tc.patch, reply.Body)
			}
			const want = `{"data":{"updatePullRequest":{"__typename":"UpdatePullRequestPayload"}}}`
			if tc.status == http.StatusOK && reply.Body.String() != want {
				t.Fatalf("reply %s, want %s", reply.Body, want)
			}
		})
	}
}

// GitHub refuses a whole query over team fields its token has no scope for,
// even when the pull request has no requested team.
func TestScopedPRReadWithoutTeamScope(t *testing.T) {
	const slug = "acme/widgets"
	id := githubrepo.ID(slug)
	binding := map[string]any{"gwProxyRepositoryID": id, "gwProxyRepositoryName": slug}
	mgr := newLiveManager(t)
	root := grantLive(t, mgr, enrollGitHub(t, mgr), [2]string{githubpolicy.PermPullRequestsRead, slug})
	const reviewers = `reviewRequests(first:5){nodes{requestedReviewer{__typename ...on User{login name} ...on Team{organization{login} name slug}}}}`
	const user = `{"requestedReviewer":{"__typename":"User","login":"octo","name":"Octo"}}`
	for _, tc := range []struct {
		name, selection string
		scopes          []string
		refuseAll       bool
		status, queries int
		want            string
	}{
		{"with scope", "title " + reviewers, []string{"repo", "read:org"}, false, 200, 1,
			`{"nodes":[` + user + `,{"requestedReviewer":{"__typename":"Team","name":"Core","organization":{"login":"acme"},"slug":"core"}}]}`},
		{"without scope", "title " + reviewers, []string{"repo"}, false, 200, 2,
			`{"nodes":[` + user + `,{"requestedReviewer":{"__typename":"Team"}}]}`},
		{"refused again", "title " + reviewers, []string{"repo"}, true, 403, 2, "lacks an OAuth scope"},
		{"no team fields to drop", "title", []string{"repo"}, true, 403, 1, "lacks an OAuth scope"},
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
				if tc.refuseAll {
					return jsonResponse(r, http.StatusOK, map[string]any{"errors": []any{map[string]any{"type": "INSUFFICIENT_SCOPES", "message": "private detail"}}}), nil
				}
				if refusal, refused := githubscopes.Refusal(request.Query, tc.scopes...); refused {
					return jsonResponse(r, http.StatusOK, refusal), nil
				}
				team := map[string]any{"gwProxyType": "Team", "__typename": "Team"}
				if strings.Contains(request.Query, "slug") {
					team["organization"], team["gwProxyTeamName"], team["slug"] = map[string]any{"login": "acme"}, "Core", "core"
				}
				pr := map[string]any{"title": "Fixture", "gwProxyItemRepository": binding, "reviewRequests": map[string]any{"nodes": []any{
					map[string]any{"requestedReviewer": map[string]any{"gwProxyType": "User", "__typename": "User", "login": "octo", "name": "Octo"}},
					map[string]any{"requestedReviewer": team},
				}}}
				return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"repository": map[string]any{
					"gwProxyRepositoryID": id, "gwProxyRepositoryName": slug, "pullRequest": pr,
				}}}), nil
			})}))
			t.Cleanup(svc.CloseIdleConnections)
			reply := httptest.NewRecorder()
			query := `query PullRequestByNumber{repository(owner:"acme",name:"widgets"){pullRequest(number:42){` + tc.selection + `}}}`
			svc.serveProxy(reply, scopedGraphRequest(t, query, nil, ""), root.identity)
			body := reply.Body.String()
			if reply.Code != tc.status || queries != tc.queries || !strings.Contains(body, tc.want) || strings.Contains(body, "gwProxy") || strings.Contains(body, "private detail") {
				t.Fatalf("HTTP %d after %d queries: %s", reply.Code, queries, body)
			}
			if tc.status == http.StatusForbidden && reply.Header().Get(wire.ErrorHeader) != errcode.UpstreamForbidden.String() {
				t.Fatalf("error code %q", reply.Header().Get(wire.ErrorHeader))
			}
		})
	}
}

// bx sends the hint of the previous read with every GraphQL request. A query is
// then also tried as a mutation, which must not lose the refused field.
func TestScopedRefusalNamesField(t *testing.T) {
	const slug = "acme/widgets"
	mgr := newLiveManager(t)
	reader := grantLive(t, mgr, enrollGitHub(t, mgr), [2]string{githubpolicy.PermPullRequestsRead, slug})
	svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Errorf("a refused read reached GitHub: %s %s", r.Method, r.URL.Path)
		return jsonResponse(r, http.StatusNotFound, nil), nil
	})}))
	t.Cleanup(svc.CloseIdleConnections)
	const plain = "This GitHub operation is not supported with scoped grants."
	for _, tc := range []struct{ query, hint, want string }{
		{`{repository(owner:"acme",name:"widgets"){pullRequest(number:42){clientAlias:timelineItems(first:1){totalCount}}}}`, "", plain + " Unsupported field: PullRequest.timelineItems."},
		{`{repository(owner:"acme",name:"widgets"){pullRequest(number:42){clientAlias:timelineItems(first:1){totalCount}}}}`, slug + ":github.pr.view:42", plain + " Unsupported field: PullRequest.timelineItems."},
		{`{repository(owner:"acme",name:"widgets"){pullRequest(number:42){clientAlias:closingIssuesReferences(first:2){totalCount}}}}`, "", "invalid GitHub request: PullRequest.closingIssuesReferences accepts only the argument first: 100"},
		{`mutation{mergePullRequest(input:{pullRequestId:"PR42"}){clientMutationId}}`, slug + ":github.pr.view:42", plain},
	} {
		reply := httptest.NewRecorder()
		svc.serveProxy(reply, scopedGraphRequest(t, tc.query, nil, tc.hint), reader.identity)
		status := http.StatusForbidden
		if strings.HasPrefix(tc.want, "invalid") {
			status = http.StatusBadRequest
		}
		if reply.Code != status || !strings.Contains(reply.Body.String(), `"`+tc.want+`"`) {
			t.Errorf("%s with hint %q: HTTP %d %s, want %q", tc.query, tc.hint, reply.Code, reply.Body, tc.want)
		}
	}
}

// The routing hint repeats response data, so it needs the redaction and the
// field checks that the body gets.
func TestScopedPRListHint(t *testing.T) {
	const slug = "acme/widgets"
	id := githubrepo.ID(slug)
	binding := map[string]any{"gwProxyRepositoryID": id, "gwProxyRepositoryName": slug}
	mgr := newLiveManager(t)
	reader := grantLive(t, mgr, enrollGitHub(t, mgr), [2]string{githubpolicy.PermPullRequestsRead, slug})
	for _, tc := range []struct{ name, fields, value, want string }{
		{"branch lookup", "number,id", "PR_7", slug + ":github.pr.list:7.PR_7"},
		{"token", "number,id", liveGitHubToken, slug + ":github.pr.list:7.[redacted]"},
		{"aliased title", "number,id:title", "Title", slug + ":github.pr.list:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet {
					return jsonResponse(r, http.StatusOK, map[string]any{"id": id, "full_name": slug, "node_id": "R_widgets"}), nil
				}
				return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"repository": map[string]any{
					"gwProxyRepositoryID": id, "gwProxyRepositoryName": slug,
					"pullRequests": map[string]any{"nodes": []any{map[string]any{"number": 7, "id": tc.value, "gwProxyItemRepository": binding}}},
				}}}), nil
			})}))
			t.Cleanup(svc.CloseIdleConnections)
			reply := httptest.NewRecorder()
			query := `fragment pr on PullRequest{` + tc.fields + `}query PullRequestForBranch{repository(owner:"acme",name:"widgets"){pullRequests(headRefName:"dev",first:30){nodes{...pr}}}}`
			svc.serveProxy(reply, scopedGraphRequest(t, query, nil, ""), reader.identity)
			if hint := reply.Header().Get(wire.GraphTargetHeader); reply.Code != http.StatusOK || hint != tc.want {
				t.Fatalf("HTTP %d with hint %q, want %q: %s", reply.Code, hint, tc.want, reply.Body)
			}
			if strings.Contains(reply.Body.String(), liveGitHubToken) {
				t.Fatalf("the body has the token: %s", reply.Body)
			}
		})
	}
}
