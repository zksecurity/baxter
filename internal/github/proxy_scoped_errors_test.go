package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/ghproxy/policy"
	"github.com/zksecurity/baxter/internal/ghproxy/wire"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

const (
	nativeIssueCreate = `mutation IssueCreate($input:CreateIssueInput!){createIssue(input:$input){issue{id url}}}`
	nativePRCreate    = `mutation PullRequestCreate($input:CreatePullRequestInput!){createPullRequest(input:$input){pullRequest{id url}}}`
	nativeComment     = `mutation CommentCreate($input:AddCommentInput!){addComment(input:$input){commentEdge{node{url}}}}`
)

func scopedRequest(t *testing.T, method, target, body string) *http.Request {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, strings.NewReader(body))
	req.Header.Set(wire.HostHeader, wire.APIHost)
	req.Header.Set(wire.MethodHeader, method)
	req.Header.Set(wire.TargetHeader, target)
	req.Header.Set(wire.ModeHeader, wire.ScopedReads)
	return req
}

// Under an intent that could approve github:api, a malformed or denied form
// of a supported operation must not lead to that decision.
func TestMalformedRequestNeverReachesPolicyAgent(t *testing.T) {
	const slug = "acme/widgets"
	const issue, pr = slug + ":gh.issue.view:7", slug + ":gh.pr.view:17"
	const title, noBody = "the title is empty, too long or has control characters", "the body is empty"
	const noTarget = "Baxter found no matching item or repository in what this command read before"
	const denied = "not supported with scoped grants. The operator's rules do not allow this workflow, ref and inputs."
	graph := func(query, hint string, input map[string]any) *http.Request {
		return scopedGraphRequest(t, query, input, hint)
	}
	post := func(path, body string) *http.Request { return scopedRequest(t, http.MethodPost, path, body) }
	get := func(path string) *http.Request { return scopedRequest(t, http.MethodGet, path, "") }
	const actions = "/repos/" + slug + "/actions/"
	const dispatch = `{"ref":"dev","inputs":{}}`
	type input = map[string]any
	full := grants.Pair{Permission: githubpolicy.PermAPI}
	for name, tc := range map[string]struct {
		req    *http.Request
		status int
		want   string
	}{
		"blank comment":          {graph(nativeComment, issue, input{"subjectId": "I7", "body": " "}), 400, noBody},
		"empty comment":          {graph(nativeComment, pr, input{"subjectId": "PR_17", "body": ""}), 400, noBody},
		"tab in edited title":    {graph(nativePREdit, pr, input{"pullRequestId": "PR_17", "title": "a\tb"}), 400, title},
		"empty edited title":     {graph(nativePREdit, pr, input{"pullRequestId": "PR_17", "title": ""}), 400, title},
		"empty issue title":      {graph(nativeIssueCreate, issue, input{"repositoryId": "R_widgets", "title": "", "body": ""}), 400, title},
		"long PR title":          {graph(nativePRCreate, pr, input{"repositoryId": "R_widgets", "title": strings.Repeat("a", 1025), "headRefName": "feat/hmac", "baseRefName": "dev"}), 400, title},
		"bad title with label":   {graph(nativeIssueCreate, issue, input{"repositoryId": "R_widgets", "title": "", "body": "", "labelIds": []string{"L"}}), 400, title},
		"bad base":               {graph(nativePRCreate, pr, input{"repositoryId": "R_widgets", "title": "HMAC", "headRefName": "feat/hmac", "baseRefName": "a..b"}), 400, "the base is not a valid branch name"},
		"bad head":               {graph(nativePRCreate, pr, input{"repositoryId": "R_widgets", "title": "HMAC", "headRefName": "a b", "baseRefName": "dev"}), 400, "the head is not a valid branch name"},
		"number as body":         {graph(nativeComment, issue, input{"subjectId": "I7", "body": 7}), 400, "an input field has the wrong type"},
		"comment without target": {graph(nativeComment, issue, input{"body": "Text"}), 400, "the input names no target"},
		"comment without hint":   {graph(nativeComment, "", input{"subjectId": "I7", "body": "Text"}), 400, noTarget},
		"edit after issue":       {graph(nativePREdit, issue, input{"pullRequestId": "PR_17", "title": "New"}), 400, noTarget},
		"page without hint":      {graph(nativePRCommentPage, "", nil), 400, noTarget},
		"reserved alias":         {graph(`{repository(owner:"acme",name:"widgets"){issue(number:7){gwProxyType:title}}}`, "", nil), 400, "names that start with gwProxy are reserved"},
		"renames":                {graph(`{repository(owner:"acme",name:"widgets",followRenames:false){name}}`, "", nil), 400, "followRenames is not supported"},
		"directive":              {graph(`{repository(owner:"acme",name:"widgets"){name @include(if:true)}}`, "", nil), 403, "Policy refused query repository.name"},
		"no JSON":                {post("/graphql", "{"), 400, "invalid GitHub request"},
		"GraphQL with query":     {post("/graphql?a=b", "{}"), 400, "invalid GitHub request"},
		"rerun with query":       {post(actions+"runs/43/rerun?a=b", ""), 400, "invalid GitHub request"},
		"rerun with escape":      {post(actions+"runs/%34%33/rerun", ""), 400, "invalid GitHub request"},
		"rerun of bad ID":        {post(actions+"runs/043/rerun", ""), 400, "invalid GitHub request"},
		"rerun with slash":       {post(actions+"runs/43/rerun/", ""), 400, "invalid GitHub request"},
		"rerun with bad options": {post(actions+"runs/43/rerun", "x"), 400, "the rerun options are not a JSON object"},
		"rerun in lower case":    {scopedRequest(t, "post", actions+"runs/43/rerun", ""), 400, "Invalid GitHub proxy request"},
		"too large":              {post("/graphql", strings.Repeat(" ", maxScopedRequestBytes+1)), 413, "The GitHub request is over Baxter's limit of 512 KiB."},
		"too many values":        {post("/graphql", `{"query":"x","variables":{"a":[`+strings.Repeat("0,", maxScopedRequestTokens)+`0]}}`), 400, "invalid GitHub request"},
		"dispatch outside rules": {post(actions+"workflows/45/dispatches", `{"ref":"main","inputs":{}}`), 403, denied},
		"dispatch by file name":  {post(actions+"workflows/checks.yml/dispatches", dispatch), 403, denied},
		"dispatch by repo ID":    {post("/repositories/11/actions/workflows/45/dispatches", dispatch), 403, denied},
		"dispatch with query":    {post(actions+"workflows/45/dispatches?a=b", dispatch), 403, denied},
		"dispatch with slash":    {post(actions+"workflows/45/dispatches/", dispatch), 403, denied},
		"dispatch with slashes":  {post("/repos/"+slug+"/actions//workflows/45/dispatches", dispatch), 403, denied},
		"dispatch with escape":   {post(actions+"workflows/%34%35/dispatches", dispatch), 403, denied},
		"bad dispatch":           {post(actions+"workflows/45/dispatches", `{"ref":7}`), 400, "invalid GitHub request"},
		"GET with body":          {scopedRequest(t, http.MethodGet, "/repos/"+slug, "x"), 400, "invalid GitHub request"},
		"empty query":            {get("/repos/" + slug + "?"), 400, "invalid GitHub request"},
		"read with slash":        {get(actions + "runs/43/jobs/"), 400, "the path is not in the expected form"},
		"read with escape":       {get("/repos/" + slug + "/releases%2Flatest"), 400, "the path is not in the expected form"},
		"run of bad ID":          {get(actions + "runs/x"), 400, "the path has an invalid ID"},
		"bad tag":                {get("/repos/" + slug + "/releases/tags/a..b"), 400, "the release tag is not valid"},
		"short commit":           {get(actions + "runs?head_sha=bbbbbbb"), 400, "the commit filter is not a full commit SHA of 40 characters"},
		"user @me":               {get(actions + "runs?actor=%40me"), 400, "the user filter must be a login name, not @me"},
		"bad and unknown filter": {get(actions + "runs?actor=%40me&unknown=1"), 400, "the user filter must be a login name, not @me"},
	} {
		t.Run(name, func(t *testing.T) {
			svc, mgr, identity, deciderCalls := newScopedIntentProxy(t, slug)
			reply := httptest.NewRecorder()
			svc.serveProxy(reply, tc.req, identity)
			var refusal struct{ Error struct{ Message string } }
			if err := json.Unmarshal(reply.Body.Bytes(), &refusal); err != nil || reply.Code != tc.status || !strings.Contains(refusal.Error.Message, tc.want) {
				t.Errorf("HTTP %d %s, want %d with %q", reply.Code, reply.Body, tc.status, tc.want)
			}
			if deciderCalls.Load() != 0 {
				t.Error("the refusal asked for a decision")
			}
			var missing *credservice.MissingGrantError
			if _, err := mgr.Authorize(credservice.WithoutGrantActivity(t.Context()), identity, full); !errors.As(err, &missing) {
				t.Errorf("the refusal led to a full grant: %v", err)
			}
		})
	}
	svc, mgr, identity, deciderCalls := newScopedIntentProxy(t, slug)
	// Without an intent, the advice to get one is not for a malformed request.
	reply := httptest.NewRecorder()
	svc.serveProxy(reply, graph(nativeComment, issue, input{"subjectId": "I7", "body": ""}), enrollGitHub(t, mgr))
	if reply.Code != http.StatusBadRequest || !strings.Contains(reply.Body.String(), noBody) {
		t.Errorf("without an intent: HTTP %d %s", reply.Code, reply.Body)
	}
	// The same intent does approve an operation that has no scoped form.
	reply = httptest.NewRecorder()
	svc.serveProxy(reply, get("/user?test=private-query"), identity)
	if _, err := mgr.Authorize(credservice.WithoutGrantActivity(t.Context()), identity, full); reply.Code != http.StatusOK || deciderCalls.Load() != 1 || !errors.Is(err, credservice.ErrAccessDenied) {
		t.Fatalf("GET /user must not issue an unrestricted grant: HTTP %d after %d decisions, then %v", reply.Code, deciderCalls.Load(), err)
	}
}

func TestCheckWrite(t *testing.T) {
	type input = map[string]any
	pr := func(field string, value any) input {
		in := input{"repositoryId": "R", "title": "T", "body": "", "headRefName": "topic", "baseRefName": "main", "draft": true}
		in[field] = value
		return in
	}
	for _, tc := range []struct {
		op    policy.Operation
		input input
		want  error
	}{
		{policy.IssueCreate, input{"repositoryId": "R", "title": "T", "body": ""}, nil},
		{policy.IssueCreate, input{"repositoryId": "R", "title": "T"}, policy.ErrInvalid},
		{policy.IssueCreate, input{"repositoryId": "R", "title": "T", "body": "", "labelIds": []any{"L"}}, policy.ErrUnmapped},
		{policy.PullRequestCreate, pr("draft", true), nil},
		{policy.PullRequestCreate, pr("draft", "yes"), policy.ErrInvalid},
		{policy.PullRequestCreate, pr("headRefName", "octo:topic"), policy.ErrUnmapped},
		{policy.PullRequestCreate, pr("headRefName", "octo:a..b"), policy.ErrInvalid},
		{policy.PullRequestCreate, pr("headRepositoryId", "R2"), policy.ErrUnmapped},
		{policy.PullRequestEdit, input{"pullRequestId": "PR", "body": ""}, nil},
		{policy.PullRequestEdit, input{"pullRequestId": "PR"}, policy.ErrUnmapped},
		{policy.PullRequestEdit, input{"pullRequestId": "PR", "baseRefName": "dev"}, policy.ErrUnmapped},
		{policy.PullRequestComment, input{"subjectId": "PR", "body": "x", "clientMutationId": "1"}, policy.ErrUnmapped},
		{policy.RunRerun, nil, nil},
		{policy.IssueView, nil, policy.ErrUnmapped},
	} {
		if err := checkWrite(&policy.Write{Read: policy.Read{Operation: tc.op}, Input: tc.input}); !errors.Is(err, tc.want) {
			t.Errorf("%s %v: %v, want %v", tc.op, tc.input, err, tc.want)
		}
	}
}

func TestScopedWriteRejections(t *testing.T) {
	const slug = "acme/widgets"
	id := githubrepo.ID(slug)
	pinned := fmt.Sprintf("/repositories/%d", id)
	mgr := newLiveManager(t)
	writer := grantLive(t, mgr, enrollGitHub(t, mgr), [2]string{githubpolicy.PermPullRequestsWrite, slug}, [2]string{githubpolicy.PermActionsWrite, slug})
	comment := func() *http.Request {
		return scopedGraphRequest(t, nativeComment, map[string]any{"subjectId": "PR42", "body": "Text"}, slug+":gh.pr.view:42")
	}
	edit := func() *http.Request {
		return scopedGraphRequest(t, nativePREdit, map[string]any{"pullRequestId": "PR42", "body": "Text"}, slug+":gh.pr.view:42")
	}
	create := func() *http.Request {
		return scopedGraphRequest(t, nativePRCreate, map[string]any{"repositoryId": "R_widgets", "title": "T", "body": "", "headRefName": "topic", "baseRefName": "main"}, slug+":gh.pr.list:")
	}
	rerun := func() *http.Request {
		return scopedRequest(t, http.MethodPost, "/repos/"+slug+"/actions/runs/43/rerun", "")
	}
	const invalid = "GitHub rejected the write as invalid and changed nothing."
	const unconfirmed = "GitHub write could not be confirmed. Check GitHub before retrying."
	const limited = "GitHub is rate limiting Baxter's GitHub credential. Retry after 42 seconds."
	const secret = "private detail"
	graphError := func(data, fields string) string {
		return `{"data":` + data + `,"errors":[{"message":"` + secret + `",` + fields + `}]}`
	}
	const null, atCreate = `{"createPullRequest":null}`, `"path":["createPullRequest"]`
	wait := http.Header{"Retry-After": {"42"}}
	for name, tc := range map[string]struct {
		req    func() *http.Request
		header http.Header
		answer int
		body   string
		status int
		code   errcode.Code
		want   string
	}{
		"comment 422":       {comment, nil, 422, "", 422, errcode.UpstreamRejected, invalid},
		"comment 400":       {comment, nil, 400, "", 422, errcode.UpstreamRejected, invalid},
		"edit 422":          {edit, nil, 422, "", 422, errcode.UpstreamRejected, invalid},
		"comment 401":       {comment, nil, 401, "", 403, errcode.UpstreamForbidden, "rejected Baxter's GitHub credential"},
		"comment 403":       {comment, nil, 403, "", 403, errcode.UpstreamForbidden, "GitHub refused the request"},
		"rerun 403":         {rerun, nil, 403, "", 403, errcode.UpstreamForbidden, "GitHub refused the rerun and changed nothing"},
		"comment 404":       {comment, nil, 404, "", 404, errcode.NotFound, "did not find the target"},
		"comment 410":       {comment, nil, 410, "", 404, errcode.NotFound, "did not find the target"},
		"comment 429":       {comment, wait, 429, "", 429, errcode.RateLimited, limited},
		"rerun limited 403": {rerun, wait, 403, "", 429, errcode.RateLimited, limited},
		// Each of these may follow a write that happened.
		"comment 408":        {comment, nil, 408, "", 502, errcode.UpstreamError, unconfirmed},
		"comment 409":        {comment, nil, 409, "", 502, errcode.UpstreamError, unconfirmed},
		"comment 500":        {comment, nil, 500, "", 502, errcode.UpstreamError, unconfirmed},
		"rerun 503":          {rerun, wait, 503, "", 502, errcode.UpstreamError, unconfirmed},
		"comment 200":        {comment, nil, 200, "", 502, errcode.UpstreamError, unconfirmed},
		"comment 301":        {comment, nil, 301, "", 502, errcode.UpstreamError, unconfirmed},
		"unreadable success": {comment, nil, 201, "{", 502, errcode.UpstreamError, unconfirmed},
		"oversized success":  {comment, nil, 201, strings.Repeat(" ", int(maxAPIResponseBytes)+1), 502, errcode.UpstreamError, unconfirmed},

		"create unprocessable": {create, nil, 200, graphError(null, `"type":"UNPROCESSABLE",`+atCreate), 422, errcode.UpstreamRejected, "that the head has commits the base lacks"},
		"create forbidden":     {create, nil, 200, graphError(null, `"type":"FORBIDDEN",`+atCreate), 403, errcode.UpstreamForbidden, "GitHub refused the request"},
		"create not found":     {create, nil, 200, graphError(null, `"type":"NOT_FOUND",`+atCreate), 404, errcode.NotFound, "did not find the target"},
		"create limited":       {create, wait, 200, `{"errors":[{"type":"RATE_LIMITED","message":"` + secret + `"}]}`, 429, errcode.RateLimited, limited},
		"create scopes":        {create, nil, 200, `{"errors":[{"type":"INSUFFICIENT_SCOPES"}]}`, 403, errcode.UpstreamForbidden, "GitHub refused the request"},
		"create internal":      {create, nil, 200, graphError(null, `"path":["createPullRequest"]`), 502, errcode.UpstreamError, unconfirmed},
		"create unknown type":  {create, nil, 200, graphError(null, `"type":"SERVICE_UNAVAILABLE",`+atCreate), 502, errcode.UpstreamError, unconfirmed},
		"create no path":       {create, nil, 200, graphError(null, `"type":"UNPROCESSABLE"`), 502, errcode.UpstreamError, unconfirmed},
		"create below":         {create, nil, 200, graphError(null, `"type":"FORBIDDEN","path":["createPullRequest","pullRequest"]`), 502, errcode.UpstreamError, unconfirmed},
		"create with payload":  {create, nil, 200, graphError(`{"createPullRequest":{"pullRequest":null}}`, `"type":"UNPROCESSABLE",`+atCreate), 502, errcode.UpstreamError, unconfirmed},
		"create mixed": {create, nil, 200, `{"data":{"createPullRequest":null},"errors":[{"type":"UNPROCESSABLE","path":["createPullRequest"]},{"message":"` + secret + `"}]}`,
			502, errcode.UpstreamError, unconfirmed},
	} {
		t.Run(name, func(t *testing.T) {
			writes := 0
			svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch r.Method + " " + r.URL.Path {
				case "GET " + pinned:
					return jsonResponse(r, http.StatusOK, map[string]any{"id": id, "full_name": slug, "node_id": "R_widgets"}), nil
				case "GET " + pinned + "/issues/42":
					return jsonResponse(r, http.StatusOK, json.RawMessage(`{"number":42,"node_id":"PR42","pull_request":{}}`)), nil
				}
				writes++
				body := tc.body
				if body == "" {
					body = `{"message":"` + secret + `"}`
				}
				resp := jsonResponse(r, tc.answer, nil)
				resp.Body, resp.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
				for key, values := range tc.header {
					resp.Header[key] = values
				}
				return resp, nil
			})}))
			t.Cleanup(svc.CloseIdleConnections)
			reply := httptest.NewRecorder()
			svc.serveProxy(reply, tc.req(), writer.identity)
			body := reply.Body.String()
			if reply.Code != tc.status || reply.Header().Get(wire.ErrorHeader) != tc.code.String() || !strings.Contains(body, tc.want) || strings.Contains(body, secret) {
				t.Errorf("HTTP %d %s, want %d %s with %q", reply.Code, body, tc.status, tc.code, tc.want)
			}
			if wantWait := tc.status == http.StatusTooManyRequests; wantWait != (reply.Header().Get("Retry-After") == "42") {
				t.Errorf("Retry-After %q", reply.Header().Get("Retry-After"))
			}
			if writes != 1 {
				t.Errorf("%d writes reached GitHub, want 1", writes)
			}
		})
	}
}

// A limit on the lookup before a write is not a target that failed to verify.
func TestScopedReadLimits(t *testing.T) {
	const slug = "acme/widgets"
	id := githubrepo.ID(slug)
	mgr := newLiveManager(t)
	holder := grantLive(t, mgr, enrollGitHub(t, mgr), [2]string{githubpolicy.PermPullRequestsWrite, slug}, [2]string{githubpolicy.PermPullRequestsRead, slug}, [2]string{githubpolicy.PermActionsRead, slug})
	graph := func() *http.Request {
		return scopedGraphRequest(t, `{repository(owner:"acme",name:"widgets"){pullRequest(number:42){title}}}`, nil, "")
	}
	rest := func() *http.Request {
		return scopedRequest(t, http.MethodGet, "/repos/"+slug+"/actions/runs", "")
	}
	write := func() *http.Request {
		return scopedGraphRequest(t, nativeComment, map[string]any{"subjectId": "PR42", "body": "Text"}, slug+":gh.pr.view:42")
	}
	const limited = "Retry after 42 seconds."
	for name, tc := range map[string]struct {
		req    func() *http.Request
		answer int
		body   string
		status int
		want   string
	}{
		"REST limit":           {rest, 403, "{}", 429, limited},
		"GraphQL limit":        {graph, 429, "{}", 429, limited},
		"GraphQL limit in 200": {graph, 200, `{"errors":[{"type":"RATE_LIMITED"}]}`, 429, limited},
		"write lookup limit":   {write, 429, "{}", 429, limited},
		"REST too large":       {rest, 200, strings.Repeat(" ", int(maxAPIResponseBytes)+1), 502, "over Baxter's limit of 4 MiB"},
		"REST failure":         {rest, 500, "{}", 502, "GitHub scoped read failed."},
	} {
		t.Run(name, func(t *testing.T) {
			svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet && r.URL.Path == fmt.Sprintf("/repositories/%d", id) {
					return jsonResponse(r, http.StatusOK, map[string]any{"id": id, "full_name": slug, "node_id": "R_widgets"}), nil
				}
				resp := jsonResponse(r, tc.answer, nil)
				resp.Header.Set("Retry-After", "42")
				resp.Body, resp.ContentLength = io.NopCloser(strings.NewReader(tc.body)), int64(len(tc.body))
				return resp, nil
			})}))
			t.Cleanup(svc.CloseIdleConnections)
			reply := httptest.NewRecorder()
			svc.serveProxy(reply, tc.req(), holder.identity)
			if reply.Code != tc.status || !strings.Contains(reply.Body.String(), tc.want) {
				t.Errorf("HTTP %d %s, want %d with %q", reply.Code, reply.Body, tc.status, tc.want)
			}
			if tc.status == http.StatusTooManyRequests && reply.Header().Get("Retry-After") != "42" {
				t.Errorf("Retry-After %q", reply.Header().Get("Retry-After"))
			}
		})
	}
}

// gh writes <, > and & as six bytes each, the most of any character.
func TestScopedWriteLongestBody(t *testing.T) {
	const slug = "acme/widgets"
	pinned := fmt.Sprintf("/repositories/%d", githubrepo.ID(slug))
	mgr := newLiveManager(t)
	writer := grantLive(t, mgr, enrollGitHub(t, mgr), [2]string{githubpolicy.PermPullRequestsWrite, slug})
	for _, char := range []string{"<", "я", "語", "😀", "\u2028", "\""} {
		text := "x" + strings.Repeat(char, 65535)
		var sent struct{ Body string }
		svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == pinned+"/issues/42" {
				return jsonResponse(r, http.StatusOK, json.RawMessage(`{"number":42,"node_id":"PR42","pull_request":{}}`)), nil
			}
			if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
				t.Error(err)
			}
			return jsonResponse(r, http.StatusCreated, map[string]any{"html_url": "https://github.com/acme/widgets/pull/42#issuecomment-1"}), nil
		})}))
		reply := httptest.NewRecorder()
		svc.serveProxy(reply, scopedGraphRequest(t, nativeComment, map[string]any{"subjectId": "PR42", "body": text}, slug+":gh.pr.view:42"), writer.identity)
		svc.CloseIdleConnections()
		if reply.Code != http.StatusOK || sent.Body != text {
			t.Errorf("65535 of %q: HTTP %d %s", char, reply.Code, reply.Body)
		}
	}
}

// An existing full grant covers a request that is too large for a scoped one,
// and GitHub gets all of it.
func TestAPIGrantDoesNotAdmitOversizedGraphQL(t *testing.T) {
	grantor, mgr, identity, _ := newScopedIntentProxy(t, "acme/widgets")
	grantor.serveProxy(httptest.NewRecorder(), scopedRequest(t, http.MethodGet, "/user?test=private-query", ""), identity)
	body := strings.Repeat("abcdefgh", maxScopedRequestBytes/8) + "end"
	for _, length := range []int64{int64(len(body)), -1} {
		var sent string
		svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			raw, err := io.ReadAll(r.Body)
			if err != nil || r.ContentLength != length {
				t.Errorf("length %d: %v", r.ContentLength, err)
			}
			sent = string(raw)
			return jsonResponse(r, http.StatusOK, nil), nil
		})}))
		req := scopedRequest(t, http.MethodPost, "/graphql", body)
		req.ContentLength, req.ProtoMajor = length, 2 // a recorder has no HTTP/1 full duplex
		reply := httptest.NewRecorder()
		svc.serveProxy(reply, req, identity)
		svc.CloseIdleConnections()
		if reply.Code != http.StatusRequestEntityTooLarge || sent != "" {
			t.Errorf("length %d: HTTP %d with %d bytes sent: %s", length, reply.Code, len(sent), reply.Body)
		}
	}
}

// The client chooses the mode. Leaving it out must not reach the decision that
// the scoped rules prevent. GitHub's Git host has no scoped rules.
func TestClientCannotSelectAuthorizationMode(t *testing.T) {
	const slug = "acme/widgets"
	full := grants.Pair{Permission: githubpolicy.PermAPI}
	for _, mode := range []string{"", "other"} {
		for _, tc := range []struct{ method, target, body string }{
			{http.MethodPost, "/repos/" + slug + "/actions/workflows/45/dispatches", `{"ref":"main","inputs":{}}`},
			{http.MethodPost, "/graphql", "{"},
			{http.MethodGet, "/user", ""},
		} {
			svc, mgr, identity, deciderCalls := newScopedIntentProxy(t, slug)
			req := scopedRequest(t, tc.method, tc.target, tc.body)
			req.Header.Del(wire.ModeHeader)
			if mode != "" {
				req.Header.Set(wire.ModeHeader, mode)
			}
			reply := httptest.NewRecorder()
			svc.serveProxy(reply, req, identity)
			code, calls := http.StatusForbidden, int32(0)
			switch tc.target {
			case "/graphql":
				code = http.StatusBadRequest
			case "/user":
				code = http.StatusOK
				calls = 1
			}
			var missing *credservice.MissingGrantError
			if _, err := mgr.Authorize(credservice.WithoutGrantActivity(t.Context()), identity, full); !errors.As(err, &missing) || deciderCalls.Load() != calls || reply.Code != code {
				t.Errorf("%s %s with mode %q: HTTP %d, %d decisions, full grant: %v", tc.method, tc.target, mode, reply.Code, deciderCalls.Load(), err)
			}
		}
	}
}

type deniedAuthorizer struct{ Authorizer }

// Authorize denies as after a possible prompt injection: without the grant
// that is missing.
func (deniedAuthorizer) Authorize(context.Context, credservice.Identity, grants.Pair) (*credservice.AuthorizationResult, error) {
	return nil, credservice.ErrAccessDenied
}

func TestRequestDenialCannotEscalate(t *testing.T) {
	const slug = "acme/widgets"
	svc, _, identity, _ := newScopedIntentProxy(t, slug)
	svc.auth = deniedAuthorizer{svc.auth}
	for target, want := range map[string]string{
		"/repos/" + slug + "/actions/runs/43": "Run bx add github:actions:read=acme/widgets",
		"/repos/" + slug + "/actions/runs/x":  "the path has an invalid ID",
		"/repos/" + slug + "/branches":        "Baxter policy refused this request",
	} {
		reply := httptest.NewRecorder()
		svc.serveProxy(reply, scopedRequest(t, http.MethodGet, target, ""), identity)
		if !strings.Contains(reply.Body.String(), want) || strings.Contains(reply.Body.String(), githubpolicy.PermAPI) {
			t.Errorf("%s: HTTP %d %s, want %q", target, reply.Code, reply.Body, want)
		}
	}
}
