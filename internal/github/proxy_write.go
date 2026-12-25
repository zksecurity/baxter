package github

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/ghproxy/policy"
	"github.com/zksecurity/baxter/internal/ghproxy/wire"
	"github.com/zksecurity/baxter/internal/strictjson"
)

// The input fields of each GraphQL write that Baxter supports. Any other field
// can need broader access.
var writeFields = map[policy.Operation][]string{
	policy.IssueCreate:        {"repositoryId", "title", "body"},
	policy.PullRequestCreate:  {"repositoryId", "title", "body", "headRefName", "baseRefName", "draft", "maintainerCanModify"},
	policy.IssueComment:       {"subjectId", "body"},
	policy.PullRequestComment: {"subjectId", "body"},
	policy.PullRequestEdit:    {"pullRequestId", "title", "body"},
}

// checkWrite returns ErrInvalid for a bad value of a supported field, even next
// to an unsupported one, and ErrUnmapped if only an unsupported field is wrong.
func checkWrite(p *policy.Write) error {
	if p.Operation == policy.WorkflowDispatch || p.Operation == policy.RunRerun {
		return nil // PlanAction checked them
	}
	fields, ok := writeFields[p.Operation]
	if !ok {
		return policy.ErrUnmapped
	}
	invalid := func(reason string) error { return &policy.ReasonError{Err: policy.ErrInvalid, Reason: reason} }
	text := make(map[string]string)
	unsupported := false
	for name, value := range p.Input {
		if !slices.Contains(fields, name) {
			unsupported = true
			continue
		}
		switch name {
		case "draft", "maintainerCanModify":
			_, ok = value.(bool)
		default:
			text[name], ok = value.(string)
		}
		if !ok {
			return invalid("an input field has the wrong type")
		}
	}
	title, hasTitle := text["title"]
	body, hasBody := text["body"]
	if text[fields[0]] == "" {
		return invalid("the input names no target")
	}
	create := p.Operation == policy.IssueCreate || p.Operation == policy.PullRequestCreate
	if (create || hasTitle) && !validTitle(title) {
		return invalid("the title is empty, too long or has control characters")
	}
	switch p.Operation {
	case policy.IssueCreate:
		if !hasBody {
			return invalid("the body is missing")
		}
	case policy.IssueComment, policy.PullRequestComment:
		if strings.TrimSpace(body) == "" {
			return invalid("the body is empty")
		}
	case policy.PullRequestCreate:
		if ValidateBranch(text["baseRefName"]) != nil {
			return invalid("the base is not a valid branch name")
		}
		head := text["headRefName"]
		if owner, branch, fork := strings.Cut(head, ":"); fork && owner != "" {
			// gh names the head of a fork as owner:branch.
			head, unsupported = branch, true
		}
		if ValidateBranch(head) != nil {
			return invalid("the head is not a valid branch name")
		}
	case policy.PullRequestEdit:
		// gh sends an edit without fields when it changes something else
		// next, such as reviewers. That does need broader access.
		unsupported = unsupported || !hasTitle && !hasBody
	}
	if unsupported {
		return policy.ErrUnmapped
	}
	return nil
}

// writeRejection answers a write that GitHub refused for certain, so that it
// changed nothing. Any other failure returns false and stays unconfirmed: the
// write may have happened. GitHub's own text is not passed on.
func writeRejection(w http.ResponseWriter, op policy.Operation, err error) (int, bool) {
	var upstream *APIError
	status := 0
	if errors.Is(err, policy.ErrNotFound) {
		status = http.StatusNotFound
	} else if errors.As(err, &upstream) {
		if upstream.RateLimited {
			return proxyRateLimited(w, upstream.RetryAfter), true
		}
		status = upstream.StatusCode
	}
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		message := "GitHub rejected the write as invalid and changed nothing."
		switch op {
		case policy.PullRequestCreate:
			message += " Check that both branches are on GitHub, that the head has commits the base lacks, and that they have no open pull request."
		case policy.WorkflowDispatch:
			message += " Check that the workflow accepts a manual run on this ref with these inputs."
		case policy.IssueCreate, policy.IssueComment, policy.PullRequestComment, policy.PullRequestEdit:
			message += " Check the length of the title and the body (at most 65536 characters)."
		}
		return proxyRefusal(w, http.StatusUnprocessableEntity, errcode.UpstreamRejected, message), true
	case http.StatusUnauthorized:
		return proxyRefusal(w, http.StatusForbidden, errcode.UpstreamForbidden, "GitHub rejected Baxter's GitHub credential and changed nothing. Ask the operator to check it."), true
	case http.StatusForbidden:
		if op == policy.RunRerun {
			return proxyRefusal(w, http.StatusForbidden, errcode.UpstreamForbidden, "GitHub refused the rerun and changed nothing: the run may still be in progress or be too old, or Baxter's GitHub credential may lack the permission."), true
		}
		p := upstreamForbiddenProblem()
		return proxyRefusal(w, p.Status, p.Code, p.Message), true
	case http.StatusNotFound, http.StatusGone:
		return proxyRefusal(w, http.StatusNotFound, errcode.NotFound, "GitHub did not find the target of the write and changed nothing."), true
	}
	return 0, false
}

type graphWriteError struct {
	Type string `json:"type"`
	Path []any  `json:"path"`
}

// rejectedCreate converts the errors of a GraphQL creation, or returns nil if
// they do not prove that GitHub created nothing. The caller checked that the
// mutation returned null. An error of a field below it, or of a type that
// GitHub also uses for its own failures, can follow a creation that happened.
func rejectedCreate(key string, errs []graphWriteError, header http.Header) error {
	var rejected error
	for _, e := range errs {
		atMutation := len(e.Path) == 1 && e.Path[0] == key
		var err error
		switch {
		// GitHub checks these two before it runs a query, without a path.
		case e.Type == "RATE_LIMITED" && (atMutation || len(e.Path) == 0):
			err = graphRateLimit(header)
		case e.Type == "INSUFFICIENT_SCOPES" && (atMutation || len(e.Path) == 0), e.Type == "FORBIDDEN" && atMutation:
			err = &APIError{StatusCode: http.StatusForbidden}
		case e.Type == "UNPROCESSABLE" && atMutation:
			err = &APIError{StatusCode: http.StatusUnprocessableEntity}
		case e.Type == "NOT_FOUND" && atMutation:
			err = policy.ErrNotFound
		default:
			return nil
		}
		if rejected == nil {
			rejected = err
		}
	}
	return rejected
}

// GraphTargetHeader is a routing hint, never evidence. Verify the node against
// the numeric repository before sending a mutation. Comments and edits use the
// pinned item route so a transferred issue cannot carry the write to another repo.
func (s *Service) serveScopedWrite(ctx context.Context, w http.ResponseWriter, base, token string, auth *credservice.AuthorizationResult, p *policy.Write, audit *scopedAudit) int {
	root := repositoryPath(auth.RepoID)
	slug := p.Grant.Target.String()
	fail := func() int {
		audit.result = "upstream_error"
		return proxyRefusal(w, http.StatusBadGateway, errcode.UpstreamError, "GitHub write could not be confirmed. Check GitHub before retrying.")
	}
	rejected := func(err error) (int, bool) {
		status, ok := writeRejection(w, p.Operation, err)
		if ok {
			audit.result = "upstream_rejected"
		}
		return status, ok
	}
	mismatch := func(err error) int {
		var upstream *APIError
		if errors.As(err, &upstream) && upstream.RateLimited {
			audit.result = "upstream_error"
			return proxyRateLimited(w, upstream.RetryAfter)
		}
		return proxyRefusal(w, http.StatusForbidden, errcode.RepositoryIdentityChanged, "GitHub write target could not be verified.")
	}
	path := append(root, p.Suffix...)
	method, status := http.MethodPost, http.StatusCreated
	var payload any
	switch p.Operation {
	case policy.WorkflowDispatch:
		current, _, err := s.githubConfig()
		if err != nil || !p.Dispatch.Allowed(current.Repos[slug], p.Suffix[2]) {
			return scopedPlanRefusal(w, policy.ErrDispatchDenied)
		}
		payload = p.Dispatch
		status = http.StatusNoContent
		if p.Dispatch.ReturnDetails {
			status = http.StatusOK
		}
	case policy.RunRerun:
	case policy.IssueCreate, policy.PullRequestCreate:
		if p.Operation == policy.PullRequestCreate {
			if err := s.checkPRBaseAllowed(auth, "pr_create", slug, p.Input["baseRefName"].(string)); err != nil {
				return s.baseRefusal(w, slug, err)
			}
		}
		meta, _, err := s.scopedUpstream(ctx, base, token, http.MethodGet, root, nil, nil)
		var repo struct {
			ID   int64  `json:"id"`
			Name string `json:"full_name"`
			Node string `json:"node_id"`
		}
		if err != nil || strictjson.Unmarshal(meta, &repo) != nil || repo.ID != auth.RepoID || !strings.EqualFold(repo.Name, slug) || repo.Node != p.Input["repositoryId"] {
			return mismatch(err)
		}
		path = []string{"graphql"}
		payload = policy.Request{Query: p.Query, Variables: map[string]any{"input": p.Input}}
		status = http.StatusOK
	case policy.IssueComment, policy.PullRequestComment, policy.PullRequestEdit:
		subject := p.Input["subjectId"]
		if p.Operation == policy.PullRequestEdit {
			subject = p.Input["pullRequestId"]
		}
		path = append(root, "issues", p.Number)
		meta, _, err := s.scopedUpstream(ctx, base, token, http.MethodGet, path, nil, nil)
		var item struct {
			ghIssue
			Node string `json:"node_id"`
		}
		if err != nil || strictjson.Unmarshal(meta, &item) != nil || strconv.Itoa(item.Number) != p.Number || item.Node != subject || item.isPullRequest() != (p.Operation != policy.IssueComment) {
			return mismatch(err)
		}
		if p.Operation == policy.PullRequestEdit {
			edit := maps.Clone(p.Input)
			delete(edit, "pullRequestId")
			method, path, payload, status = http.MethodPatch, append(root, "pulls", p.Number), edit, http.StatusOK
			break
		}
		path = append(path, "comments")
		payload = map[string]any{"body": p.Input["body"]}
	default:
		return scopedPlanRefusal(w, policy.ErrUnmapped)
	}
	var body []byte
	if payload != nil {
		var err error
		body, err = strictjson.Marshal(payload)
		if err != nil {
			return scopedPlanRefusal(w, policy.ErrInvalid)
		}
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return proxyGrantRefusal(w, err)
	}
	data, header, err := s.scopedExchange(ctx, base, token, method, path, nil, body, status)
	if isAuthEnded(auth) {
		return fail()
	}
	if err != nil {
		if status, ok := rejected(err); ok {
			return status
		}
		return fail()
	}
	switch p.Operation {
	case policy.IssueComment, policy.PullRequestComment:
		var c ghComment
		if strictjson.Unmarshal(data, &c) != nil || c.HTMLURL == "" {
			return fail()
		}
		data, err = strictjson.Marshal(map[string]any{"data": map[string]any{"addComment": map[string]any{"commentEdge": map[string]any{"node": map[string]string{"url": c.HTMLURL}}}}})
		status = http.StatusOK
	case policy.PullRequestEdit:
		var pr struct {
			Number int    `json:"number"`
			Node   string `json:"node_id"`
		}
		if strictjson.Unmarshal(data, &pr) != nil || strconv.Itoa(pr.Number) != p.Number || pr.Node != p.Input["pullRequestId"] {
			return fail()
		}
		data = []byte(`{"data":{"updatePullRequest":{"__typename":"UpdatePullRequestPayload"}}}`)
	case policy.IssueCreate, policy.PullRequestCreate:
		key, item := "createIssue", "issue"
		if p.Operation == policy.PullRequestCreate {
			key, item = "createPullRequest", "pullRequest"
		}
		var reply struct {
			Data map[string]map[string]struct {
				ID  string `json:"id"`
				URL string `json:"url"`
			} `json:"data"`
			Errors []graphWriteError `json:"errors"`
		}
		if strictjson.Unmarshal(data, &reply) != nil {
			return fail()
		}
		if len(reply.Errors) > 0 {
			if reply.Data[key] == nil {
				if status, ok := rejected(rejectedCreate(key, reply.Errors, header)); ok {
					return status
				}
			}
			return fail()
		}
		result := reply.Data[key][item]
		if result.ID == "" || result.URL == "" {
			return fail()
		}
		data, err = strictjson.Marshal(map[string]any{"data": map[string]any{key: map[string]any{item: result}}})
	case policy.RunRerun:
		data = []byte("{}")
	case policy.WorkflowDispatch:
		if status == http.StatusOK {
			var details struct {
				ID      int64  `json:"workflow_run_id"`
				RunURL  string `json:"run_url"`
				HTMLURL string `json:"html_url"`
			}
			if strictjson.Unmarshal(data, &details) != nil || details.ID <= 0 {
				return fail()
			}
			endpoint := fmt.Sprintf("%s/actions/runs/%d", slug, details.ID)
			details.HTMLURL = "https://github.com/" + endpoint
			details.RunURL = "https://api.github.com/repos/" + endpoint
			data, err = strictjson.Marshal(details)
		} else {
			data = nil
		}
	}
	if err != nil {
		return fail()
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	audit.status, audit.result = status, "complete"
	if len(data) > 0 {
		if _, err = fmt.Fprint(w, wire.NewRedactor(token).String(string(data))); err != nil {
			audit.result = "interrupted"
		}
	}
	return status
}

// baseRefusal names the bases that the operator allows. The refused base is
// the client's text and stays out of the message.
func (s *Service) baseRefusal(w http.ResponseWriter, slug string, err error) int {
	cfg, _, cfgErr := s.githubConfig()
	if cfgErr != nil || !errors.Is(err, ErrPolicyDenied) {
		return scopedPlanRefusal(w, policy.ErrUnmapped)
	}
	allowed := strings.Join(cfg.Repos[slug].AllowedBases, ", ")
	if allowed == "" {
		allowed = "none"
	}
	return scopedPlanRefusal(w, &policy.ReasonError{Err: policy.ErrUnmapped, Reason: "The base branch is not allowed. Allowed bases: " + allowed + "."})
}
