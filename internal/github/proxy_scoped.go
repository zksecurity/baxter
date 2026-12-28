package github

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/decider"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/ghproxy/policy"
	"github.com/zksecurity/baxter/internal/ghproxy/wire"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/gwcompat"
	"github.com/zksecurity/baxter/internal/logtext"
	"github.com/zksecurity/baxter/internal/strictjson"
)

const (
	// A body has at most 65,536 characters on GitHub, and gh writes a
	// character as up to six bytes. The rest is for the document and title.
	maxScopedRequestBytes  = 512 << 10
	maxScopedRequestTokens = 10000
	maxRelatedRepositories = 128
)

var (
	errScopedRequestSize  = errors.New("scoped GitHub request too large")
	errScopedResponseSize = errors.New("scoped GitHub response too large")
)

type scopedAudit struct {
	status                                  int
	repoID                                  int64
	related                                 []scopedRelatedAudit
	session, grant, path, result, operation string
	action                                  []any // for logAction
}

type scopedRelatedAudit struct {
	RepoID int64  `json:"repo_id"`
	Grant  string `json:"grant"`
}

func (s *Service) serveScopedProxy(w http.ResponseWriter, r *http.Request, identity credservice.Identity, host, method string, target *url.URL, audit *scopedAudit, forward func(*credservice.AuthorizationResult) int) int {
	ctx, cancel := context.WithTimeout(r.Context(), defaultHTTPTimeout)
	defer cancel()
	ctx, end := credservice.WithOperation(ctx)
	defer end()
	if gwcompat.Check(ctx) != nil {
		return gwcompat.Reject(w)
	}
	cfg, status := s.proxyConfig(w)
	if status != 0 {
		return status
	}
	apiBase := cfg.EffectiveAPIBaseURL()
	token := strings.TrimSpace(cfg.Token.Reveal())
	redactor := wire.NewRedactor(token)
	audit.path = logtext.EscapeHashed(redactor.String(target.EscapedPath()), 512)
	planRefusal := func(err error) int {
		if errors.Is(err, policy.ErrUnmapped) && policy.IsDispatch(target.Path) {
			err = policy.ErrDispatchDenied
		}
		// Only an unrecognized route can become a method/path request.
		// A refused or malformed known operation stays refused.
		if forward == nil || !errors.Is(err, policy.ErrUnmapped) || strings.EqualFold(target.Path, "/graphql") {
			return scopedPlanRefusal(w, err)
		}
		path := target.EscapedPath()
		if path != audit.path || len(path) > 512 {
			return scopedPlanRefusal(w, policy.ErrInvalid)
		}
		auth, authErr := s.proxyAuthorization(ctx, identity, method, host, path)
		if authErr != nil {
			if proxyCancellationOutcome(r.Context(), authErr) == "interrupted" {
				return proxyRequestInterrupted(w)
			}
			return proxyGrantRefusal(w, authErr)
		}
		return forward(auth)
	}
	if host != wire.APIHost {
		return planRefusal(policy.ErrUnmapped)
	}
	if target.ForceQuery || method != strings.ToUpper(method) {
		return planRefusal(policy.ErrInvalid)
	}

	var read policy.Read
	var graph *policy.ScopedRead
	var hint string
	var write *policy.Write
	var rest policy.REST
	var err error
	if method == http.MethodPost {
		if target.RawPath != "" || target.RawQuery != "" {
			if policy.IsScopedPost(target.Path) {
				return planRefusal(policy.ErrInvalid)
			}
			return planRefusal(policy.ErrUnmapped)
		}
		// Routes without a body-aware planner remain streaming requests.
		if !policy.IsScopedPost(target.Path) && !policy.IsDispatch(target.Path) {
			return planRefusal(policy.ErrUnmapped)
		}
		if r.ContentLength > maxScopedRequestBytes {
			return planRefusal(errScopedRequestSize)
		}
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(time.Now().Add(defaultHTTPTimeout))
		defer controller.SetReadDeadline(time.Time{})
		input, err := io.ReadAll(io.LimitReader(r.Body, maxScopedRequestBytes+1))
		if err != nil {
			return scopedPlanRefusal(w, policy.ErrInvalid)
		}
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(input), r.Body))
		if len(input) > maxScopedRequestBytes {
			return planRefusal(errScopedRequestSize)
		}
		if target.Path != "/graphql" {
			write, err = policy.PlanAction(target.EscapedPath(), input, cfg.Repos)
		} else {
			// Decoded, many small values take up to 45 times their size.
			if tooManyTokens(input) {
				return planRefusal(policy.ErrInvalid)
			}
			var request policy.Request
			if err := strictjson.Unmarshal(input, &request, jsonv2.RejectUnknownMembers(true)); err != nil {
				return planRefusal(policy.ErrInvalid)
			}
			request, err = policy.SelectOperation(request)
			if err != nil {
				return scopedPlanRefusal(w, err)
			}
			var plan *policy.GraphQL
			plan, err = policy.PlanGraphQL(request)
			if err == nil {
				hint = fmt.Sprintf("%s:%s:%s", plan.Grant.Target.String(), plan.Operation, plan.ItemNumber)
			} else if errors.Is(err, policy.ErrUnmapped) {
				// A page of an item returns no new hint, so bx keeps the
				// one it has for the next page or a mutation. A supported
				// document without a usable hint is invalid, not unmapped.
				var target string
				if hints := r.Header.Values(wire.GraphTargetHeader); len(hints) == 1 {
					target = hints[0]
				}
				planErr := err
				plan, err = policy.PlanItemPage(request, target)
				if errors.Is(err, policy.ErrUnmapped) {
					write, err = policy.PlanMutation(request, target)
				}
				if errors.Is(err, policy.ErrUnmapped) {
					err = planErr // it can name the refused field
				}
			}
			if err == nil && plan != nil {
				read = plan.Read
				graph, err = plan.Scoped()
			}
			// A registered operation retains its repository checks. An otherwise
			// unmapped document must pass a policy on every selection before it
			// can reach the token-bearing transport.
			if forward != nil && policy.CanPlanDocument(err) {
				doc, planErr := policy.PlanDocument(request)
				if planErr != nil {
					return scopedPlanRefusal(w, planErr)
				}
				canonical, planErr := json.Marshal(doc.Request)
				if planErr != nil || len(canonical) > maxScopedRequestBytes {
					return scopedPlanRefusal(w, policy.ErrInvalid)
				}
				audit.operation = "gh.graphql"
				audit.action = []any{"fields", doc.Checks.Summary()}
				graphCtx, decision := credservice.WithGraphQL(ctx, doc.Checks)
				auth, authErr := s.auth.Authorize(graphCtx, identity, grants.Pair{Permission: githubpolicy.PermGraphQL})
				if authErr != nil {
					if decision.RefusedField != "" && errors.Is(authErr, credservice.ErrAccessDenied) {
						message := "Policy refused " + doc.Checks.Kind + " " + logtext.EscapeHashed(decision.RefusedField, 300) + "."
						var missing *credservice.MissingGrantError
						if errors.As(authErr, &missing) && missing.AdviceFor(0).Ask == grantval.AskPolicy {
							message += " Submit a Datalog policy with bx request --policy <file>."
						}
						return proxyRefusal(w, http.StatusForbidden, errcode.PermissionDenied, message)
					}
					return proxyGrantRefusal(w, authErr)
				}
				r.Body = io.NopCloser(bytes.NewReader(canonical))
				r.ContentLength = int64(len(canonical))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Del("Content-Encoding")
				r.Header.Del("Content-Length")
				return forward(auth)
			}
		}
		if err != nil {
			return planRefusal(err)
		}
		if write != nil {
			if err := checkWrite(write); err != nil {
				return planRefusal(err)
			}
			read = write.Read
		}
	} else {
		if method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
			return planRefusal(policy.ErrInvalid)
		}
		rest, err = policy.PlanREST(method, target.EscapedPath(), target.RawQuery)
		if err != nil {
			return planRefusal(err)
		}
		read = rest.Read
	}
	audit.operation = string(read.Operation)
	audit.action = []any{"target", read.Grant.Target.String()}

	var workflow *decider.Workflow
	if read.Operation == policy.WorkflowDispatch {
		workflow = &decider.Workflow{ID: write.Suffix[2], Ref: write.Dispatch.Ref, Inputs: write.Dispatch.Inputs}
		audit.action = append(audit.action, "workflow", workflow.ID, "ref", workflow.Ref)
	}
	authCtx := credservice.WithGitHubOperation(ctx, string(read.Operation), workflow)
	if write != nil && workflow == nil {
		target := decider.GitHubTarget{Number: write.Number}
		switch write.Operation {
		case policy.PullRequestCreate:
			target.Head = write.Input["headRefName"].(string)
			target.Base = write.Input["baseRefName"].(string)
		case policy.RunRerun:
			target.Number = write.Suffix[2]
			target.Jobs = "all"
			if write.Suffix[3] == "rerun-failed-jobs" {
				target.Jobs = "failed"
			}
		}
		audit.action = append(audit.action, "number", target.Number, "head", target.Head, "base", target.Base, "jobs", target.Jobs)
		authCtx = credservice.WithGitHubWrite(ctx, string(write.Operation), target)
	}
	root, err := s.auth.Authorize(authCtx, identity, read.Grant)
	if err != nil {
		return scopedGrantRefusal(w, err, read.Grant)
	}
	if root.RepoID <= 0 {
		return proxyRefusal(w, http.StatusBadGateway, errcode.RepositoryIdentityChanged, "GitHub did not resolve the authorized repository.")
	}
	audit.session, audit.grant = root.SessionID, root.GrantID
	audit.repoID = root.RepoID
	ctx, unbindRoot := root.BindContext(ctx)
	defer unbindRoot()
	ctx, cancelDelivery := context.WithCancel(ctx)
	defer cancelDelivery()
	var companionUnbinds []func()
	var companionGrants []*credservice.AuthorizationResult
	defer func() {
		for _, unbind := range companionUnbinds {
			unbind()
		}
	}()
	type relatedGrant struct {
		pair grants.Pair
		id   int64
	}
	checked := make(map[relatedGrant]bool)
	relatedCtx := credservice.WithoutAutoDecide(credservice.WithKnownRepo(ctx, read.Grant.Target.String(), root.RepoID))
	authorizeRelated := func(pair grants.Pair, repoID int64) (bool, error) {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		key := relatedGrant{pair, repoID}
		if allowed, ok := checked[key]; ok {
			return allowed, nil
		}
		// A run list can check more sources. It counts only the readable ones,
		// below, so that unreadable ones cannot hide or fail the others.
		if rest.Operation != policy.RunList && len(checked) >= maxRelatedRepositories {
			return false, nil
		}
		companion, err := s.auth.Authorize(linkedRead(relatedCtx, pair), identity, pair)
		var missing *credservice.MissingGrantError
		var identityChange *credservice.RepositoryError
		if errors.As(err, &missing) || errors.As(err, &identityChange) {
			checked[key] = false
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if companion.RepoID != repoID || companion.SessionID != root.SessionID {
			checked[key] = false
			return false, nil
		}
		if len(companionGrants) >= maxRelatedRepositories {
			return false, policy.ErrListTooLong
		}
		unbind, err := companion.BindRequestCancellation(cancelDelivery)
		if err != nil {
			return false, err
		}
		companionUnbinds = append(companionUnbinds, unbind)
		companionGrants = append(companionGrants, companion)
		audit.related = append(audit.related, scopedRelatedAudit{RepoID: repoID, Grant: companion.GrantID})
		checked[key] = true
		return true, nil
	}

	if override := s.proxyOrigins[host]; override != "" {
		apiBase = override
	}
	if write != nil {
		return s.serveScopedWrite(ctx, w, apiBase, token, root, write, audit)
	}
	var data []byte
	var nextQuery string
	if graph != nil {
		readGraph := func(graph *policy.ScopedRead) ([]byte, error) {
			data, header, err := s.scopedGraph(ctx, apiBase, token, root.RepoID, read.Grant.Target.String(), graph)
			if err != nil {
				return nil, err
			}
			visible, err := graph.Project(data, root.RepoID, authorizeRelated)
			if errors.Is(err, policy.ErrRateLimited) {
				err = graphRateLimit(header)
			}
			return visible, err
		}
		data, err = readGraph(graph)
		if errors.Is(err, policy.ErrInsufficientScope) {
			if reduced := graph.WithoutTeamFields(); reduced != nil {
				data, err = readGraph(reduced)
			}
		}
	} else {
		var more bool
		if rest.FiltersSource() {
			data, more, err = s.scopedSourceRuns(ctx, apiBase, token, rest, root.RepoID, authorizeRelated)
		} else {
			var header http.Header
			data, header, err = s.scopedUpstream(ctx, apiBase, token, http.MethodGet, append(repositoryPath(root.RepoID), rest.Suffix...), rest.Query, nil)
			more = hasNextPage(header)
			if err == nil {
				data, err = projectScopedREST(data, rest, root.RepoID, redactor, authorizeRelated)
			}
		}
		if err == nil && more {
			nextQuery, err = rest.NextQuery()
		}
	}
	authorityEnded := func() bool {
		if isAuthEnded(root) {
			return true
		}
		for _, auth := range companionGrants {
			if isAuthEnded(auth) {
				return true
			}
		}
		return false
	}
	if authorityEnded() {
		audit.result = "revoked"
		return proxyRefusal(w, http.StatusForbidden, errcode.PermissionDenied, "The GitHub repository grant ended before delivery.")
	}
	if ctx.Err() != nil {
		audit.result = "interrupted"
		if r.Context().Err() != nil {
			return proxyRequestInterrupted(w)
		}
		return proxyRefusal(w, http.StatusGatewayTimeout, errcode.UpstreamError, "The scoped GitHub read was interrupted.")
	}
	if err != nil {
		audit.result = "upstream_error"
		var upstream *APIError
		switch {
		case errors.Is(err, policy.ErrListTooLong):
			return scopedPlanRefusal(w, err)
		case errors.As(err, &upstream) && upstream.RateLimited:
			return proxyRateLimited(w, upstream.RetryAfter)
		case errors.Is(err, errScopedResponseSize):
			return proxyRefusal(w, http.StatusBadGateway, errcode.ResultTooLarge, fmt.Sprintf("GitHub's response is over Baxter's limit of %d MiB. Ask for fewer items or fields.", maxAPIResponseBytes>>20))
		case errors.Is(err, policy.ErrRepositoryChanged):
			return proxyRefusal(w, http.StatusBadGateway, errcode.RepositoryIdentityChanged, policy.ErrRepositoryChanged.Error())
		case errors.Is(err, policy.ErrNotFound):
			message := policy.ErrNotFound.Error()
			if read.Operation == policy.IssueView {
				// Always added, so it does not tell whether the number exists.
				message += ". If this is a pull request, use bx gh pr"
			}
			return proxyRefusal(w, http.StatusNotFound, errcode.NotFound, message)
		case errors.Is(err, policy.ErrInsufficientScope):
			problem := insufficientScopesProblem(err)
			return proxyRefusal(w, problem.Status, problem.Code, problem.Message)
		default:
			return proxyRefusal(w, http.StatusBadGateway, errcode.UpstreamError, "GitHub scoped read failed.")
		}
	}
	if read.Operation == policy.PullRequestList {
		hint += graph.ListedPullRequests(data)
	}
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(time.Now().Add(defaultHTTPTimeout))
	stop := context.AfterFunc(ctx, func() { _ = controller.SetWriteDeadline(time.Now()) })
	defer stop()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if nextQuery != "" {
		next := url.URL{Scheme: "https", Host: wire.APIHost, Path: target.Path, RawQuery: nextQuery}
		w.Header().Set("Link", redactor.String("<"+next.String()+`>; rel="next"`))
	}
	if hint != "" {
		w.Header().Set(wire.GraphTargetHeader, redactor.String(hint))
	}
	audit.status = http.StatusOK
	w.WriteHeader(audit.status)
	if redactor.Copy(wire.FlushWriter{Context: ctx, ResponseWriter: w, ResponseController: controller}, bytes.NewReader(data)) != nil || controller.Flush() != nil || ctx.Err() != nil {
		audit.result = "interrupted"
		if authorityEnded() {
			audit.result = "revoked"
		}
		panic(http.ErrAbortHandler)
	}
	if stop() {
		_ = controller.SetWriteDeadline(time.Time{})
	}
	audit.result = "complete"
	return audit.status
}

func (s *Service) scopedGraph(ctx context.Context, base, token string, id int64, name string, graph *policy.ScopedRead) ([]byte, http.Header, error) {
	metadata, _, err := s.scopedUpstream(ctx, base, token, http.MethodGet, repositoryPath(id), nil, nil)
	if err != nil {
		return nil, nil, err
	}
	var repository struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
		NodeID   string `json:"node_id"`
	}
	if strictjson.Unmarshal(metadata, &repository) != nil {
		return nil, nil, policy.ErrUpstreamResponse
	}
	if repository.ID != id || !strings.EqualFold(repository.FullName, name) {
		return nil, nil, policy.ErrRepositoryChanged
	}
	query, err := graph.ForRepository(repository.NodeID)
	if err != nil {
		return nil, nil, err
	}
	payload, err := strictjson.Marshal(query)
	if err != nil {
		return nil, nil, err
	}
	return s.scopedUpstream(ctx, base, token, http.MethodPost, []string{"graphql"}, nil, payload)
}

// graphRateLimit is the error for a GraphQL reply of RATE_LIMITED errors,
// which GitHub sends with HTTP 200 and the usual rate limit headers.
func graphRateLimit(header http.Header) *APIError {
	wait, _ := githubpolicy.RateLimitWait(http.StatusTooManyRequests, header, time.Now())
	return &APIError{StatusCode: http.StatusTooManyRequests, RateLimited: true, RetryAfter: wait}
}

// proxyRateLimited names the wait in the message too: gh prints no headers.
func proxyRateLimited(w http.ResponseWriter, wait time.Duration) int {
	seconds := max(1, int64((wait+time.Second-1)/time.Second))
	w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
	return proxyRefusal(w, http.StatusTooManyRequests, errcode.RateLimited, fmt.Sprintf("GitHub is rate limiting Baxter's GitHub credential. Retry after %d seconds.", seconds))
}

// tooManyTokens leaves invalid JSON to the decoder.
func tooManyTokens(input []byte) bool {
	decoder := jsontext.NewDecoder(bytes.NewReader(input))
	for range maxScopedRequestTokens {
		if _, err := decoder.ReadToken(); err != nil {
			return false
		}
	}
	return true
}

func scopedPlanRefusal(w http.ResponseWriter, err error) int {
	var reason *policy.ReasonError
	errors.As(err, &reason)
	switch {
	case errors.Is(err, policy.ErrListTooLong):
		return proxyRefusal(w, http.StatusUnprocessableEntity, errcode.InvalidRequest, "The list has more entries than Baxter reads. Lower the limit or use narrower filters, such as --created for runs.")
	case errors.Is(err, policy.ErrDocumentTooLarge):
		return proxyRefusal(w, http.StatusRequestEntityTooLarge, errcode.BodyTooLarge, policy.ErrDocumentTooLarge.Error()+".")
	case errors.Is(err, errScopedRequestSize):
		return proxyRefusal(w, http.StatusRequestEntityTooLarge, errcode.BodyTooLarge, fmt.Sprintf("The GitHub request is over Baxter's limit of %d KiB.", maxScopedRequestBytes>>10))
	case errors.Is(err, policy.ErrInvalid):
		message := policy.ErrInvalid.Error()
		var linked *policy.LinkedArgumentsError
		if errors.As(err, &linked) {
			message = linked.Error()
		} else if reason != nil {
			message = reason.Error()
		}
		return proxyRefusal(w, http.StatusBadRequest, errcode.InvalidRequest, message)
	case errors.Is(err, policy.ErrRepositoryNetwork):
		return proxyRefusal(w, http.StatusForbidden, errcode.GithubProxyOperation, policy.ErrRepositoryNetwork.Error()+". Pass -R OWNER/REPO or set GH_REPO=OWNER/REPO. For pr create, also pass --head BRANCH.")
	case errors.Is(err, policy.ErrUnmapped), errors.Is(err, policy.ErrDispatchDenied):
		message := "This GitHub operation is not supported with scoped grants."
		var unmapped *policy.UnmappedFieldError
		if errors.As(err, &unmapped) {
			message += " Unsupported field: " + unmapped.Type + "." + unmapped.Field + "."
		} else if reason != nil {
			message += " " + reason.Reason
		} else if errors.Is(err, policy.ErrDispatchDenied) {
			message += " The operator's rules do not allow this workflow, ref and inputs."
		}
		return proxyRefusal(w, http.StatusForbidden, errcode.GithubProxyOperation, message)
	default:
		return proxyRefusal(w, http.StatusInternalServerError, errcode.InternalError, "Could not plan the scoped GitHub request.")
	}
}

func scopedGrantRefusal(w http.ResponseWriter, err error, pair grants.Pair) int {
	var missing *credservice.MissingGrantError
	var repoProblem *credservice.RepositoryError
	switch {
	case errors.As(err, &repoProblem):
		return proxyRefusal(w, http.StatusForbidden, errcode.RepositoryIdentityChanged, "The GitHub repository could not be verified.")
	case errors.As(err, &missing):
		advice := missing.AdviceFor(0)
		if advice.RequiresIntent {
			return proxyRefusal(w, http.StatusForbidden, errcode.GrantMissing, credservice.MissingGrantMessage(pair, advice))
		}
		if advice.Refused {
			p := missing.Pair
			if p.Permission == "" {
				p = pair
			}
			return proxyRefusal(w, http.StatusForbidden, errcode.PermissionDenied, credservice.MissingGrantMessage(p, advice))
		}
		return missingScopedGrant(w, pair)
	case errors.Is(err, credservice.ErrAccessDenied):
		// proxyGrantRefusal would suggest account-wide access.
		return missingScopedGrant(w, pair)
	default:
		return proxyGrantRefusal(w, err)
	}
}

func missingScopedGrant(w http.ResponseWriter, pair grants.Pair) int {
	return proxyRefusal(w, http.StatusForbidden, errcode.GrantMissing, fmt.Sprintf("Missing GitHub grant. Run bx add %s=%s", pair.Permission, pair.Target.String()))
}

func (s *Service) scopedUpstream(ctx context.Context, base, token, method string, segments []string, query url.Values, payload []byte) ([]byte, http.Header, error) {
	return s.scopedExchange(ctx, base, token, method, segments, query, payload, http.StatusOK)
}
func (s *Service) scopedExchange(ctx context.Context, base, token, method string, segments []string, query url.Values, payload []byte, expected int) ([]byte, http.Header, error) {
	endpoint, err := s.buildEndpointURL(base, segments, query)
	if err != nil {
		return nil, nil, err
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, nil, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	request.Header.Set("User-Agent", userAgent)
	if len(payload) != 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := s.apiClient.Do(request)
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return nil, nil, policy.ErrNotFound
	}
	if response.StatusCode != expected {
		// Without the body: GitHub's text must not reach the agent.
		return nil, nil, newGitHubAPIError(response, nil)
	}
	encoding := strings.TrimSpace(response.Header.Get("Content-Encoding"))
	if encoding != "" && !strings.EqualFold(encoding, "identity") {
		return nil, nil, policy.ErrUpstreamResponse
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAPIResponseBytes+1))
	if err != nil {
		return nil, nil, policy.ErrUpstreamResponse
	}
	if int64(len(body)) > maxAPIResponseBytes {
		return nil, nil, errScopedResponseSize
	}
	return body, response.Header, nil
}

func projectScopedREST(body []byte, read policy.REST, id int64, redactor wire.Redactor, authorize policy.RelatedAuthorizer) ([]byte, error) {
	switch read.Operation {
	case policy.RunList, policy.RunView, policy.RunJobs, policy.RunAnnotations, policy.RunJob, policy.RunArtifacts, policy.WorkflowView, policy.WorkflowList:
		return projectScopedActions(body, read, id, authorize)
	case policy.ReleaseView:
		return projectScopedRelease(body, read, id)
	}
	if read.Operation == policy.RepositoryREADME {
		var readme struct {
			Name     string `json:"name"`
			Path     string `json:"path,omitempty"`
			APIURL   string `json:"url,omitempty"`
			Content  string `json:"content"`
			Encoding string `json:"encoding"`
			HTMLURL  string `json:"html_url"`
		}
		if strictjson.Unmarshal(body, &readme) != nil || readme.Encoding != "base64" {
			return nil, policy.ErrUpstreamResponse
		}
		slug := read.Grant.Target.String()
		if !validScopedRepoPath(readme.Path) {
			return nil, policy.ErrUpstreamResponse
		}
		if !matchesScopedREADMEContents(readme.APIURL, slug, id, readme.Path) ||
			(readme.HTMLURL != "" && !matchesScopedREADMEPage(readme.HTMLURL, slug, readme.Path)) {
			return nil, policy.ErrRepositoryChanged
		}
		decoded, err := base64.StdEncoding.DecodeString(readme.Content)
		if err != nil {
			return nil, policy.ErrUpstreamResponse
		}
		readme.Content = base64.StdEncoding.EncodeToString([]byte(redactor.String(string(decoded))))
		readme.Path, readme.APIURL = "", ""
		return strictjson.Marshal(readme)
	}
	var metadata struct {
		ID            int64  `json:"id"`
		Name          string `json:"name"`
		FullName      string `json:"full_name"`
		DefaultBranch string `json:"default_branch"`
		HTMLURL       string `json:"html_url"`
		Description   string `json:"description"`
		Private       bool   `json:"private"`
		Archived      bool   `json:"archived"`
		Fork          bool   `json:"fork"`
	}
	if strictjson.Unmarshal(body, &metadata) != nil {
		return nil, policy.ErrUpstreamResponse
	}
	if metadata.ID != id || !strings.EqualFold(metadata.FullName, read.Grant.Target.String()) {
		return nil, policy.ErrRepositoryChanged
	}
	return json.Marshal(metadata)
}

// matchesScopedResourceURL checks a provider's canonical API URL without
// following it. GitHub may use either a named or a numeric repository path.
func matchesScopedResourceURL(raw, slug string, id int64, suffix string) bool {
	u := scopedEvidenceURL(raw, wire.APIHost)
	return u != nil && u.RawQuery == "" && !u.ForceQuery && matchesScopedResourcePath(u.EscapedPath(), slug, id, suffix)
}

func matchesScopedResourcePath(path, slug string, id int64, suffix string) bool {
	root, ok := strings.CutSuffix(path, suffix)
	return ok && (strings.EqualFold(root, "/repos/"+slug) || root == fmt.Sprintf("/repositories/%d", id))
}

func matchesScopedREADMEContents(raw, slug string, id int64, path string) bool {
	u := scopedEvidenceURL(raw, wire.APIHost)
	if u == nil || u.ForceQuery {
		return false
	}
	// GitHub's contents URL may include the default branch. The ref is
	// unnecessary for repository identity and the URL is never followed.
	if u.RawQuery != "" {
		query, err := url.ParseQuery(u.RawQuery)
		if err != nil || len(query) != 1 || len(query["ref"]) != 1 {
			return false
		}
	}
	contents := url.URL{Path: "/contents/" + path}
	return matchesScopedResourcePath(u.EscapedPath(), slug, id, contents.EscapedPath())
}

func matchesScopedREADMEPage(raw, slug, path string) bool {
	u := scopedEvidenceURL(raw, wire.GitHost)
	if u == nil || u.RawQuery != "" || u.ForceQuery {
		return false
	}
	escaped := u.EscapedPath()
	prefix := "/" + slug + "/blob/"
	if len(escaped) <= len(prefix) || !strings.EqualFold(escaped[:len(prefix)], prefix) {
		return false
	}
	refAndPath := u.Path[len(prefix):]
	return validScopedRepoPath(refAndPath) && strings.HasSuffix(refAndPath, "/"+path)
}

func validScopedRepoPath(path string) bool {
	return path != "." && fs.ValidPath(path) && !strings.ContainsAny(path, "\\\x00")
}

func scopedEvidenceURL(raw, host string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, host) ||
		u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return nil
	}
	return u
}
