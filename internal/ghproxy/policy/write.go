package policy

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"maps"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/parser"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/strictjson"
)

const (
	RunRerun           Operation = "github.run.rerun"
	WorkflowDispatch   Operation = "github.workflow.dispatch"
	IssueCreate        Operation = "github.issue.create"
	PullRequestCreate  Operation = "github.pr.create"
	IssueComment       Operation = "github.issue.comment"
	PullRequestComment Operation = "github.pr.comment"
	PullRequestEdit    Operation = "github.pr.edit"
)

type Write struct {
	Read
	Suffix   []string
	Input    map[string]any
	Number   string
	Query    string
	Dispatch *Dispatch
}

type Dispatch struct {
	Ref           string            `json:"ref"`
	Inputs        map[string]string `json:"inputs"`
	ReturnDetails bool              `json:"return_run_details,omitzero"`
}

// The scoped operations with a REST route for POST, except dispatches.
var actionRoutes = []string{"/repos/*/*/actions/runs/*/rerun", "/repos/*/*/actions/runs/*/rerun-failed-jobs"}

var dispatchRoute = regexp.MustCompile(`(?i)/actions/workflows/.+/dispatches$`)

// IsDispatch reports whether a decoded path names a workflow dispatch in any
// form GitHub might accept, such as by workflow file name or repository ID.
// The operator's rules decide those, so a refusal must not lead to a decision
// about account-wide access.
func IsDispatch(route string) bool { return dispatchRoute.MatchString(path.Clean(route)) }

// IsScopedPost reports whether a decoded path is the route of a supported
// operation, whether or not the rest of the request is valid.
func IsScopedPost(route string) bool {
	route = path.Clean(route)
	if route == "/graphql" {
		return true
	}
	for _, pattern := range actionRoutes {
		if ok, _ := path.Match(pattern, route); ok {
			return true
		}
	}
	return false
}

func PlanAction(path string, body []byte, repos map[string]githubpolicy.RepoPolicy) (*Write, error) {
	parts := strings.Split(path, "/")
	if len(parts) != 8 || parts[0] != "" || parts[1] != "repos" {
		if IsScopedPost(path) {
			return nil, errPath
		}
		return nil, ErrUnmapped
	}
	target, err := githubpolicy.ParseRepoTarget(parts[2] + "/" + parts[3])
	if err != nil {
		return nil, ErrInvalid
	}
	p := &Write{Suffix: parts[4:]}
	p.Grant = grantval.Pair{Permission: githubpolicy.PermActionsWrite, Target: target}
	switch {
	case restPath(p.Suffix, "actions", "runs", ":id", "rerun"), restPath(p.Suffix, "actions", "runs", ":id", "rerun-failed-jobs"):
		if len(body) != 0 {
			var options map[string]any
			if strictjson.Unmarshal(body, &options) != nil {
				return nil, invalid("the rerun options are not a JSON object")
			}
			return nil, ErrUnmapped
		}
		p.Operation = RunRerun
		return p, nil
	case restPath(p.Suffix, "actions", "workflows", ":id", "dispatches"):
		var d Dispatch
		if strictjson.Unmarshal(body, &d, jsonv2.RejectUnknownMembers(true)) != nil || githubpolicy.ValidateBranchName(d.Ref) != nil {
			return nil, ErrInvalid
		}
		if d.Allowed(repos[target.String()], parts[6]) {
			p.Operation, p.Dispatch = WorkflowDispatch, &d
			return p, nil
		}
		return nil, ErrDispatchDenied
	case IsScopedPost(path):
		return nil, errPath // such as an invalid run ID
	}
	return nil, ErrUnmapped
}

func (d Dispatch) Allowed(repo githubpolicy.RepoPolicy, id string) bool {
	for _, rule := range repo.Dispatches {
		if strconv.FormatInt(rule.WorkflowID, 10) == id && d.Ref == rule.Ref && maps.Equal(rule.Inputs, d.Inputs) {
			return true
		}
	}
	return false
}

// Match parsed selection and argument shapes, independent of whitespace or
// operation name. Only these fixed documents can be sent upstream.
const createIssue = "mutation($input: CreateIssueInput!) { createIssue(input:$input) { issue { id url } } }"
const createPR = "mutation($input: CreatePullRequestInput!) { createPullRequest(input:$input) { pullRequest { id url } } }"
const addComment = "mutation($input: AddCommentInput!) { addComment(input:$input) { commentEdge { node { url } } } }"
const updatePR = "mutation($input: UpdatePullRequestInput!) { updatePullRequest(input:$input) { __typename } }"

// Node IDs that fit in a routing hint.
var reNodeID = regexp.MustCompile(`^[A-Za-z0-9_=+/-]{1,128}$`)

func normalized(doc *ast.QueryDocument) string {
	var b bytes.Buffer
	formatter.NewFormatter(&b).FormatQueryDocument(doc)
	return b.String()
}

var mutationShapes = func() map[string]string {
	shapes := make(map[string]string)
	for _, document := range []string{createIssue, createPR, addComment, updatePR} {
		shapes[fixedShape(document)] = document
	}
	return shapes
}()

func fixedShape(document string) string {
	doc, err := parser.ParseQuery(&ast.Source{Input: document})
	if err != nil {
		panic(err)
	}
	return normalized(doc)
}

// requestShape returns the normalized document of a request, without its name.
func requestShape(q Request, kind ast.Operation) (string, error) {
	if len(q.Query) > 64<<10 {
		return "", ErrUnmapped
	}
	doc, err := parser.ParseQueryWithTokenLimit(&ast.Source{Input: q.Query}, 12000)
	if err != nil || len(doc.Operations) != 1 || len(doc.Fragments) != 0 {
		return "", ErrUnmapped
	}
	op := doc.Operations[0]
	if op.Operation != kind || q.OperationName != "" && op.Name != q.OperationName || !withinGraphLimits(doc, op.SelectionSet) {
		return "", ErrUnmapped
	}
	op.Name = ""
	return normalized(doc), nil
}

// ListedPullRequests returns the item part of a routing hint for a pull request
// list: the number and node ID of each pull request, as "42.PR_a,43.PR_b". A
// branch lookup is such a list, and the mutation after it has only the node ID.
// The response is one that Project returned.
func (s *ScopedRead) ListedPullRequests(response []byte) string {
	// An alias can put another field under a key read below.
	shape := s.root
	for _, name := range []string{"pullRequests", "nodes"} {
		if shape[name] == nil || shape[name].name != name {
			return ""
		}
		shape = shape[name].nested
	}
	for _, name := range []string{"number", "id"} {
		if shape[name] == nil || shape[name].name != name {
			return ""
		}
	}
	var list struct {
		Data struct {
			Repository struct {
				PullRequests struct {
					Nodes []struct {
						Number int    `json:"number"`
						ID     string `json:"id"`
					} `json:"nodes"`
				} `json:"pullRequests"`
			} `json:"repository"`
		} `json:"data"`
	}
	// Unlike encoding/json, this does not read an alias such as ID as id.
	if jsonv2.Unmarshal(response, &list) != nil {
		return ""
	}
	var items []string
	for _, pr := range list.Data.Repository.PullRequests.Nodes {
		if pr.Number > 0 && reNodeID.MatchString(pr.ID) {
			items = append(items, strconv.Itoa(pr.Number)+"."+pr.ID)
		}
	}
	return strings.Join(items, ",")
}

// listedNumber finds the number ListedPullRequests recorded for a node ID.
func listedNumber(items string, id any) string {
	for item := range strings.SplitSeq(items, ",") {
		if number, node, ok := strings.Cut(item, "."); ok && node == id {
			return number
		}
	}
	return ""
}

var errNoTarget = invalid("Baxter found no matching item or repository in what this command read before")

// parseHint splits a routing hint into its repository, the preceding read and
// the items of that read.
func parseHint(hint string) (target grantval.Target, view Operation, items string, err error) {
	parts := strings.Split(hint, ":")
	if len(parts) != 3 {
		return target, "", "", ErrUnmapped
	}
	target, err = githubpolicy.ParseRepoTarget(parts[0])
	if err != nil {
		return target, "", "", ErrUnmapped
	}
	return target, Operation(parts[1]), parts[2], nil
}

// hintedItem selects the number of the item with a node ID. A pull request from
// a list is treated as one that was viewed.
func hintedItem(view Operation, items string, id any) (Operation, string, error) {
	if view == PullRequestList {
		view, items = PullRequestView, listedNumber(items, id)
	}
	n, err := strconv.ParseInt(items, 10, 32)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != items {
		return "", "", errNoTarget
	}
	return view, items, nil
}

func PlanMutation(q Request, hint string) (*Write, error) {
	shape, err := requestShape(q, ast.Mutation)
	if err != nil {
		return nil, err
	}
	document, ok := mutationShapes[shape]
	if !ok {
		return nil, ErrUnmapped
	}
	// The mutation is a supported one. From here on a refusal is ErrInvalid.
	target, view, items, err := parseHint(hint)
	if err != nil {
		return nil, errNoTarget
	}
	input, ok := q.Variables["input"].(map[string]any)
	if !ok || len(q.Variables) != 1 {
		return nil, invalid("the mutation takes one variable, input")
	}
	p := &Write{Input: input, Query: document}
	p.Grant.Target = target
	switch p.Query {
	case createIssue:
		p.Operation, p.Grant.Permission = IssueCreate, githubpolicy.PermIssuesWrite
	case createPR:
		p.Operation, p.Grant.Permission = PullRequestCreate, githubpolicy.PermPullRequestsWrite
	case addComment, updatePR:
		subject := input["subjectId"]
		if p.Query == updatePR {
			subject = input["pullRequestId"]
		}
		view, number, err := hintedItem(view, items, subject)
		if err != nil {
			return nil, err
		}
		p.Number = number
		switch {
		case p.Query == updatePR && view == PullRequestView:
			p.Operation, p.Grant.Permission = PullRequestEdit, githubpolicy.PermPullRequestsWrite
		case p.Query == addComment && view == IssueView:
			p.Operation, p.Grant.Permission = IssueComment, githubpolicy.PermIssuesWrite
		case p.Query == addComment && view == PullRequestView:
			p.Operation, p.Grant.Permission = PullRequestComment, githubpolicy.PermPullRequestsWrite
		default:
			return nil, errNoTarget
		}
	}
	return p, nil
}
