// Package policy registers the scoped native GitHub reads. Registration is
// independent of transport, grant admission and response authorization.
package policy

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/parser"
	"github.com/vektah/gqlparser/v2/validator"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants/grantval"
)

var (
	ErrInvalid = errors.New("invalid GitHub request")
	// ErrGraphSchema can be a new field. A field policy can decide it
	// without treating the whole GraphQL endpoint as a REST permission.
	ErrGraphSchema    = fmt.Errorf("%w: the query does not match the bundled schema", ErrInvalid)
	ErrUnmapped       = errors.New("unmapped GitHub operation")
	ErrDispatchDenied = errors.New("workflow dispatch outside the configured rules")
	// ErrRepositoryNetwork refuses the query gh sends to choose a repository.
	ErrRepositoryNetwork = errors.New("gh cannot choose a repository from the git remotes with scoped grants")
)

// ReasonError adds a reason to one of the errors above. Reason is Baxter's own
// fixed text or configured names, never text from the client or GitHub.
type ReasonError struct {
	Err    error
	Reason string
}

func (e *ReasonError) Error() string { return e.Err.Error() + ": " + e.Reason }

func (e *ReasonError) Unwrap() error { return e.Err }

// invalid refuses a malformed or denied form of a supported operation. Unlike
// ErrUnmapped, it never leads to a decision about account-wide access.
func invalid(reason string) error { return &ReasonError{ErrInvalid, reason} }

// UnmappedFieldError names the unregistered field that made a query unmapped.
// Both names come from the schema, never from the client.
type UnmappedFieldError struct{ Type, Field string }

func (e *UnmappedFieldError) Error() string {
	return ErrUnmapped.Error() + ": " + e.Type + "." + e.Field
}

func (e *UnmappedFieldError) Unwrap() error { return ErrUnmapped }

// LinkedArgumentsError refuses the arguments of a linked connection. The names
// come from the schema, never from the client. First is the only page size
// allowed, or zero if the connection has none registered.
type LinkedArgumentsError struct {
	Type, Field string
	First       int
}

func (e *LinkedArgumentsError) Error() string {
	return fmt.Sprintf("%v: %s.%s accepts only the argument first: %d", ErrInvalid, e.Type, e.Field, e.First)
}

func (e *LinkedArgumentsError) Unwrap() error { return ErrInvalid }

//go:embed schema.docs.graphql
var githubSchema string

var loadSchema = sync.OnceValues(func() (*ast.Schema, error) {
	doc, err := parser.ParseSchemas(validator.Prelude, &ast.Source{Name: "GitHub public schema", Input: githubSchema})
	if err != nil {
		return nil, err
	}
	// GitHub deprecates Project.id independently of Node.id. gqlparser
	// requires deprecation annotations to agree on interface fields.
	for _, def := range doc.Definitions {
		for _, field := range def.Fields {
			field.Directives = slices.DeleteFunc(field.Directives, func(d *ast.Directive) bool {
				return d.Name == "deprecated"
			})
		}
	}
	return validator.ValidateSchemaDocument(doc)
})

// Request is the GraphQL JSON envelope emitted by gh.
type Request struct {
	Query         string         `json:"query"`
	OperationName string         `json:"operationName,omitempty"`
	Variables     map[string]any `json:"variables,omitempty"`
}

// Operation names a registered read. It comes from the field shape, not the
// client-supplied GraphQL operation name.
type Operation string

const (
	IssueView        Operation = "gh.issue.view"
	IssueList        Operation = "gh.issue.list"
	PullRequestView  Operation = "gh.pr.view"
	PullRequestList  Operation = "gh.pr.list"
	RepositoryView   Operation = "gh.repo.view"
	RepositoryREADME Operation = "gh.repo.readme"
	ReleaseView      Operation = "gh.release.view"
	RunList          Operation = "gh.run.list"
	RunView          Operation = "gh.run.view"
	RunJobs          Operation = "gh.run.jobs"
	RunJob           Operation = "gh.run.job"
	RunAnnotations   Operation = "gh.run.annotations"
	RunArtifacts     Operation = "gh.run.artifacts"
	WorkflowView     Operation = "gh.workflow.view"
	WorkflowList     Operation = "gh.workflow.list"
)

// RelatedScope lists additional checks required before exposing data from
// GraphQL fields whose access does not follow from a grant on the root repo.
type RelatedScope string

const (
	LinkedIssues       RelatedScope = "linked_issues"
	LinkedPullRequests RelatedScope = "linked_pull_requests"
	Projects           RelatedScope = "projects"
	HeadRepository     RelatedScope = "head_repository"
	StatusChecks       RelatedScope = "status_checks"
	ForkParent         RelatedScope = "fork_parent"
)

// Read describes the root grant and any additional response policy needed.
// A root grant by itself does not admit a plan with Related entries.
type Read struct {
	Operation Operation
	Grant     grantval.Pair
	Related   []RelatedScope
}

// GraphQL is a schema-valid request and its policy registration. Only the
// canonical Request produced here should be sent to a provider.
type GraphQL struct {
	Read
	Request         Request
	restoreTeamName bool
	ItemNumber      string
	pageOf          string // node ID of the item in a rewritten page query
}

const maxGraphPageSize = 100

// Forms of a repository query that Baxter does not take. They need no more access
// than the same query without them, so they are invalid and not unmapped.
var (
	errReservedName = invalid("names that start with " + reservedPrefix + " are reserved")
	errDirective    = invalid("directives are not supported")
	errFragment     = invalid("a fragment is not supported at this place")
	errUsedTwice    = invalid("a response key or fragment is used more than once")
	errRenames      = invalid("followRenames is not supported")
	errRootAlias    = invalid("the repository field cannot have an alias")
)

func PlanGraphQL(request Request) (*GraphQL, error) {
	schema, err := loadSchema()
	if err != nil {
		return nil, err
	}
	if len(request.Query) == 0 || len(request.Query) > 64*1024 {
		return nil, ErrInvalid
	}
	doc, err := parser.ParseQueryWithTokenLimit(&ast.Source{Input: request.Query}, 12000)
	if err != nil || len(doc.Operations) != 1 {
		return nil, ErrInvalid
	}
	op := doc.Operations[0]
	for _, variable := range op.VariableDefinitions {
		if strings.HasPrefix(variable.Variable, reservedPrefix) {
			return nil, errReservedName
		}
	}
	if request.OperationName != "" && request.OperationName != op.Name {
		return nil, ErrInvalid
	}
	if isRepositoryNetwork(doc) {
		return nil, ErrRepositoryNetwork
	}
	if op.Operation != ast.Query || len(op.SelectionSet) != 1 {
		return nil, ErrUnmapped
	}
	if !withinGraphLimits(doc, op.SelectionSet) {
		return nil, ErrInvalid
	}
	repo, ok := op.SelectionSet[0].(*ast.Field)
	if !ok || repo.Name != "repository" {
		return nil, ErrUnmapped
	}
	switch {
	case len(op.Directives) != 0 || len(repo.Directives) != 0:
		return nil, errDirective
	case repo.Alias != "repository":
		return nil, errRootAlias
	case repo.Arguments.ForName("followRenames") != nil:
		return nil, errRenames
	}
	if usesReservedAlias(repo.SelectionSet) {
		return nil, errReservedName
	}
	for _, fragment := range doc.Fragments {
		if usesReservedAlias(fragment.SelectionSet) {
			return nil, errReservedName
		}
	}
	for _, sel := range repo.SelectionSet {
		f, ok := sel.(*ast.Field)
		if ok && f.Name == "issueOrPullRequest" {
			if err := normalizeIssue(f); err != nil {
				return nil, err
			}
		}
	}
	plan := &GraphQL{restoreTeamName: normalizeReviewers(doc, repo.SelectionSet, "pullRequest") ||
		normalizeReviewers(doc, repo.SelectionSet, "pullRequests", "nodes")}
	repo.Arguments = append(repo.Arguments, &ast.Argument{Name: "followRenames", Value: &ast.Value{Kind: ast.BooleanValue, Raw: "false"}})
	if errs := validator.ValidateWithRules(schema, doc, nil); len(errs) != 0 {
		return nil, ErrGraphSchema
	}
	vars, err := validator.VariableValues(schema, op, request.Variables)
	if err != nil {
		return nil, ErrGraphSchema
	}
	args := repo.ArgumentMap(vars)
	owner, _ := args["owner"].(string)
	name, _ := args["name"].(string)
	target, err := githubpolicy.ParseRepoTarget(owner + "/" + name)
	if err != nil {
		return nil, ErrInvalid
	}
	// Native PR creation shares the repository fragment with its parent.
	// Expand only the root spread so the projection can check both separately.
	if spread, ok := repo.SelectionSet[0].(*ast.FragmentSpread); ok && len(repo.SelectionSet) > 1 && len(spread.Directives) == 0 && len(spread.Definition.Directives) == 0 && spread.Definition.TypeCondition == "Repository" {
		repo.SelectionSet = append(slices.Clone(spread.Definition.SelectionSet), repo.SelectionSet[1:]...)
	}
	if err := plan.register(schema, repo.SelectionSet, vars); err != nil {
		return nil, err
	}
	plan.Grant.Target = target
	var query bytes.Buffer
	formatter.NewFormatter(&query).FormatQueryDocument(doc)
	request.Query = query.String()
	request.Variables = vars
	plan.Request = request
	return plan, nil
}

func withinGraphLimits(doc *ast.QueryDocument, root ast.SelectionSet) bool {
	const maxDepth, maxExpandedSelections = 24, 2048
	remaining := maxExpandedSelections
	var check func(ast.SelectionSet, int) bool
	check = func(set ast.SelectionSet, depth int) bool {
		if depth > maxDepth || len(set) > remaining {
			return false
		}
		remaining -= len(set)
		for _, selection := range set {
			var nested ast.SelectionSet
			switch s := selection.(type) {
			case *ast.Field:
				nested = s.SelectionSet
			case *ast.InlineFragment:
				nested = s.SelectionSet
			case *ast.FragmentSpread:
				if fragment := doc.Fragments.ForName(s.Name); fragment != nil {
					nested = fragment.SelectionSet
				}
			}
			if len(nested) != 0 && !check(nested, depth+1) {
				return false
			}
		}
		return true
	}
	return check(root, 1)
}

func (p *GraphQL) register(schema *ast.Schema, fields ast.SelectionSet, vars map[string]any) error {
	var operation Operation
	var issueSetting bool
	for _, sel := range fields {
		f, ok := sel.(*ast.Field)
		if !ok {
			return errFragment
		}
		var item Operation
		switch f.Name {
		case "issue", "pullRequest":
			if !positiveGraphInt(f.ArgumentMap(vars)["number"], math.MaxInt32) {
				return ErrInvalid
			}
			p.ItemNumber = fmt.Sprint(f.ArgumentMap(vars)["number"])
			item = IssueView
			if f.Name == "pullRequest" {
				item = PullRequestView
			}
		case "issues", "pullRequests":
			args := f.ArgumentMap(vars)
			if _, paged := args["first"]; !paged && onlyTotalCount(f.SelectionSet) {
				// gh repo view counts them without a page size.
				return &UnmappedFieldError{Type: "Repository", Field: f.Definition.Name}
			}
			if !positiveGraphInt(args["first"], maxGraphPageSize) {
				if args["first"] == nil && positiveGraphInt(args["last"], maxGraphPageSize) {
					return ErrGraphSchema
				}
				return ErrInvalid
			}
			item = IssueList
			if f.Name == "pullRequests" {
				if head, ok := args["headRefName"].(string); ok && head == "" {
					return ErrInvalid
				}
				item = PullRequestList
			}
		case "release":
			tag, _ := f.ArgumentMap(vars)["tagName"].(string)
			if len(tag) > 256 || githubpolicy.ValidateUTF8TagName(tag) != nil {
				return ErrInvalid
			}
			item = ReleaseView
		case "defaultBranchRef":
			if operation == PullRequestList && len(f.SelectionSet) == 1 {
				if name, ok := f.SelectionSet[0].(*ast.Field); ok && name.Name == "name" {
					continue
				}
			}
			item = RepositoryView
		case "hasIssuesEnabled":
			issueSetting = true
			continue
		default:
			item = RepositoryView
		}
		if operation != "" && (item != RepositoryView || operation != RepositoryView) {
			return ErrUnmapped
		}
		operation = item
	}
	if operation == "" {
		operation = RepositoryView
	}
	if issueSetting && operation != IssueView && operation != IssueList && operation != RepositoryView {
		return ErrUnmapped
	}
	p.Operation = operation
	switch operation {
	case IssueView, IssueList:
		p.Grant.Permission = githubpolicy.PermIssuesRead
	case PullRequestView, PullRequestList:
		p.Grant.Permission = githubpolicy.PermPullRequestsRead
	case RepositoryView, ReleaseView:
		p.Grant.Permission = githubpolicy.PermContentsRead
	}
	return p.walk(schema, fields, []string{"Repository"}, vars, fieldKey{})
}

func onlyTotalCount(set ast.SelectionSet) bool {
	if len(set) != 1 {
		return false
	}
	f, ok := set[0].(*ast.Field)
	return ok && f.Name == "totalCount"
}

func positiveGraphInt(value any, max int64) bool {
	// gqlparser preserves integral Go variable types. JSON decoded with
	// UseNumber and integer literals resolve to int64.
	switch n := value.(type) {
	case int64:
		return n > 0 && n <= max
	case int:
		return n > 0 && int64(n) <= max
	case int32:
		return n > 0 && int64(n) <= max
	case float64:
		return n > 0 && n <= float64(max) && math.Trunc(n) == n
	default:
		return false
	}
}
