package policy

import (
	"encoding/json"
	"strconv"

	"github.com/vektah/gqlparser/v2/ast"
)

const commentPage = `comments(first: 100, after: $endCursor) {
	nodes {
		id author { login } authorAssociation body createdAt includesCreatedEdit isMinimized minimizedReason
		reactionGroups { content users { totalCount } } url viewerDidAuthor
	}
	totalCount
	pageInfo { hasNextPage endCursor }
}`

const reviewPage = `reviews(first: 100, after: $endCursor) {
	nodes {
		id author { login } authorAssociation body submittedAt includesCreatedEdit
		reactionGroups { content users { totalCount } } state url commit { oid }
	}
	pageInfo { hasNextPage endCursor }
	totalCount
}`

type itemPage struct {
	view  Operation
	query string
}

// The documents gh sends for further comments and reviews of an item it has
// read, each with the supported read that replaces it.
var pageShapes = func() map[string]itemPage {
	const args = "query($owner: String!, $repo: String!, $number: Int!, $endCursor: String) { repository(owner: $owner, name: $repo) "
	issueComments := itemPage{IssueView, args + "{ issue(number: $number) { id " + commentPage + " } } }"}
	either := "$id: ID!) { node(id: $id) { ... on Issue { " + commentPage + " } ... on PullRequest { " + commentPage + " } } }"
	shapes := map[string]itemPage{
		// gh 2.46 also asks for the first page, with a null cursor.
		fixedShape("query($endCursor: String, " + either):  issueComments,
		fixedShape("query($endCursor: String!, " + either): issueComments,
	}
	for _, page := range []string{commentPage, reviewPage} {
		native := "query($endCursor: String!, $id: ID!) { node(id: $id) { ... on PullRequest { " + page + " } } }"
		shapes[fixedShape(native)] = itemPage{PullRequestView, args + "{ pullRequest(number: $number) { id " + page + " } } }"}
	}
	return shapes
}()

// PlanItemPage replaces a page query, which names its item only by node ID,
// with a read of the numbered item from the routing hint. The usual grant,
// field and repository checks apply to that read. Project then checks the node
// ID, so a wrong hint cannot answer for another item.
func PlanItemPage(q Request, hint string) (*GraphQL, error) {
	shape, err := requestShape(q, ast.Query)
	if err != nil {
		return nil, err
	}
	page, ok := pageShapes[shape]
	if !ok {
		return nil, ErrUnmapped
	}
	target, view, item, err := parseHint(hint)
	if err != nil {
		return nil, errNoTarget
	}
	id, _ := q.Variables["id"].(string)
	cursor, ok := q.Variables["endCursor"]
	if len(q.Variables) != 2 || !ok || !reNodeID.MatchString(id) {
		return nil, ErrInvalid
	}
	if view, item, err = hintedItem(view, item, id); err != nil {
		return nil, err
	}
	if view != page.view {
		return nil, errNoTarget
	}
	number, err := strconv.ParseInt(item, 10, 32)
	if err != nil {
		return nil, ErrInvalid
	}
	plan, err := PlanGraphQL(Request{Query: page.query, Variables: map[string]any{
		"owner": target.Owner, "repo": target.Repo, "number": number, "endCursor": cursor,
	}})
	if err != nil {
		return nil, err
	}
	plan.pageOf = id
	return plan, nil
}

// itemPageResponse returns a projected item in the shape of a node query. gh
// rejects fields it did not select, so the ID is dropped after the check.
func (p *GraphQL) itemPageResponse(repo map[string]any) ([]byte, error) {
	key := "issue"
	if p.Operation == PullRequestView {
		key = "pullRequest"
	}
	item := object(repo[key])
	if item["id"] != p.pageOf {
		return nil, ErrNotFound
	}
	delete(item, "id")
	return json.Marshal(map[string]any{"data": map[string]any{"node": item}})
}
