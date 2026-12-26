package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/parser"
	"github.com/vektah/gqlparser/v2/validator"
)

const teamNameAlias = "gwProxyTeamName"

func usesReservedAlias(set ast.SelectionSet) bool {
	for _, sel := range set {
		switch s := sel.(type) {
		case *ast.Field:
			if strings.HasPrefix(s.Alias, reservedPrefix) || usesReservedAlias(s.SelectionSet) {
				return true
			}
		case *ast.InlineFragment:
			if usesReservedAlias(s.SelectionSet) {
				return true
			}
		}
	}
	return false
}

// The query gh sends in a terminal to choose a repository, for one git remote.
// gh 2.46 does not select databaseId.
var networkShapes = func() []string {
	const query = "query { viewer { login } repository { ...repo parent { ...repo } } } fragment repo on Repository { id "
	const fields = "name owner { login } viewerPermission defaultBranchRef { name } isPrivate }"
	return []string{fixedShape(query + fields), fixedShape(query + "databaseId " + fields)}
}()

// isRepositoryNetwork reports whether a document is gh's RepositoryNetwork
// query. It has one repository per remote, so each is compared on its own,
// without its alias and arguments.
func isRepositoryNetwork(doc *ast.QueryDocument) bool {
	op := *doc.Operations[0]
	roots := op.SelectionSet
	if len(roots) < 2 {
		return false
	}
	op.Name = ""
	for _, sel := range roots[1:] {
		f, ok := sel.(*ast.Field)
		if !ok {
			return false
		}
		repo := *f
		repo.Alias, repo.Arguments = repo.Name, nil
		op.SelectionSet = ast.SelectionSet{roots[0], &repo}
		single := &ast.QueryDocument{Operations: ast.OperationList{&op}, Fragments: doc.Fragments}
		if !slices.Contains(networkShapes, normalized(single)) {
			return false
		}
	}
	return true
}

// gh's IssueByNumber selects both IssueState! and PullRequestState! under
// the shared state response key. An Issues grant can read the Issue arm.
// Select the concrete Issue with the same native response name and shape.
func normalizeIssue(f *ast.Field) error {
	if f.Alias != "issue" || len(f.SelectionSet) != 3 {
		return ErrUnmapped
	}
	typename, ok := f.SelectionSet[0].(*ast.Field)
	if !ok || typename.Name != "__typename" || typename.Alias != "__typename" || len(typename.Arguments) != 0 || len(typename.SelectionSet) != 0 {
		return ErrUnmapped
	}
	issue, ok := f.SelectionSet[1].(*ast.InlineFragment)
	if !ok || issue.TypeCondition != "Issue" {
		return ErrUnmapped
	}
	pr, ok := f.SelectionSet[2].(*ast.InlineFragment)
	if !ok || pr.TypeCondition != "PullRequest" {
		return ErrUnmapped
	}
	if len(f.Directives)+len(typename.Directives)+len(issue.Directives)+len(pr.Directives) != 0 {
		return errDirective
	}
	f.Name = "issue"
	f.SelectionSet = ast.SelectionSet{typename, issue}
	return nil
}

// gh's native reviewer fragment requests name on User and Team. Only the
// latter is non-null, which conflicts under GraphQL response merge rules.
// Rename precisely the native Team field and restore the name in the reply.
// The path leads from the repository to the pull requests. pr list selects
// their fields through a fragment.
func normalizeReviewers(doc *ast.QueryDocument, set ast.SelectionSet, path ...string) bool {
	for _, name := range append(path, "reviewRequests", "nodes", "requestedReviewer") {
		if len(set) == 1 {
			if spread, ok := set[0].(*ast.FragmentSpread); ok && len(spread.Directives) == 0 {
				if fragment := doc.Fragments.ForName(spread.Name); fragment != nil {
					set = fragment.SelectionSet
				}
			}
		}
		var matched *ast.Field
		for _, sel := range set {
			f, ok := sel.(*ast.Field)
			if ok && f.Name == name && f.Alias == name && len(f.Directives) == 0 {
				if matched != nil {
					return false
				}
				matched = f
			}
		}
		if matched == nil {
			return false
		}
		set = matched.SelectionSet
	}
	var teamName *ast.Field
	var typename, userName bool
	for _, sel := range set {
		if field, ok := sel.(*ast.Field); ok && field.Name == "__typename" && field.Alias == "__typename" && len(field.Directives) == 0 {
			typename = true
		}
		f, ok := sel.(*ast.InlineFragment)
		if !ok || len(f.Directives) != 0 {
			continue
		}
		for _, child := range f.SelectionSet {
			name, ok := child.(*ast.Field)
			if !ok || name.Name != "name" || name.Alias != "name" || len(name.Directives) != 0 {
				continue
			}
			switch f.TypeCondition {
			case "Team":
				if teamName != nil {
					return false
				}
				teamName = name
			case "User":
				userName = true
			}
		}
	}
	if teamName == nil || !typename || !userName {
		return false
	}
	teamName.Alias = teamNameAlias
	return true
}

// WithoutTeamFields returns the read with only the type name of each requested
// team, or nil if it selects no team fields. GitHub serves the fields only to
// tokens with read:org, and otherwise refuses the whole query even when no
// team is requested. The type name needs no scope.
func (s *ScopedRead) WithoutTeamFields() *ScopedRead {
	schema, err := loadSchema()
	if err != nil {
		return nil
	}
	doc, err := parser.ParseQuery(&ast.Source{Input: s.Request.Query})
	if err != nil {
		return nil
	}
	var dropped bool
	var strip func(ast.SelectionSet, bool) ast.SelectionSet
	strip = func(set ast.SelectionSet, team bool) ast.SelectionSet {
		var kept ast.SelectionSet
		for _, sel := range set {
			switch f := sel.(type) {
			case *ast.Field:
				if team {
					dropped = true
					continue
				}
				f.SelectionSet = strip(f.SelectionSet, false)
			case *ast.InlineFragment:
				f.SelectionSet = strip(f.SelectionSet, f.TypeCondition == "Team" || team && f.TypeCondition == "")
			}
			kept = append(kept, sel)
		}
		if team {
			kept = append(kept, &ast.Field{Alias: typeField, Name: "__typename"})
		}
		return kept
	}
	for _, op := range doc.Operations {
		op.SelectionSet = strip(op.SelectionSet, false)
	}
	for _, fragment := range doc.Fragments {
		fragment.SelectionSet = strip(fragment.SelectionSet, fragment.TypeCondition == "Team")
	}
	if !dropped || len(validator.ValidateWithRules(schema, doc, nil)) != 0 {
		return nil
	}
	var query bytes.Buffer
	formatter.NewFormatter(&query).FormatQueryDocument(doc)
	reduced := *s
	reduced.Request.Query = query.String()
	return &reduced
}

// RestoreResponse restores native response keys after the compatibility
// transform. It does not check the repository or authorize related data.
func (p *GraphQL) RestoreResponse(data []byte) ([]byte, error) {
	if !p.restoreTeamName {
		return data, nil
	}
	var response map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&response); err != nil {
		return nil, err
	}
	payload := object(response["data"])
	repo := object(payload["repository"])
	prs, _ := object(repo["pullRequests"])["nodes"].([]any)
	var nodes []any
	for _, pr := range append(prs, repo["pullRequest"]) {
		requests, _ := object(object(pr)["reviewRequests"])["nodes"].([]any)
		nodes = append(nodes, requests...)
	}
	for _, node := range nodes {
		reviewer := object(object(node)["requestedReviewer"])
		name, ok := reviewer[teamNameAlias]
		if !ok {
			continue
		}
		if _, present := reviewer["name"]; present || reviewer["__typename"] != "Team" {
			return nil, fmt.Errorf("invalid Team reviewer response")
		}
		reviewer["name"] = name
		delete(reviewer, teamNameAlias)
	}
	if errs, ok := response["errors"].([]any); ok {
		for _, err := range errs {
			path, _ := object(err)["path"].([]any)
			if len(path) == 7 && path[0] == "repository" && path[1] == "pullRequest" && path[2] == "reviewRequests" && path[3] == "nodes" && path[5] == "requestedReviewer" && path[6] == teamNameAlias {
				path[6] = "name"
			}
		}
	}
	return json.Marshal(response)
}

func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}
