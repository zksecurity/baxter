package policy

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"slices"
	"strconv"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants/grantval"
)

var ErrNotFound = errors.New("GitHub did not find the requested scoped resource")

type repositoryBinding struct {
	id     int64
	target grantval.Target
}

// admittedRepository is a repository and the permission checked for the
// resource being projected from it.
type admittedRepository struct {
	repositoryBinding
	permission string
}

// RelatedAuthorizer checks a new repository scope against the immutable ID
// observed in its response. A missing grant returns false. Other failures
// abort delivery of the response rather than pretending a grant is absent.
type RelatedAuthorizer func(pair grantval.Pair, repositoryID int64) (bool, error)

// Project verifies the root identity, drops policy-only fields and projects
// authorized related resources. No raw upstream errors or extension payloads
// are reflected through the scoped path.
func (s *ScopedRead) Project(raw []byte, expectedID int64, authorize RelatedAuthorizer) ([]byte, error) {
	if !jsontext.Value(raw).IsValid() {
		return nil, ErrUpstreamResponse
	}
	var envelope struct {
		Data   struct{ Repository map[string]any }
		Errors []struct{ Type string }
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&envelope); err != nil || dec.Decode(new(any)) != io.EOF {
		return nil, ErrUpstreamResponse
	}
	if len(envelope.Errors) > 0 {
		if !slices.ContainsFunc(envelope.Errors, func(err struct{ Type string }) bool { return err.Type != "INSUFFICIENT_SCOPES" }) {
			return nil, ErrInsufficientScope
		}
		if !slices.ContainsFunc(envelope.Errors, func(err struct{ Type string }) bool { return err.Type != "RATE_LIMITED" }) {
			return nil, ErrRateLimited
		}
		for _, err := range envelope.Errors {
			if err.Type != "NOT_FOUND" {
				return nil, ErrUpstreamResponse
			}
		}
		return nil, ErrNotFound
	}
	repo := envelope.Data.Repository
	if repo == nil {
		return nil, ErrNotFound
	}
	binding, ok := readBinding(repo)
	if !ok || binding.id != expectedID || binding.target != s.plan.Grant.Target {
		return nil, ErrRepositoryChanged
	}
	projector := responseProjector{authorize: authorize}
	visible, err := projector.projectObject(s.root, repo, admittedRepository{binding, s.plan.Grant.Permission}, "Repository")
	if err != nil {
		return nil, err
	}
	if s.plan.pageOf != "" {
		return s.plan.itemPageResponse(visible)
	}
	return json.Marshal(map[string]any{"data": map[string]any{"repository": visible}})
}

func readBinding(obj map[string]any) (repositoryBinding, bool) {
	var id string
	switch n := obj[repoIDField].(type) {
	case json.Number:
		id = n.String()
	case string:
		id = n
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return repositoryBinding{}, false
	}
	name, _ := obj[repoNameField].(string)
	target, err := githubpolicy.ParseRepoTarget(name)
	return repositoryBinding{id: n, target: target}, err == nil
}

type responseProjector struct {
	authorize RelatedAuthorizer
}

func (p responseProjector) projectObject(shape responseObject, obj map[string]any, repo admittedRepository, runtimeType string) (map[string]any, error) {
	out := make(map[string]any, len(shape))
	for key, field := range shape {
		if !slices.Contains(field.parents, runtimeType) {
			continue
		}
		value, present := obj[key]
		if field.suppressed {
			// These fields were explicitly skipped upstream. A nullable
			// projection preserves gh's normal empty view of the resource.
			out[key] = nil
			continue
		}
		if !present {
			continue
		}
		if field.name == "__typename" && value != runtimeType {
			return nil, ErrUpstreamResponse
		}
		if key == teamNameAlias {
			if obj["__typename"] != "Team" {
				return nil, ErrUpstreamResponse
			}
			if _, present := obj["name"]; present {
				return nil, ErrUpstreamResponse
			}
			key = "name"
		}
		visible, err := p.projectField(field, value, repo)
		if err != nil {
			return nil, err
		}
		out[key] = visible
	}
	return out, nil
}

func (p responseProjector) projectField(field *responseField, value any, repo admittedRepository) (any, error) {
	if value == nil {
		return nil, nil
	}
	switch scope := relatedFields[fieldKey{field.parent, field.name}]; scope {
	case ForkParent, HeadRepository:
		binding, allowed, err := p.related(value, githubpolicy.PermContentsRead, repo)
		if err != nil || !allowed {
			return nil, err
		}
		return p.projectValue(field, field.typ, value, binding)
	case LinkedIssues, LinkedPullRequests:
		switch field.name {
		case "parent":
			binding, allowed, err := p.related(object(value)[itemRepoField], linkedPermissions[scope], repo)
			if err != nil || !allowed {
				return nil, err
			}
			return p.projectValue(field, field.typ, value, binding)
		case "repository":
			binding, ok := readBinding(object(value))
			if !ok || binding != repo.repositoryBinding {
				return nil, ErrRepositoryChanged
			}
		default:
			return p.projectLinkedConnection(field.nested, value, linkedPermissions[scope], repo)
		}
	}
	return p.projectValue(field, field.typ, value, repo)
}

func (p responseProjector) projectValue(field *responseField, typ *ast.Type, value any, repo admittedRepository) (any, error) {
	if value == nil {
		return nil, nil
	}
	if typ.Elem != nil {
		list, ok := value.([]any)
		if !ok {
			return nil, ErrUpstreamResponse
		}
		items := make([]any, len(list))
		for i, item := range list {
			out, err := p.projectValue(field, typ.Elem, item, repo)
			if err != nil {
				return nil, err
			}
			items[i] = out
		}
		return items, nil
	}
	if field.nested != nil {
		obj, ok := value.(map[string]any)
		if !ok {
			return nil, ErrUpstreamResponse
		}
		if field.boundToRepo {
			binding, ok := readBinding(object(obj[itemRepoField]))
			if !ok || binding != repo.repositoryBinding {
				return nil, ErrNotFound
			}
		}
		runtimeType := typ.Name()
		if len(field.runtimeTypes) != 0 {
			runtimeType, _ = obj[typeField].(string)
			if !slices.Contains(field.runtimeTypes, runtimeType) {
				return nil, ErrUpstreamResponse
			}
		}
		return p.projectObject(field.nested, obj, repo, runtimeType)
	}
	if !validScalar(typ.NamedType, value) {
		return nil, ErrUpstreamResponse
	}
	return value, nil
}

func validScalar(typ string, value any) bool {
	switch typ {
	case "Boolean":
		_, ok := value.(bool)
		return ok
	case "Int":
		n, ok := value.(json.Number)
		if !ok {
			return false
		}
		_, err := strconv.ParseInt(n.String(), 10, 32)
		return err == nil
	case "Float":
		_, ok := value.(json.Number)
		return ok
	default:
		_, ok := value.(string)
		return ok
	}
}

func (p responseProjector) related(value any, permission string, current admittedRepository) (admittedRepository, bool, error) {
	binding, ok := readBinding(object(value))
	if !ok {
		return admittedRepository{}, false, nil
	}
	related := admittedRepository{binding, permission}
	// A permission covers further resources of its own kind in the current
	// repository, but no others. A head in that repository adds no other
	// repository, so it needs no contents grant.
	if binding == current.repositoryBinding && (permission == current.permission || permission == githubpolicy.PermContentsRead) {
		return related, true, nil
	}
	if p.authorize == nil {
		return admittedRepository{}, false, nil
	}
	allowed, err := p.authorize(grantval.Pair{Permission: permission, Target: binding.target}, binding.id)
	return related, allowed, err
}

func (p responseProjector) projectLinkedConnection(shape responseObject, value any, permission string, current admittedRepository) (any, error) {
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, ErrUpstreamResponse
	}
	out := make(map[string]any, len(shape))
	count := 0
	for key, field := range shape {
		if !field.linkedNodes {
			continue
		}
		var nodes []any
		if obj[key] != nil {
			nodes, ok = obj[key].([]any)
			if !ok {
				return nil, ErrUpstreamResponse
			}
		}
		filtered := make([]any, 0, len(nodes))
		for _, node := range nodes {
			binding, allowed, err := p.related(object(node)[itemRepoField], permission, current)
			if err != nil {
				return nil, err
			}
			if !allowed {
				continue
			}
			view, err := p.projectValue(field, field.typ.Elem, node, binding)
			if err != nil {
				return nil, err
			}
			filtered = append(filtered, view)
		}
		out[key] = filtered
		count = max(count, len(filtered))
	}
	// Connection totals and cursors describe unseen nodes too. Only the
	// authorized portion of this response page contributes to the count.
	for key, field := range shape {
		switch field.name {
		case "totalCount":
			out[key] = count
		case "pageInfo":
			page := make(map[string]any, len(field.nested))
			for attr, f := range field.nested {
				if f.name == "hasNextPage" {
					page[attr] = false
				}
				if f.name == "endCursor" {
					page[attr] = nil
				}
			}
			out[key] = page
		case "__typename":
			if val, ok := obj[key].(string); ok {
				out[key] = val
			}
		}
	}
	return out, nil
}
