package policy

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	api "github.com/zksecurity/baxter/internal/github/githubapi"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants/grantval"
)

// MaxRESTPage and MaxRESTPageSize bound a list. GitHub returns no more than
// this number of runs for a filter either, although it links to a next page.
const (
	MaxRESTPage     = 10
	MaxRESTPageSize = 100
)

// ErrListTooLong refuses a list instead of returning a part of it as complete.
var ErrListTooLong = fmt.Errorf("%w: list too long", ErrInvalid)

var fullCommitSHA = regexp.MustCompile(`^[a-fA-F0-9]{40}$`)

var errPath = invalid("the path is not in the expected form")

var pathEscapeSequence = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// REST binds a response projection to a validated repository-relative route.
// Suffix holds decoded path components. The dispatcher prepends the repository's
// authorized numeric ID and escapes each component when building the request.
type REST struct {
	Read
	Suffix []string
	Query  url.Values
	ID     int64

	page, perPage int
}

func PlanREST(method, escapedPath, rawQuery string) (REST, error) {
	plan, err := planREST(method, escapedPath, rawQuery)
	if errors.Is(err, ErrUnmapped) {
		// An unusual spelling of a supported route is not another operation.
		if decoded, pathErr := url.PathUnescape(escapedPath); pathErr == nil && path.Clean(decoded) != escapedPath {
			if _, err := planREST(method, path.Clean(decoded), rawQuery); !errors.Is(err, ErrUnmapped) {
				return REST{}, errPath
			}
		}
	}
	return plan, err
}

func planREST(method, escapedPath, rawQuery string) (REST, error) {
	rest, ok := strings.CutPrefix(escapedPath, "/repos/")
	if method != http.MethodGet || !ok {
		return REST{}, ErrUnmapped
	}
	names := strings.Split(rest, "/")
	if len(names) < 2 {
		return REST{}, ErrUnmapped
	}
	plan := REST{Suffix: names[2:]}
	permission := githubpolicy.PermContentsRead
	switch {
	case len(plan.Suffix) == 0:
		plan.Operation = RepositoryView
	case restPath(plan.Suffix, "readme"):
		plan.Operation = RepositoryREADME
	case restPath(plan.Suffix, "releases", "latest"):
		plan.Operation = ReleaseView
	case restPath(plan.Suffix, "releases", ":id"):
		plan.Operation = ReleaseView
		plan.ID, _ = strconv.ParseInt(plan.Suffix[1], 10, 64)
	case len(plan.Suffix) >= 3 && restPath(plan.Suffix[:2], "releases", "tags"):
		// A release tag and a workflow file name are the only route components
		// that may be escaped. GitHub has no route below a tag, so the rest of
		// the path is the tag. Reject an escape that would acquire meaning on a
		// second decode.
		sentTag := strings.Join(plan.Suffix[2:], "/")
		tag, err := url.PathUnescape(sentTag)
		if err != nil || len(tag) > 256 || githubpolicy.ValidateUTF8TagName(tag) != nil || pathEscapeSequence.MatchString(tag) ||
			sentTag != url.PathEscape(tag) && sentTag != unescapedTagPath(tag) {
			return REST{}, invalid("the release tag is not valid or not escaped as expected")
		}
		// One component, so the request upstream has the slashes escaped.
		plan.Suffix = []string{"releases", "tags", tag}
		plan.Operation = ReleaseView
	default:
		permission = githubpolicy.PermActionsRead
		if !plan.registerActions() {
			if badRouteID(plan.Suffix) {
				return REST{}, invalid("the path has an invalid ID or file name")
			}
			return REST{}, ErrUnmapped
		}
	}
	target, err := githubpolicy.ParseRepoTarget(names[0] + "/" + names[1])
	if err != nil {
		return REST{}, ErrInvalid
	}
	plan.Grant = grantval.Pair{Permission: permission, Target: target}
	if err := plan.setQuery(rawQuery); err != nil {
		return REST{}, err
	}
	return plan, nil
}

// unescapedTagPath returns the path that gh 2.46 sends for a tag. It puts the
// tag in a URL as is, and net/http escapes the path only if it has to. A tag
// with a percent sign has no such path: gh fails or asks for another tag.
func unescapedTagPath(tag string) string {
	if strings.Contains(tag, "%") {
		return ""
	}
	return (&url.URL{Path: tag, RawPath: tag}).EscapedPath()
}

// workflowFilename decodes the one path component that gh sends for a workflow
// file. It refuses a second path separator, and an escape that would acquire
// meaning on a second decode.
func workflowFilename(sent string) (string, bool) {
	name, err := url.PathUnescape(sent)
	lower := strings.ToLower(name)
	if err != nil || len(name) > 255 || !utf8.ValidString(name) || sent != url.PathEscape(name) ||
		!strings.HasSuffix(lower, ".yml") && !strings.HasSuffix(lower, ".yaml") ||
		strings.ContainsAny(name, `/\`) || strings.ContainsFunc(name, unicode.IsControl) || pathEscapeSequence.MatchString(name) {
		return "", false
	}
	return name, true
}

func (p *REST) registerActions() bool {
	switch {
	case restPath(p.Suffix, "check-runs", ":id", "annotations"):
		p.Operation = RunAnnotations
		p.ID, _ = strconv.ParseInt(p.Suffix[1], 10, 64)
		return true
	case restPath(p.Suffix, "actions", "jobs", ":id"):
		p.Operation = RunJob
	case restPath(p.Suffix, "actions", "runs"):
		p.Operation = RunList
	case restPath(p.Suffix, "actions", "runs", ":id"):
		p.Operation = RunView
	case restPath(p.Suffix, "actions", "runs", ":id", "jobs"):
		p.Operation = RunJobs
	case restPath(p.Suffix, "actions", "runs", ":id", "artifacts"):
		p.Operation = RunArtifacts
	case restPath(p.Suffix, "actions", "workflows", ":id", "runs"):
		p.Operation = RunList
	case restPath(p.Suffix, "actions", "workflows", ":id"):
		p.Operation = WorkflowView
	case len(p.Suffix) == 3 && restPath(p.Suffix[:2], "actions", "workflows"):
		name, ok := workflowFilename(p.Suffix[2])
		if !ok {
			return false
		}
		p.Suffix = []string{"actions", "workflows", name}
		p.Operation = WorkflowView
	case restPath(p.Suffix, "actions", "workflows"):
		p.Operation = WorkflowList
	default:
		return false
	}
	if len(p.Suffix) > 2 {
		p.ID, _ = strconv.ParseInt(p.Suffix[2], 10, 64)
	}
	return true
}

// badRouteID reports whether a path is a supported route apart from its ID.
func badRouteID(path []string) bool {
	for _, route := range [][]string{
		{"releases", ":id"},
		{"check-runs", ":id", "annotations"},
		{"actions", "jobs", ":id"},
		{"actions", "runs", ":id"},
		{"actions", "runs", ":id", "jobs"},
		{"actions", "runs", ":id", "artifacts"},
		{"actions", "workflows", ":id"},
		{"actions", "workflows", ":id", "runs"},
	} {
		at := slices.Index(route, ":id")
		if len(path) != len(route) {
			continue
		}
		if _, ok := workflowFilename(path[at]); ok && route[1] == "workflows" {
			continue // GitHub also takes a workflow file name
		}
		route[at] = path[at]
		if slices.Equal(path, route) {
			return true
		}
	}
	return false
}

func restPath(path []string, pattern ...string) bool {
	if len(path) != len(pattern) {
		return false
	}
	for i, part := range pattern {
		switch part {
		case ":id":
			id, err := strconv.ParseInt(path[i], 10, 64)
			if err != nil || id <= 0 || strconv.FormatInt(id, 10) != path[i] {
				return false
			}
		default:
			if path[i] != part {
				return false
			}
		}
	}
	return true
}

func (p *REST) setQuery(raw string) error {
	if len(raw) > 2048 {
		return ErrInvalid
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return ErrInvalid
	}
	// A malformed value counts before an unsupported parameter: only the
	// latter can need broader access.
	unsupported := false
	for key, entries := range values {
		if len(entries) != 1 || entries[0] == "" {
			return ErrInvalid
		}
		switch key {
		case "ref":
			if p.Operation != RepositoryREADME {
				unsupported = true
			} else if githubpolicy.ValidateUTF8BranchName(entries[0]) != nil {
				return ErrInvalid
			}
		case "per_page", "page":
			unsupported = unsupported || !p.paged()
		case "exclude_pull_requests":
			if entries[0] != "true" && entries[0] != "false" {
				return ErrInvalid
			}
			unsupported = unsupported || (p.Operation != RunList && p.Operation != RunView) || entries[0] != "true"
		case "branch", "head_sha":
			if p.Operation != RunList {
				unsupported = true
			} else if key == "branch" && githubpolicy.ValidateUTF8BranchName(entries[0]) != nil {
				return invalid("the branch filter is not a valid branch name")
			} else if key == "head_sha" && !fullCommitSHA.MatchString(entries[0]) {
				return invalid("the commit filter is not a full commit SHA of 40 characters")
			}
		case "event", "status", "actor", "created":
			if p.Operation != RunList {
				unsupported = true
			} else if key == "actor" && githubpolicy.IsViewerRelative(entries[0]) {
				return invalid("the user filter must be a login name, not @me")
			} else if githubpolicy.ValidateCIRunsFilters(api.CIRunsInput{Event: entries[0]}) != nil {
				return invalid("the " + key + " filter is not valid")
			}
		default:
			unsupported = true
		}
	}
	page, perPage := 1, 30
	for key, number := range map[string]*int{"page": &page, "per_page": &perPage} {
		if value := values.Get(key); value != "" {
			*number, err = strconv.Atoi(value)
			if err != nil || *number <= 0 || strconv.Itoa(*number) != value {
				return ErrInvalid
			}
		}
	}
	if perPage > MaxRESTPageSize {
		return ErrInvalid
	}
	if page > MaxRESTPage {
		return ErrListTooLong
	}
	if unsupported {
		return ErrUnmapped
	}
	if p.Operation == RunList || p.Operation == RunView {
		values.Set("exclude_pull_requests", "true")
	}
	p.Query, p.page, p.perPage = values, page, perPage
	return nil
}

// NextQuery rebuilds the next-page query from an admitted request, retaining
// all of its filters. After the last page that Baxter reads, the query is one
// that PlanREST refuses, so that gh reports an error and not a partial list.
func (p REST) NextQuery() (string, error) {
	if !p.paged() {
		return "", ErrUpstreamResponse
	}
	values := make(url.Values, len(p.Query)+1)
	for key, entries := range p.Query {
		values[key] = entries
	}
	values.Set("page", strconv.Itoa(p.page+1))
	return values.Encode(), nil
}

// FiltersSource reports whether the runs are selected by their source. Such a
// list must leave out the runs whose source is redacted.
func (p REST) FiltersSource() bool {
	return p.Operation == RunList && (p.Query.Has("branch") || p.Query.Has("head_sha"))
}

// Window returns the positions of the first entry of the page and of the first
// entry after it.
func (p REST) Window() (start, end int) {
	return (p.page - 1) * p.perPage, p.page * p.perPage
}

func (p REST) paged() bool {
	switch p.Operation {
	case RunList, RunJobs, RunAnnotations, RunArtifacts, WorkflowList:
		return true
	default:
		return false
	}
}
