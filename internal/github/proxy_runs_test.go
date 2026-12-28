package github

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/ghproxy/policy"
	"github.com/zksecurity/baxter/internal/ghproxy/wire"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
	"github.com/zksecurity/baxter/internal/testfixture/policytest"
)

// runListFixture serves the runs of branch main. Each entry of sources is the
// head repository of one run, newest first.
type runListFixture struct {
	svc      *Service
	identity credservice.Identity
	sources  []string
	requests int
}

const runListSlug = "acme/widgets"

func newRunListFixture(t *testing.T) *runListFixture {
	t.Helper()
	mgr := newLiveManager(t)
	f := &runListFixture{identity: enrollGitHub(t, mgr)}
	// All readable forks live under other/, all unreadable ones under hidden/.
	// Keep the policy size fixed while varying how many sources GitHub returns.
	rules := livePolicy(t, [2]string{githubpolicy.PermActionsRead, runListSlug})
	rules += `
allow() :- request("gh.read", R), matches(R, "other/.*"),
           operation(Op), matches(Op, "gh[.](repo|release)[.].+").`
	policytest.Approve(t, mgr, f.identity, rules)
	f.svc = NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		f.requests++
		query := r.URL.Query()
		page, _ := strconv.Atoi(query.Get("page"))
		size, _ := strconv.Atoi(query.Get("per_page"))
		if page == 0 {
			page = 1
		}
		if r.URL.Path != fmt.Sprintf("/repositories/%d/actions/runs", githubrepo.ID(runListSlug)) || size == 0 {
			t.Errorf("unexpected request %s", r.URL)
		}
		rows := []any{}
		for i := (page - 1) * size; i < min(page*size, len(f.sources)); i++ {
			rows = append(rows, map[string]any{
				"id": i + 1, "workflow_id": 45, "run_number": 1, "display_title": f.sources[i],
				"created_at": "2026-01-02T03:04:05Z", "updated_at": "2026-01-02T03:04:05Z", "head_branch": "main",
				"repository":      map[string]any{"id": githubrepo.ID(runListSlug), "full_name": runListSlug},
				"head_repository": map[string]any{"id": githubrepo.ID(f.sources[i]), "full_name": f.sources[i]},
			})
		}
		reply := jsonResponse(r, http.StatusOK, map[string]any{"total_count": len(f.sources), "workflow_runs": rows})
		if page*size < len(f.sources) {
			reply.Header.Set("Link", `<https://api.github.com/next>; rel="next"`)
		}
		return reply, nil
	})}))
	t.Cleanup(f.svc.CloseIdleConnections)
	return f
}

func (f *runListFixture) get(t *testing.T, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, nil)
	req.Header.Set(wire.HostHeader, wire.APIHost)
	req.Header.Set(wire.MethodHeader, http.MethodGet)
	req.Header.Set(wire.TargetHeader, target)
	req.Header.Set(wire.ModeHeader, wire.ScopedReads)
	reply := httptest.NewRecorder()
	f.requests = 0
	f.svc.serveProxy(reply, req, f.identity)
	if f.requests > policy.MaxRESTPage {
		t.Errorf("%s made %d upstream requests", target, f.requests)
	}
	return reply
}

// follow reads a list as gh does and returns the number of runs before the
// list ends, and the status of the last reply.
func (f *runListFixture) follow(t *testing.T, target string) (runs, status int) {
	t.Helper()
	for {
		reply := f.get(t, target)
		if reply.Code != http.StatusOK {
			return runs, reply.Code
		}
		runs += strings.Count(reply.Body.String(), `"run_number"`)
		link := reply.Header().Get("Link")
		if link == "" {
			return runs, reply.Code
		}
		next, _, _ := strings.Cut(strings.TrimPrefix(link, "<"), ">")
		u, err := url.Parse(next)
		if err != nil {
			t.Fatal(err)
		}
		target = u.RequestURI()
	}
}

const branchRuns = "/repos/" + runListSlug + "/actions/runs?branch=main"

func repeatSource(source string, n int) []string {
	return slices.Repeat([]string{source}, n)
}

// Run IDs are positions in GitHub's list, so they are removed before comparing.
func withoutRunIDs(body string, sources int) string {
	for id := sources; id > 0; id-- {
		body = strings.ReplaceAll(body, fmt.Sprintf(`"id":%d,`, id), "")
		body = strings.ReplaceAll(body, fmt.Sprintf("/runs/%d", id), "/runs/N")
	}
	return body
}

// Pages, total and links must be the same with and without unreadable runs.
func TestScopedRunListDoesNotRevealHiddenRuns(t *testing.T) {
	f := newRunListFixture(t)
	const visible = 130
	for _, query := range []string{"&per_page=1", "&per_page=1&page=2", "&per_page=30", "&per_page=100", "&per_page=100&page=2", "&per_page=65&page=2", "&per_page=100&page=3"} {
		var want string
		for _, hidden := range []int{0, 1, 99, 100, 370, 870} {
			f.sources = append(repeatSource("hidden/fork", hidden), repeatSource(runListSlug, visible)...)
			reply := f.get(t, branchRuns+query)
			reply.Header().Del("X-Request-Id")
			got := fmt.Sprint(reply.Code, reply.Header(), withoutRunIDs(reply.Body.String(), len(f.sources)))
			if hidden == 0 {
				want = got
			}
			if reply.Code != http.StatusOK || got != want {
				t.Errorf("%s with %d hidden runs: %.300s, want %.300s", query, hidden, got, want)
			}
		}
	}
}

func TestScopedRunListIsCompleteOrFails(t *testing.T) {
	f := newRunListFixture(t)
	own, hidden := func(n int) []string { return repeatSource(runListSlug, n) }, func(n int) []string { return repeatSource("hidden/fork", n) }
	for _, tc := range []struct {
		name         string
		sources      []string
		query        string
		runs, status int
	}{
		{"none", nil, "&per_page=100", 0, 200},
		{"only hidden", hidden(1000), "&per_page=100", 0, 200},
		{"after hidden", append(hidden(999), own(1)...), "&per_page=1", 1, 200},
		{"exactly the bound", own(1000), "&per_page=100", 1000, 200},
		{"over the bound", own(1001), "&per_page=100", 1000, 422},
		{"over the bound with hidden", append(own(950), hidden(51)...), "&per_page=100", 950, 422},
		{"over the bound, only hidden", hidden(1001), "&per_page=1", 0, 422},
		{"over the bound at a page boundary", append(own(900), hidden(101)...), "&per_page=100", 900, 422},
	} {
		f.sources = tc.sources
		if runs, status := f.follow(t, branchRuns+tc.query); runs != tc.runs || status != tc.status {
			t.Errorf("%s: %d runs, HTTP %d, want %d, HTTP %d", tc.name, runs, status, tc.runs, tc.status)
		}
	}
	// Without a source filter every run is listed, and one page is one request.
	f.sources = append(hidden(500), own(501)...)
	if runs, status := f.follow(t, "/repos/"+runListSlug+"/actions/runs?per_page=100"); runs != 1000 || status != 422 || f.requests != 0 {
		t.Errorf("unfiltered list: %d runs, HTTP %d after %d requests", runs, status, f.requests)
	}
	// A full page does not need the rest of the list.
	f.sources = own(1001)
	if reply := f.get(t, branchRuns+"&per_page=30"); reply.Code != http.StatusOK || f.requests != 1 {
		t.Errorf("first page: HTTP %d after %d requests", reply.Code, f.requests)
	}
}

// The runs of many unreadable forks must not use up the limit on related
// repositories, which would hide the runs of a readable one.
func TestScopedRunListManyForks(t *testing.T) {
	f := newRunListFixture(t)
	for i := range maxRelatedRepositories + 1 {
		f.sources = append(f.sources, fmt.Sprintf("hidden/r%d", i))
	}
	f.sources = append(f.sources, "other/fork")
	reply := f.get(t, branchRuns+"&per_page=30")
	if body := reply.Body.String(); reply.Code != http.StatusOK || !strings.Contains(body, `"total_count":1`) || !strings.Contains(body, "other/fork") || strings.Contains(body, "hidden/") {
		t.Errorf("HTTP %d %s", reply.Code, body)
	}
}

// Only readable forks count against the limit. Beyond it the list fails.
func TestScopedRunListReadableForkLimit(t *testing.T) {
	var forks []string
	for i := range maxRelatedRepositories + 1 {
		forks = append(forks, fmt.Sprintf("other/r%d", i))
	}
	f := newRunListFixture(t)
	f.sources = append(slices.Clone(forks[:maxRelatedRepositories]), "hidden/fork")
	if runs, status := f.follow(t, branchRuns+"&per_page=100"); runs != maxRelatedRepositories || status != http.StatusOK {
		t.Errorf("at the limit: %d runs, HTTP %d", runs, status)
	}
	f.sources = forks
	if _, status := f.follow(t, branchRuns+"&per_page=100"); status != http.StatusUnprocessableEntity {
		t.Errorf("over the limit: HTTP %d", status)
	}
}
