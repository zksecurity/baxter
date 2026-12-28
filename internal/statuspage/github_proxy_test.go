package statuspage

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants"
)

func TestGitHubTokenApprovalWarning(t *testing.T) {
	row, ok := newPermissionRow(grants.Pair{Permission: githubpolicy.PermAPI}, "", nil)
	if !ok || row.Action != "GitHub API Request" || row.Target != "" || !row.Dangerous || row.FullAccessWarning != githubpolicy.TokenWarning {
		t.Fatalf("incorrect approval presentation for GitHub token: %+v", row)
	}
}

func TestAgentGitHubRequests(t *testing.T) {
	identity := testReviewIdentity()
	now := identity.EnrolledAt
	end := now.Add(6 * time.Hour)
	s := credservice.SessionView{
		Identity: identity, ID: "current", Intents: []credservice.IntentView{
			{ID: "manual", PolicyVersion: 1, AccessDuration: 6 * time.Hour, ExpiresAt: end},
			{ID: "message", Text: "Read issues", AccessDuration: time.Hour, ExpiresAt: now.Add(time.Hour)},
		},
	}
	add := func(id, perm, call, write string) {
		pair := credservice.ApprovePairView{Pair: grants.Pair{Permission: perm}}
		if githubpolicy.IsPermission(perm) {
			pair.Pair.Target = grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "widgets"}
			pair.RepoID, pair.RepoFullName = 12, "acme/widgets"
		}
		s.Grants = append(s.Grants, credservice.GrantView{
			ID: id, AutoIntentID: "manual", ManualPolicy: true, OwnedByActor: true, ReviewPairs: []credservice.ApprovePairView{pair},
			Only: call, GitHubWrite: write, AccessDuration: 6*time.Hour - 5*time.Millisecond, ExpiresAt: end, LastUsedAt: now,
		})
	}
	add("a", githubpolicy.PermAPI, "GET api.github.com/repos/acme/widgets/pulls", "")
	add("b", "sign:commit", "", "")
	s.Grants[1].AutoIntentID = "message"
	s.Grants[1].ManualPolicy = false
	s.Grants[1].ExpiresAt = now.Add(time.Hour)
	add("c", githubpolicy.PermPullRequestsWrite, "dev → main", "gh.pr.create")
	add("d", githubpolicy.PermAPI, "GET api.github.com/repos/acme/widgets/pulls/247", "")
	add("e", githubpolicy.PermGraphQL, "query viewer.repositories.nodes.name", "")
	svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{Sessions: []credservice.SessionView{s}}}
	get := renderTestUI(t, svc, nil)
	r := get(http.MethodGet, "/", nil)
	expectPage(t, r, http.StatusOK, []string{
		"Manual Policy", "Approved Message", ">Open PR</span>", "dev → main", "Dangerous", githubpolicy.TokenWarning, "api.github.com</bdi>",
		"query</span> <bdi>viewer.repositories.nodes.name", `name="grant_id" value="a"`, `name="grant_id" value="d"`,
		"Expires 2026-12-06 15:12 UTC", "Expires 2026-12-06 10:12 UTC",
	}, []string{"Approved Intent", "Can approve", "Permission Details Unavailable", "59.995s", "PR:Write"})
	body := r.Body.String()
	for _, heading := range []string{"<strong>GitHub</strong>", "<strong>API Requests</strong>", "<strong>GraphQL</strong>"} {
		if strings.Count(body, heading) != 1 {
			t.Errorf("expected a single %s", heading)
		}
	}
	pos := -1
	for _, want := range []string{"acme/widgets</bdi>", "API Requests", "pulls</bdi>", "pulls/247</bdi>", ">GraphQL<", "Signing:Commit"} {
		if n := strings.Index(body, want); n <= pos {
			t.Errorf("out of order or missing: %s", want)
		} else {
			pos = n
		}
	}
	// Any request must remain visible when all rows share source and term.
	svc.snapshot.Sessions[0].Grants = s.Grants[:1]
	s.Grants[0].LastUsedAt = time.Time{}
	expectPage(t, get(http.MethodGet, "/", nil), http.StatusOK, []string{"GET</span> <bdi>/repos/acme/widgets/pulls</bdi>", "api.github.com</bdi>", "API Requests"}, nil)

	// A second origin must not be presented as another path on the first.
	add("f", githubpolicy.PermAPI, "POST uploads.github.com/repos/acme/widgets/releases/1/assets", "")
	svc.snapshot.Sessions[0].Grants = s.Grants
	body = get(http.MethodGet, "/", nil).Body.String()
	if strings.Count(body, "<strong>API Requests</strong>") != 2 || !strings.Contains(body, "uploads.github.com</bdi>") || !strings.Contains(body, "POST</span> <bdi>/repos/acme/widgets/releases/1/assets") {
		t.Error("API requests for different hosts were combined or lost")
	}
}

func TestGitHubProxyLogDistinguishesDeliveryResult(t *testing.T) {
	log := auditlog.New(io.Discard, 10)
	get := renderTestUI(t, &reviewRenderService{}, log)
	for _, result := range []string{"complete", "revoked"} {
		log.Info("github_proxy_request", "request", "private-correlation", "session", "fixture-session", "grant", "fixture-grant",
			"method", "GET", "host", "api.github.com", "path", "/repos/private/fixture", "status", 200, "result", result)
	}
	expectPage(t, get(http.MethodGet, "/log", nil), http.StatusOK,
		[]string{"GitHub Proxy Request", "<dt>Status</dt><dd><bdi>200</bdi>", "<dt>Result</dt><dd><bdi>complete</bdi>", "<dt>Result</dt><dd><bdi>revoked</bdi>"},
		[]string{"private-correlation", "api.github.com", "/repos/private/fixture"})
}
