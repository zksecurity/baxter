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

func TestHistoryLinkBesideGrantCount(t *testing.T) {
	active, idle := strings.Repeat("a", 64), strings.Repeat("b", 64)
	svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{
		Sessions: []credservice.SessionView{{
			Identity: testReviewIdentity(), ID: "current", HistoryID: active, HasLivePolicy: true,
			Intents: []credservice.IntentView{{ID: "manual", PolicyVersion: 3, ExpiresAt: time.Now().Add(time.Hour), AccessDuration: time.Hour}},
		}},
		PastAgents: []credservice.SessionView{{
			Identity: credservice.IdentityView{Name: "scenic-octopus", Client: "t3"}, HistoryID: idle,
		}},
	}}
	get := renderTestUI(t, svc, nil)
	body := get(http.MethodGet, "/", nil).Body.String()
	if !strings.Contains(body, `<details class="inactive-agents">`) || !strings.Contains(body, ">1 Inactive Agent<") {
		t.Fatal("history-only enrollment should be listed separately and initially collapsed")
	}
	for _, id := range []string{active, idle} {
		link := `<a class="history-link" href="/policy/` + id + `">History</a>`
		before, _, found := strings.Cut(body, link)
		if !found || strings.Count(body, link) != 1 || strings.LastIndex(before, `<summary class="agent-summary-line`) <= strings.LastIndex(before, "</summary>") {
			t.Errorf("missing or misplaced history link for %s", id)
		}
	}
	if strings.Count(body, `/current">Policy</a>`) != 1 || !strings.Contains(body, `href="/policy/`+active+`/current">Policy</a>`) {
		t.Error("only a live generated policy should get a current link")
	}
	if strings.Contains(body, "Active Intents") || strings.Contains(body, "1 intent") {
		t.Error("obsolete intent labels on Agents")
	}
	if !strings.Contains(body, `href="/policy/`+active+`/3"`) || strings.Contains(body, `href="/policy/current`) {
		t.Error("active policy must link to the persistent history")
	}
}

func TestAgentGitHubRequests(t *testing.T) {
	identity := testReviewIdentity()
	now := identity.EnrolledAt
	end := now.Add(6 * time.Hour)
	s := credservice.SessionView{
		Identity: identity, ID: "current", HasLivePolicy: true, PolicyPauseAt: now.Add(24 * time.Hour),
		Intents: []credservice.IntentView{
			{ID: "manual", PolicyVersion: 1, AccessDuration: 6 * time.Hour, ExpiresAt: end},
			{ID: "message", Text: "Read issues"},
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
	s.Grants[1].Lifetime = "policy"
	s.Grants[1].AccessDuration = 0
	s.Grants[1].ExpiresAt = s.PolicyPauseAt
	add("c", githubpolicy.PermPullRequestsWrite, "dev → main", "gh.pr.create")
	add("d", githubpolicy.PermAPI, "GET api.github.com/repos/acme/widgets/pulls/247", "")
	add("e", githubpolicy.PermGraphQL, "query viewer.repositories.nodes.name", "")
	svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{Sessions: []credservice.SessionView{s}}}
	get := renderTestUI(t, svc, nil)
	r := get(http.MethodGet, "/", nil)
	expectPage(t, r, http.StatusOK, []string{
		">Manual</a>", ">Auto</a>", ">Open PR</span>", "dev → main", "api.github.com</bdi>",
		"query</span> <bdi>viewer<wbr>.repositories<wbr>.nodes<wbr>.name", `name="grant_id" value="a"`, `name="grant_id" value="d"`,
		"Expires 2026-12-06 15:12 UTC", "Policy pauses 2026-12-07 09:12 UTC if unused",
	}, []string{"Expires 2026-12-07", "Lifetime Unavailable", "Approved Intent", "Approved Message", "Manual Policy", "Can approve", "Permission Details Unavailable", "59.995s", "PR:Write"})
	body := r.Body.String()
	for _, heading := range []string{"<strong>GitHub</strong>", "<strong>API Requests</strong>", "<strong>GraphQL</strong>"} {
		if strings.Count(body, heading) != 1 {
			t.Errorf("expected a single %s", heading)
		}
	}
	pos := -1
	for _, want := range []string{"acme/widgets</bdi>", "API Requests", "pulls</bdi>", "pulls<wbr>/247</bdi>", ">GraphQL<", "Signing:Commit"} {
		if n := strings.Index(body, want); n <= pos {
			t.Errorf("out of order or missing: %s", want)
		} else {
			pos = n
		}
	}
	// Any request must remain visible when all rows share source and term.
	svc.snapshot.Sessions[0].Grants = s.Grants[:1]
	s.Grants[0].LastUsedAt = time.Time{}
	expectPage(t, get(http.MethodGet, "/", nil), http.StatusOK, []string{"GET</span> <bdi>/repos<wbr>/acme<wbr>/widgets<wbr>/pulls</bdi>", "api.github.com</bdi>", "API Requests"}, []string{"Dangerous", githubpolicy.TokenWarning})

	// A second origin must not be presented as another path on the first.
	add("f", githubpolicy.PermAPI, "POST uploads.github.com/repos/acme/widgets/releases/1/assets", "")
	add("g", githubpolicy.PermAPI, "DELETE api.github.com/repos/acme/widgets/issues/1/labels", "")
	add("h", githubpolicy.PermGraphQL, "mutation addComment", "")
	svc.snapshot.Sessions[0].Grants = s.Grants
	body = get(http.MethodGet, "/", nil).Body.String()
	if strings.Count(body, "<strong>API Requests</strong>") != 2 || !strings.Contains(body, "uploads.github.com</bdi>") || !strings.Contains(body, "<bdi>/repos<wbr>/acme<wbr>/widgets<wbr>/releases<wbr>/1<wbr>/assets") {
		t.Error("API requests for different hosts were combined or lost")
	}
	if strings.Count(body, githubpolicy.TokenWarning) != 2 {
		t.Error("expected a warning only on each modifying REST operation")
	}
	for _, test := range []struct{ method, level string }{
		{"GET", ""}, {"query", ""}, {"DELETE", "high"}, {"POST", "medium"}, {"mutation", "medium"},
	} {
		_, suffix, ok := strings.Cut(body, ">"+test.method+"</span> <bdi>")
		row, _, _ := strings.Cut(suffix, "</li>")
		before, controls, found := strings.Cut(row, `class="grant-controls"`)
		warning, _, revoke := strings.Cut(controls, `class="revoke-form"`)
		if !ok || !found || !revoke || strings.Contains(before, "risk-tip") ||
			strings.Contains(warning, "risk-tip") != (test.level != "") ||
			(test.level != "" && !strings.Contains(warning, `data-risk="`+test.level+`"`)) {
			t.Errorf("wrong warning or placement for %s", test.method)
		}
	}
	summary, _, _ := strings.Cut(body, `<div class="agent-body">`)
	if strings.Count(summary, `data-risk="high"`) != 1 || strings.Contains(summary, `data-risk="medium"`) {
		t.Error("summary did not use the highest grant risk")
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
