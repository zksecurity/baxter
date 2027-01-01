package statuspage

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/idp"
)

func TestHistoryDiffAcrossManualPolicy(t *testing.T) {
	events := []credservice.PolicyEvent{
		{Source: "Manual Policy Revoked", RelatedRevision: 1}, // already evicted
		{Revision: 2, Policy: `allow() :- request("gh.read", "acme/old").`},
		{Revision: 3, Manual: true, Policy: `allow() :- request("gh.read", "acme/manual").`},
		{Source: "Approved Message", Text: "Read the new repo"},
		{Revision: 4, Policy: `allow() :- request("gh.read", "acme/new").`},
		{Source: "Manual Policy Expired", RelatedRevision: 3},
		{Revision: 5, Policy: `allow() :- request("gh.read", "acme/new").`},
	}
	rec := httptest.NewRecorder()
	renderPage(rec, http.StatusOK, historyTemplate.Lookup("timeline"), historyPage{ID: "agent", Entries: historyEntries(events)})
	body := rec.Body.String()
	for _, want := range []string{"<strong>Manual Policy</strong>", "Manual Policy Expired", "Approved Message", "acme/old", "acme/new", "No changes."} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, absent := range []string{"Approved Policy", "acme/manual", "/policy/agent/1"} {
		if strings.Contains(body, absent) {
			t.Errorf("unexpected %q", absent)
		}
	}
	if strings.Count(body, "Show Changes") != 1 || strings.Count(body, "/policy/agent/3") != 2 || strings.Count(body, ">View Policy</a>") != 5 {
		t.Errorf("unexpected links or diffs: %s", body)
	}
}

func TestHistoryExplainsDiscardedDrafts(t *testing.T) {
	for _, status := range []string{"Instructions Changed", "Policy Draft Discarded"} {
		entries := historyEntries([]credservice.PolicyEvent{{Source: status}})
		if entries[0].Source != "Policy Draft Discarded" || !strings.Contains(entries[0].Text, "conversation changed") {
			t.Errorf("unexplained draft for %q", status)
		}
	}
}

func TestHistoryAndPolicyPages(t *testing.T) {
	id := strings.Repeat("a", 64)
	path := "/policy/" + id
	now := time.Now().UTC()
	svc := &reviewRenderService{}
	svc.history = credservice.PolicyHistory{
		Agent: "golden-thistle", Sequence: 9, Current: 2,
		Events: []credservice.PolicyEvent{
			{At: now, Origin: "T3", Source: "User Message", Text: "<script>stolen()</script>"},
			{At: now, Revision: 1, Policy: `allow() :- request("gh.read", "acme/old").`},
			{At: now, Source: "Approved Message", Text: "Push the fix"},
			{At: now, Key: 4, Operation: "git.push", Request: `request("git.push", "github.com/acme/widgets", "agent/golden-thistle/<fix>")`},
			{At: now, Revision: 2, Policy: `# @goal: Update <widgets>
allow() :- request("git.push", "github.com/acme/widgets", "agent/golden-thistle/dev").`},
			{At: now, Pending: true},
		},
	}
	h := NewHandler(svc, &stubUIAuth{}, auditlog.New(io.Discard, 8), "history", WithBaseURL("https://ui.example"), WithSessionLifetime(config.UISessionLifetime{Idle: time.Minute, Max: time.Hour}))
	h.now = func() time.Time { return now }
	cookie := httptest.NewRecorder()
	if err := h.createSession(cookie, "https://idp.example", idp.User{Sub: "1", Username: "approver-1"}); err != nil {
		t.Fatal(err)
	}
	get := func(url, seq string, auth bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "https://ui.example"+url, nil)
		if auth {
			r.AddCookie(cookie.Result().Cookies()[0])
		}
		if seq != "" {
			r.Header.Set("X-Baxter-History", seq)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	for _, url := range []string{path, path + "/2", path + "/current"} {
		if sanitizeNextPath(url, false) != url {
			t.Fatal("lost return path", url)
		}
		if r := get(url, "", false); r.Code == 200 || strings.Contains(r.Body.String(), "acme/") {
			t.Fatal("unauthenticated", r.Code)
		}
	}
	for _, bad := range []string{path + "/0", path + "/-1", path + "/02", path + "/2/3", path + "/", path + "?x", strings.ToUpper(path), path + "/+2"} {
		if sanitizeNextPath(bad, false) != "/" {
			t.Error("unsafe return path", bad)
		}
	}
	expect := func(url string, yes, no []string) string {
		t.Helper()
		r := get(url, "", true)
		if r.Code != 200 {
			t.Fatalf("%s returned %d", url, r.Code)
		}
		body := r.Body.String()
		for _, s := range yes {
			if !strings.Contains(body, s) {
				t.Errorf("%s missing %q", url, s)
			}
		}
		for _, s := range no {
			if strings.Contains(body, s) {
				t.Errorf("%s includes %q", url, s)
			}
		}
		return body
	}
	body := expect(path, []string{"<h1>History</h1>", `action="/agents/name"`, `value="` + path + `"`, "timeline-writing", "Show More", "Show Changes", "View Policy", `href="` + path + `/1"`, `href="` + path + `/2"`, "&lt;script&gt;stolen()", "&lt;fix&gt;", `class="added"`, `class="removed"`, `class="allow"`, `class="string"`}, []string{"Current Policy", "Policy 2", "bx intent", "<script>stolen()", "<fix>", `aria-current="page">Agents`, `<details open`, `<details class="timeline-diff" open`, "View Datalog"})
	for _, icon := range []string{"/static/history.svg", "/static/history-dark.svg"} {
		if !strings.Contains(body, icon+"?v=") {
			t.Errorf("missing history mascot %s", icon)
		}
		r := get(icon, "", false)
		if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "carrying a scroll") {
			t.Errorf("missing history image %s: %d", icon, r.Code)
		}
	}
	pos := -1
	for _, s := range []string{"timeline-writing", "View Policy", "Show Changes", "Show More", "Approved Message", "User Message"} {
		i := strings.Index(body, s)
		if i <= pos {
			t.Errorf("wrong order at %q", s)
		}
		pos = i
	}
	if strings.Count(body, ">View Policy</a>") != 2 {
		t.Error("expected a link per finished policy")
	}
	expect(path+"/2", []string{"<h1>Policy</h1>", `name="agent_id"`, "Description", "Datalog", `data-icon="git"`, "@goal: Update &lt;widgets&gt;", "Push", `class="string"`}, []string{"Symbols", `id="symbols"`, "⇐", "Everything Else", "Ask Policy Agent", "acme/old", "timeline-writing", "stolen()"})
	expect(path+"/1", []string{"acme/old", `src="/static/policy.svg`, `srcset="/static/policy-dark.svg`}, []string{"acme/widgets", "/static/history.svg", "/static/history-dark.svg"})
	for _, icon := range []string{"/static/policy.svg", "/static/policy-dark.svg"} {
		r := get(icon, "", false)
		if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "carrying a gavel") {
			t.Errorf("missing policy image %s: %d", icon, r.Code)
		}
	}
	expect(path+"/current", []string{"<h1>Policy</h1>", "@goal: Update &lt;widgets&gt;"}, []string{"acme/old"})
	svc.history.Current = 1
	expect(path+"/current", []string{"acme/old"}, []string{"@goal: Update"})
	svc.history.Current = 0
	if r := get(path+"/current", "", true); r.Code != http.StatusNotFound || strings.Contains(r.Body.String(), "acme/old") {
		t.Fatal("withdrawing a policy must disable the live link")
	}
	// The permanent link still identifies the same historical policy.
	expect(path+"/1", []string{"acme/old"}, []string{"@goal: Update"})
	if r := get(path+"/3", "", true); r.Code != 404 {
		t.Errorf("missing version: %d", r.Code)
	}
	now = now.Add(30 * time.Second)
	if r := get(path, "9", true); r.Code != 204 || r.Body.Len() != 0 {
		t.Errorf("unchanged: %d", r.Code)
	}
	if r := get(path, "8", true); r.Code != 200 || !strings.Contains(r.Body.String(), `data-history="9"`) || strings.Contains(r.Body.String(), "csrf_token") {
		t.Errorf("fragment: %d", r.Code)
	}
	now = now.Add(35 * time.Second)
	if r := get(path, "9", true); r.Code == 204 || strings.Contains(r.Body.String(), "acme/") {
		t.Fatal("poll extended the sign-in")
	}
}
