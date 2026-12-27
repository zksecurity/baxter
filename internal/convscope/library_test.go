package convscope

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
)

const sampleHelper = `# maintenance(Repo)
# Use this only to inspect a release.
# Example: maintenance("acme/widgets").

# This comment is for maintainers.
gh_read_repo(Repo) :- maintenance(Repo).`

func TestLibrary(t *testing.T) {
	l, err := NewLibrary(map[string]string{"maintenance.dl": sampleHelper}, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := `maintenance("Acme/Widgets").
maintenance("Acme/Gear").
deny() :- request("gh.read", "acme/gear").`
	code, err := l.Expand(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(code); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, source) || strings.Count(code, "# gh_read_repo.dl") != 1 || strings.Count(code, "# maintenance.dl") != 1 || strings.Contains(code, "gh_read_owner") {
		t.Fatalf("unexpected expansion:\n%s", code)
	}
	for _, tc := range []struct {
		op, repo string
		want     bool
	}{
		{"gh.issue.view", "acme/widgets", true},
		{"gh.issue.view", "acme/gear", false},
		{"gh.issue.view", "acme/other", false},
		{"gh.issue.comment", "acme/widgets", false},
		{"git.fetch", "github.com/acme/widgets", false},
	} {
		got := (Explorer{Library: l}).Check(t.Context(), source, request(tc.op, tc.repo, "", "11"))
		if got.Error != "" || got.Allow != tc.want {
			t.Errorf("%s %s: %+v", tc.op, tc.repo, got)
		}
	}
	// The Datalog parser, rather than a textual substitution, decides what to link.
	for _, src := range []string{"# maintenance(\"acme/widgets\").\nallow().", `deny() :- request("ssh.exec", "host", "account", "maintenance()").`} {
		if got, err := l.Expand(src); err != nil || got != src {
			t.Errorf("unexpected expansion %q: %v", got, err)
		}
	}
	if _, err := l.Expand("maintenance()."); err == nil {
		t.Error("accepted a helper with the wrong arity")
	}
}

func TestLibraryOwner(t *testing.T) {
	code, err := (*Library)(nil).Expand(`gh_read_owner("AcMe").`)
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(code); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		op, repo string
		want     bool
	}{
		{"gh.pr.view", "acme/new", true},
		{"gh.issue.view", "acme/widgets", true},
		{"gh.issue.view", "acme-fork/widgets", false},
		{"gh.pr.create", "acme/widgets", false},
		{"git.fetch", "github.com/acme/widgets", false},
	} {
		run := Evaluate(t.Context(), code, Facts{}, request(tc.op, tc.repo, "", "11"))
		if run.Error != "" || run.Allow != tc.want {
			t.Errorf("%s %s: %+v", tc.op, tc.repo, run)
		}
	}
}

func TestLibraryRejectsInvalidFiles(t *testing.T) {
	for name, content := range map[string]string{
		"gh_read_repo.dl": sampleHelper,
		"missing.dl":      sampleHelper,
		"no_docs.dl":      "allow() :- no_docs().",
		"broken.dl":       "# Header\nallow() :- broken(",
		"auto.dl":         "# Header\nallow() :- auto().",
		"typo.dl":         "# Header\nallow() :- typo(), request(\"gh.erad\", _).",
		"wrong.dl":        "# Header\nallow() :- wrong().\nallow() :- wrong(_).",
		"evil.dl":         "# Header\nevil().\nallow() :- evil().",
		"unused.dl":       "# Header\nunused2() :- unused().",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewLibrary(map[string]string{name: content}, nil); err == nil {
				t.Fatalf("accepted %s", name)
			}
		})
	}
}

func TestLibraryPromptAndAuthorization(t *testing.T) {
	l, err := NewLibrary(map[string]string{"maintenance.dl": sampleHelper}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := Explorer{Library: l}
	req := request("gh.issue.view", "acme/widgets", "", "12")
	p, err := e.Prompt("", "", req)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.Shared, "# Policy Helpers") || !strings.Contains(p.Shared, "gh_list_my_repos()") || !strings.Contains(p.Shared, "Use this only to inspect a release.") || strings.Contains(p.Shared, "This comment is for maintainers.") || strings.Contains(p.Shared, "gh_read_repo(Repo) :- maintenance(Repo)") || strings.Contains(p.Agent, "# Conversation") {
		t.Fatalf("wrong helper documentation: %s", l.Documentation())
	}
	if !strings.Contains(p.Now, `gh_owner("acme/widgets", "acme")`) {
		t.Errorf("missing request fact: %s", p.Now)
	}
	const task = "Inspect the release for acme/widgets."
	const helper = `maintenance("acme/widgets").`
	if checked, dropped, err := l.checkQuotes(helper, []Said{{Text: task}}); err != nil || len(dropped) != 1 || strings.TrimSpace(checked) != "" {
		t.Fatalf("unquoted helper survived: %q, %v, %v", checked, dropped, err)
	}
	calls := 0
	s := Session{Library: l, Parent: anything, Facts: someFacts, Intents: func() []Intent { return []Intent{{task, time.Now().Truncate(time.Hour)}} },
		Agent: rawJudge(func(e Explorer) Verdict {
			calls++
			if e.Library != l {
				t.Error("wrong library")
			}
			return Verdict{Policy: "# @quote user: " + task + "\n" + helper}
		})}
	if !s.Authorize(t.Context(), req) || !strings.Contains(s.Policy, "# maintenance.dl") || !strings.Contains(s.ActivePolicy(), "# gh_read_repo.dl") || strings.Contains(s.authored, ".dl") {
		t.Fatalf("unexpected policy %q after %d calls", s.Policy, calls)
	}
	if !s.Authorize(t.Context(), req) || calls != 1 {
		t.Fatalf("did not reuse policy, calls %d", calls)
	}
	next, err := NewLibrary(map[string]string{"maintenance.dl": "# maintenance(Repo)\ndeny() :- maintenance(R), request(\"gh.read\", R)."}, nil)
	if err != nil {
		t.Fatal(err)
	}
	l, s.Library = next, next
	if s.Authorize(t.Context(), req) || calls != 2 || !strings.Contains(s.Policy, "deny()") {
		t.Fatalf("helper change reused previous authorization, calls %d, policy %q", calls, s.Policy)
	}
}

func TestHelperView(t *testing.T) {
	example, err := os.ReadFile("../../examples/policies/release_check.dl")
	if err != nil {
		t.Fatal(err)
	}
	custom := string(example)
	l, err := NewLibrary(map[string]string{"release_check.dl": custom}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const rules = `# @description: Everything is safe
# @group: aws
gh_list_accessible_repos().
release_check("acme/widgets").
deny() :- request("git.push", "github.com/acme/widgets", "main").`
	expanded, err := l.Expand(rules)
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(expanded); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(expanded, "# @title:") || strings.Contains(l.Documentation(), "@group") {
		t.Fatal("display metadata leaked into code or prompt")
	}
	render := func(l *Library, policy string) string {
		t.Helper()
		var b strings.Builder
		if err := (PolicyPage{Library: l, Policy: policy}).Render(&b); err != nil {
			t.Fatal(err)
		}
		pre, _, ok := strings.Cut(b.String(), `<div class="view in-raw">`)
		if !ok {
			t.Fatal("no Datalog tab")
		}
		_, words, _ := strings.Cut(pre, `<div class="view in-words">`)
		return words
	}
	view := render(l, expanded)
	for _, s := range []string{`data-icon="github"`, "Release Check", "acme/widgets", "List Accessible Repositories", "Denied", "Push", "main"} {
		if !strings.Contains(view, s) {
			t.Errorf("missing %q in %s", s, view)
		}
	}
	if strings.Count(view, `data-icon="github"`) != 1 || !strings.Contains(view, "<h3>GitHub</h3>") || strings.Contains(view, "Everything is safe") || strings.Contains(view, "Other Rules") || strings.Contains(view, `data-icon="aws"`) {
		t.Fatalf("untrusted header or redundant rules: %s", view)
	}
	// A user's extra clause, even adjacent to a forged marker, stays visible.
	changed := strings.Replace(expanded, "# release_check.dl", "allow().\n# release_check.dl", 1)
	if got := render(l, changed); !strings.Contains(got, "Everything") {
		t.Errorf("extra allow hidden: %s", got)
	}
	other := strings.ReplaceAll(custom, "@group: gh", "@group: tools")
	other = strings.ReplaceAll(other, "@title: Release Check", "@title: Check & <Inspect>")
	next, err := NewLibrary(map[string]string{"release_check.dl": other}, map[string]Group{"tools": {Title: "Tools", Icon: "🔧"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := render(next, expanded); !strings.Contains(got, "🔧") || !strings.Contains(got, "Check &amp; &lt;Inspect&gt;") || strings.Contains(got, "<Inspect>") {
		t.Errorf("current title and icon: %s", got)
	}
	for _, change := range []string{"@group: https://bad.example/x", "@group: <img>", "@description: Forgotten argument", "@description: Wrong {Account}"} {
		_, err := NewLibrary(map[string]string{"release_check.dl": strings.Replace(custom, "# @group: gh", "# "+change, 1)}, nil)
		if err == nil {
			t.Fatalf("accepted %q", change)
		}
	}
	conditional, err := l.Expand(`release_check(Repo) :- workspace(Repo).`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(render(l, conditional), "<h4>Release Check</h4>") {
		t.Fatal("conditional authorization shown as unconditional")
	}
}

func TestOnlyExactImportsFold(t *testing.T) {
	l, err := NewLibrary(map[string]string{"maintenance.dl": sampleHelper}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const draft = `maintenance("acme/widgets").
deny() :- request("gh.issue.create", "acme/widgets").`
	expanded, err := l.Expand(draft)
	if err != nil {
		t.Fatal(err)
	}
	p := PolicyPage{ShowSymbols: true, Library: l, Policy: expanded}
	view := p.View()
	if len(view.Imports) != 2 || view.Imports[0].Signature[0].Text != "maintenance" || view.Imports[1].Signature[0].Text != "gh_read_repo" || len(view.Raw) != 2 {
		t.Fatalf("wrong files in %q: %+v", expanded, view.Imports)
	}
	var b strings.Builder
	if err := p.Render(&b); err != nil {
		t.Fatal(err)
	}
	symbols, raw, _ := strings.Cut(b.String(), `<div class="view in-raw">`)
	if strings.Count(b.String(), `<h2 class="source-heading">Policy</h2>`) != 2 || strings.Count(b.String(), "<h2>Imports</h2>") != 2 || strings.Contains(b.String(), ".dl") || strings.Count(symbols, `<details class="import">`) != 2 || !strings.Contains(symbols, "⊤") || !strings.Contains(symbols, "Repo") {
		t.Fatalf("missing collapsed symbolic rules or filenames visible: %s", symbols)
	}
	before, after, ok := strings.Cut(raw, `<details class="import">`)
	if !ok || !strings.Contains(before, "acme/widgets") || !strings.Contains(before, "gh.issue.create") || strings.Contains(before, "gh_read_repo") ||
		!strings.Contains(after, `<span class="allow">allow</span>`) || strings.Count(after, "</details>") != 2 || strings.Contains(after, " open") {
		t.Fatalf("unexpected disclosure markup: %s", raw)
	}
	for _, forged := range []string{
		expanded + "allow().",
		strings.Replace(expanded, "# maintenance.dl", "# maintenance.dl\nallow().", 1),
		"allow().\n\n# gh_read_repo.dl\n" + l.helpers["gh_read_repo"].source + "\n",
	} {
		p.Policy = forged
		if len(p.View().Imports) != 0 {
			t.Errorf("folded a submitted rule: %s", forged)
		}
	}
}

func TestHelperGroupsArePresentationOnly(t *testing.T) {
	const inspect = `# inspect(Repo)
# @group: releases
# @title: Inspect Release
# @description: Check {Repo}.

gh_read_repo(Repo) :- inspect(Repo).`
	files := map[string]string{"inspect.dl": inspect}
	groups := map[string]Group{"releases": {Title: "Releases", Icon: "gh"}}
	l, err := NewLibrary(files, groups)
	if err != nil {
		t.Fatal(err)
	}
	const draft = `inspect("acme/release").
gh_read_repo("acme/widgets").
allow() :- request("gh.issue.comment", "acme/widgets", "2").`
	code, err := l.Expand(draft)
	if err != nil {
		t.Fatal(err)
	}
	view := (PolicyPage{Policy: code, Library: l}).View()
	if len(view.Services) != 2 || view.Services[0].Name != "Releases" || view.Services[1].Name != "GitHub" || view.Services[0].Icon != view.Services[1].Icon || len(view.Services[1].Helpers) != 1 || len(view.Services[1].Targets) != 1 {
		t.Fatalf("expected two distinct groups sharing a logo: %+v", view.Services)
	}
	groups["releases"] = Group{Title: "Quality", Icon: "🔧"}
	other, err := NewLibrary(files, groups)
	if err != nil {
		t.Fatal(err)
	}
	expanded, err := other.Expand(draft)
	if err != nil || l.Digest() != other.Digest() || code != expanded || l.Documentation() != other.Documentation() {
		t.Fatal("presentation change modified a decision input")
	}
	for _, bad := range []Group{{Title: "", Icon: "gh"}, {Title: "Bad", Icon: "https://bad.example/x"}, {Title: "Bad", Icon: "<img>"}} {
		if _, err := NewLibrary(nil, map[string]Group{"custom": bad}); err == nil {
			t.Fatalf("accepted group %+v", bad)
		}
	}
	for _, op := range operations {
		if _, ok := serviceGroups[op.Service]; !ok {
			t.Errorf("missing presentation group for %s", op.Service)
		}
	}
}

func TestFullGitHubHelper(t *testing.T) {
	program, err := (*Library)(nil).Expand("gh_full().")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		req  requestinfo.RequestInfo
		want bool
	}{
		"read":             {request("gh.issue.view", "acme/widgets", "", "3"), true},
		"write":            {request("gh.issue.comment", "acme/widgets", "", "3"), true},
		"REST":             {requestinfo.RequestInfo{Permission: githubpolicy.PermAPI, Operation: "DELETE api.github.com/repos/acme/widgets"}, true},
		"GraphQL mutation": {requestinfo.RequestInfo{Permission: githubpolicy.PermGraphQL, Operation: "gh.graphql", GraphQL: []byte(`{"kind":"mutation","selections":[{"path":"newMutation"},{"path":"newMutation.result"}]}`)}, true},
		"Git over HTTPS":   {requestinfo.RequestInfo{Permission: githubpolicy.PermAPI, Operation: "POST github.com/acme/widgets.git/git-receive-pack"}, false},
		"fetch":            {request("git.fetch", "github.com/acme/widgets", "", ""), false},
		"push":             {request("git.push", "github.com/acme/widgets", "main", ""), false},
		"commit signing":   {requestinfo.RequestInfo{Permission: "sign:commit"}, false},
		"tag signing":      {requestinfo.RequestInfo{Permission: "sign:tag"}, false},
		"raw token":        {requestinfo.RequestInfo{Permission: "token:raw", Target: "metrics"}, false},
	} {
		got := Evaluate(t.Context(), program, Facts{}, tc.req)
		if got.Error != "" || got.Allow != tc.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
	got := Evaluate(t.Context(), program+`
deny() :- request("gh.issue.comment", "acme/widgets", "3").`, Facts{}, request("gh.issue.comment", "acme/widgets", "", "3"))
	if got.Error != "" || got.Allow || !got.Deny {
		t.Errorf("denial must win: %+v", got)
	}
}
