package convscope

import (
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
)

func TestRepositoryReadFacts(t *testing.T) {
	const policy = `allow() :- request("git.fetch", R), public_repo(R).
allow() :- request("gh.read", R), public_repo(R).
deny() :- request("gh.read", "acme/blocked").`
	if err := Check(policy); err != nil {
		t.Fatal(err)
	}
	lines, err := Describe(policy, "")
	if err != nil || len(lines) != 3 || lines[0].Any != "Any Public Repository" || lines[1].Any != "Any Public Repository" {
		t.Fatalf("public condition missing from description: %+v, %v", lines, err)
	}
	for _, tc := range []struct {
		name   string
		req    requestinfo.RequestInfo
		public bool
		fact   string
		allow  bool
	}{
		{"github clone", request("git.fetch", "GitHub.com/Acme/Widgets", "", ""), true, `public_repo("github.com/acme/widgets")`, true},
		{"github issue", request("gh.issue.view", "Acme/Widgets", "", "3"), true, `public_repo("acme/widgets")`, true},
		{"explicit denial", request("gh.pr.view", "Acme/Blocked", "", "3"), true, `public_repo("acme/blocked")`, false},
		{"unknown", request("git.fetch", "github.com/acme/widgets", "", ""), false, "", false},
		{"unverified SSH", request("git.fetch", "git.example/team/nested/lib", "", ""), false, "", false},
		{"GitLab subgroup", request("git.fetch", "git.example/team/nested/lib", "", ""), true, `public_repo("git.example/team/nested/lib")`, true},
		{"push", request("git.push", "github.com/acme/widgets", "topic", ""), true, "", false},
		{"write", request("gh.issue.comment", "acme/widgets", "", "3"), true, "", false},
		{"raw API", requestinfo.RequestInfo{Operation: "GET api.github.com/repos/acme/widgets", Permission: githubpolicy.PermAPI}, true, "", false},
		{"raw HTTPS", requestinfo.RequestInfo{Operation: "GET github.com/acme/widgets.git/info/refs", Permission: githubpolicy.PermAPI}, true, "", false},
		{"unrelated read", request("gh.pr.view", "acme/widgets", "", "5"), false, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.req
			r.PublicRepo = tc.public
			run := Evaluate(t.Context(), policy, Facts{}, r)
			if run.Error != "" || run.Allow != tc.allow {
				t.Errorf("decision = %+v", run)
			}
			_, facts := RequestFacts(r)
			var got []string
			for line := range strings.SplitSeq(facts, "\n") {
				if strings.HasPrefix(line, "public_repo(") {
					got = append(got, line)
				}
			}
			if strings.Join(got, "\n") != tc.fact {
				t.Errorf("expected repository fact %q, got %s", tc.fact, facts)
			}
			if Replay(t.Context(), run).Allow != tc.allow {
				t.Error("replay changed decision")
			}
		})
	}
	if err := Check(`public_repo("github.com/acme/widgets"). allow() :- public_repo(R), request("git.fetch",R).`); err == nil {
		t.Fatal("policy supplied its own public visibility")
	}
}
