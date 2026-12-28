package credservice

import (
	"maps"
	"testing"

	"github.com/zksecurity/baxter/internal/github/githubpolicy"
)

// TestGitHubProjectGrantCoversRead requests and approves github:projects:write on
// one project: it authorizes write and read on that project and nothing on
// another project or on a repository of the same name.
func TestGitHubProjectPolicy(t *testing.T) {
	cfg := concConfig(t)
	testPolicy(cfg, `allow() :- request("gh.project.read","acme/3").
approval() :- request("gh.project.write","acme/3").`)
	m := newConcManager(t, cfg)
	id := newTestIdentity(t, m)
	check := func(perm, target string, want bool) {
		t.Helper()
		_, err := authorizeTool(t, m, id, perm, target)
		if (err == nil) != want {
			t.Errorf("%s %s: %v, want %v", perm, target, err, want)
		}
	}
	check(githubpolicy.PermProjectsRead, "Acme/3", true)
	check(githubpolicy.PermProjectsWrite, "acme/3", false)
	approveRules(t, m, id, `allow() :- request("gh.project.write").`)
	check(githubpolicy.PermProjectsWrite, "acme/3", true)
	for _, target := range []string{"acme/4", "other/3"} {
		check(githubpolicy.PermProjectsRead, target, false)
		check(githubpolicy.PermProjectsWrite, target, false)
	}
	next := *m.Config()
	next.Clients = maps.Clone(next.Clients)
	testPolicy(&next, `deny().`)
	if err := m.applyConfig(m.core, &next, nil); err != nil {
		t.Fatal(err)
	}
	check(githubpolicy.PermProjectsRead, "acme/3", false)
	check(githubpolicy.PermProjectsWrite, "acme/3", false)
}
