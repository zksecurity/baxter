//go:build e2e

package e2e_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zksecurity/baxter/internal/ghproxy/policy"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// Run the actual CLI against a local API. The only requests that may arrive
// are the ones authorized by the example, even after the first success.
func TestNativeGitHubAccountRepositories(t *testing.T) {
	gh := nativeGHBinary(t)
	root := t.TempDir()
	bx := buildRunGW(t, root)
	if err := os.Symlink(gh, filepath.Join(root, "gh")); err != nil {
		t.Fatal(err)
	}
	for _, which := range []string{"names", "list", "rest", "my", "named", "owner", "accessible"} {
		t.Run(which, func(t *testing.T) {
			rules := `allow() :- request("gh.api", "GET", "api.github.com/user/repos").`
			named := which == "named" || which == "owner"
			mine := which == "my" || which == "accessible"
			rest := which == "rest" || which == "accessible"
			switch which {
			case "accessible":
				rules = "gh_list_accessible_repos()."
			case "my":
				rules = "gh_list_my_repos()."
			case "named":
				rules = `gh_list_repos("acme").`
			case "owner":
				rules = `gh_read_owner("acme").`
			case "names", "list":
				b, err := os.ReadFile("../examples/policies/github-repo-" + which + ".dl")
				if err != nil {
					t.Fatal(err)
				}
				rules = string(b)
			}
			var hits atomic.Int32
			api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Header.Get("Authorization") != "Bearer "+proxyFixtureToken {
					t.Error("wrong GitHub credential")
				}
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == "POST" && r.URL.Path == "/graphql":
					var req policy.Request
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						t.Error(err)
					}
					if named != strings.Contains(req.Query, "repositoryOwner(") || named == strings.Contains(req.Query, "viewer") {
						t.Error("unexpected GraphQL document")
					}
					io.WriteString(w, `{"data":{"repositoryOwner":{"login":"fixture","repositories":{"nodes":[{"nameWithOwner":"fixture/widgets","description":"Example","isPrivate":true,"isFork":false,"isArchived":false,"createdAt":"2026-01-01T00:00:00Z","pushedAt":"2026-02-01T00:00:00Z","visibility":"PRIVATE"}],"totalCount":1,"pageInfo":{"hasNextPage":false,"endCursor":null}}}}}`)
				case r.Method == "GET" && r.URL.Path == "/user/repos":
					switch r.URL.Query().Get("page") {
					case "2":
						io.WriteString(w, `[{"full_name":"another-org/private","private":true}]`)
					default:
						w.Header().Set("Link", `<https://api.github.com/user/repos?page=2>; rel="next"`)
						io.WriteString(w, `[{"full_name":"fixture/widgets"},{"full_name":"collaborator/shared"}]`)
					}
				default:
					t.Errorf("unexpected upstream %s %s", r.Method, r.URL.Path)
					http.Error(w, "unexpected", 400)
				}
			}))
			t.Cleanup(api.Close)
			f := newConfiguredProxyGateway(t, api, proxyOptions{policy: rules})
			work := t.TempDir()
			env := append(runTestEnv(t.TempDir(), f.gateway), "PATH="+root+":/usr/bin:/bin", "HTTPS_PROXY=http://127.0.0.1:1", "GH_NO_UPDATE_NOTIFIER=1")
			if got := runCommand(t, work, append(env, "BX_CLIENT_TOKEN="+enrolled.Token), bx, "init"); got.code != 0 {
				t.Fatal(got.err)
			}
			try := func(allowed bool, args ...string) {
				t.Helper()
				n := hits.Load()
				got := runCommand(t, work, env, bx, append([]string{"gh"}, args...)...)
				if strings.Contains(got.out+got.err, proxyFixtureToken) {
					t.Fatal("credential in command output")
				}
				if allowed {
					if got.code != 0 || !strings.Contains(got.out, "fixture/widgets") || hits.Load() != n+1 {
						t.Errorf("%v should pass (%d calls): %+v", args, hits.Load()-n, got)
					}
				} else if got.code == 0 || hits.Load() != n {
					t.Errorf("%v should be refused before forwarding (%d calls): %+v", args, hits.Load()-n, got)
				}
			}
			try(!named && which != "rest", "repo", "list", "--json", "nameWithOwner")
			try(which == "list" || mine, "repo", "list")
			try(named, "repo", "list", "acme")
			try(false, "repo", "list", "other")
			try(mine, "repo", "list", "--json", "nameWithOwner,url")
			try(rest, "api", "user/repos")
			n := hits.Load()
			list := runCommand(t, work, env, bx, "gh", "api", "--paginate", "user/repos", "--jq", ".[].full_name")
			if rest {
				if list.code != 0 || hits.Load() != n+2 || strings.TrimSpace(list.out) != "fixture/widgets\ncollaborator/shared\nanother-org/private" {
					t.Errorf("paginated listing after %d calls: %+v", hits.Load()-n, list)
				}
			} else if list.code == 0 || hits.Load() != n {
				t.Errorf("broader listing must be refused before forwarding: %+v", list)
			}
			try(false, "api", "--method", "POST", "user/repos")
			try(false, "api", "user/orgs")
			try(false, "api", "user")
			try(false, "api", "repos/fixture/widgets/contents/file")
			for _, q := range []string{
				`query RepositoryList { viewer { login email } }`,
				`query RepositoryList { viewer { login: email } }`,
				`mutation RepositoryList { addStar(input:{starrableId:"R1"}) { clientMutationId } }`,
			} {
				try(false, "api", "graphql", "-f", fmt.Sprintf("query=%s", q))
			}
		})
	}
}

// No command-name shortcut. An explicit field policy can authorize new
// queries or mutations, with the original operation name and aliases intact.
func TestNativeGitHubGraphQLFields(t *testing.T) {
	gh := nativeGHBinary(t)
	root := t.TempDir()
	bx := buildRunGW(t, root)
	if err := os.Symlink(gh, filepath.Join(root, "gh")); err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+proxyFixtureToken || r.Method != "POST" || r.URL.Path != "/graphql" {
			t.Error("wrong GraphQL endpoint or credential")
		}
		var req policy.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		if strings.Contains(req.Query, "email") || strings.Contains(req.Query, "deleteItem") {
			t.Error("unauthorized field reached upstream")
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(req.Query, "futureMutation") {
			io.WriteString(w, `{"data":{"futureMutation":{"result":"changed"}}}`)
		} else {
			io.WriteString(w, `{"data":{"viewer":{"login":"fixture"}}}`)
		}
	}))
	t.Cleanup(api.Close)
	const rules = `allow() :- request("gh.graphql","query","viewer.login").
allow() :- request("gh.graphql","mutation",F),
    matches(F,"futureMutation([.]result)?"),
    graphql_string("futureMutation","id","fixture-private-id").`
	f := newConfiguredProxyGateway(t, api, proxyOptions{policy: rules})
	work := t.TempDir()
	env := append(runTestEnv(t.TempDir(), f.gateway), "PATH="+root+":/usr/bin:/bin", "HTTPS_PROXY=http://127.0.0.1:1", "GH_NO_UPDATE_NOTIFIER=1")
	if got := runCommand(t, work, append(env, "BX_CLIENT_TOKEN="+enrolled.Token), bx, "init"); got.code != 0 {
		t.Fatal(got.err)
	}
	for _, tc := range []struct{ query, want, refused string }{
		{`query {viewer{login}}`, "fixture", ""},
		{`query {viewer{login email}}`, "", "viewer.email"},
		{`query {viewer{login:email}}`, "", "viewer.email"},
		{`mutation {futureMutation(id:"fixture-private-id"){result}}`, "changed", ""},
		{`mutation {futureMutation(id:"someone-else"){result}}`, "", "futureMutation"},
		{`mutation {futureMutation(id:"fixture-private-id"){result secret}}`, "", "futureMutation.secret"},
		{`mutation {futureMutation(id:"fixture-private-id"){result} deleteItem{id}}`, "", "deleteItem"},
	} {
		n := hits.Load()
		got := runCommand(t, work, env, bx, "gh", "api", "graphql", "-f", "query="+tc.query)
		if tc.refused == "" {
			if got.code != 0 || !strings.Contains(got.out, tc.want) || hits.Load() != n+1 {
				t.Errorf("want %s, got %+v", tc.want, got)
			}
		} else if got.code == 0 || !strings.Contains(got.err, tc.refused) || hits.Load() != n {
			t.Errorf("want refused field %s, got %+v", tc.refused, got)
		}
	}
	log := f.log.String()
	if strings.Contains(log, "fixture-private-id") || strings.Contains(log, "someone-else") || !strings.Contains(log, "futureMutation.result") || !strings.Contains(log, `"operation":"gh.graphql"`) {
		t.Error("GraphQL audit must contain operation and field names, without private argument values")
	}
}
