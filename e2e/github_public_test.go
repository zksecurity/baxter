//go:build e2e

package e2e_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
	"github.com/zksecurity/baxter/internal/ghproxy/policy"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// Use the actual GitHub CLI and repository resolver. The fixture keeps
// exposing the data to the credential even after making the repo private.
func testNativeGitHubPublicReads(t *testing.T) {
	const slug = "acme/widgets"
	root := t.TempDir()
	if err := os.Symlink(nativeGHBinary(t), filepath.Join(root, "gh")); err != nil {
		t.Fatal(err)
	}
	gw := buildRunGW(t, root)
	var private atomic.Bool
	var reads, queries, validations atomic.Int32
	fake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/graphql" {
			queries.Add(1)
			var q policy.Request
			if json.NewDecoder(r.Body).Decode(&q) != nil || q.Variables["gwProxyRepositoryNode"] != "R_42" {
				t.Error("repo view did not use the verified repository")
				http.Error(w, "unbound query", http.StatusBadRequest)
				return
			}
			doc, err := parser.ParseQuery(&ast.Source{Input: q.Query})
			if err != nil || len(doc.Operations) != 1 || doc.Operations[0].Operation != ast.Query {
				t.Error("expected a single read query")
				http.Error(w, "invalid query", http.StatusBadRequest)
				return
			}
			data := map[string]any{"node": map[string]any{
				"__typename": "Repository", "id": "R_42", "fullDatabaseId": 42, "nameWithOwner": slug, "isPrivate": private.Load(),
			}}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": projectReadFixture(doc, doc.Operations[0].SelectionSet, data)})
			return
		}
		if r.Method != http.MethodGet {
			t.Error("unexpected write")
			http.NotFound(w, r)
			return
		}
		visibility := "public"
		if private.Load() {
			visibility = "private"
		}
		switch r.URL.Path {
		case "/repos/" + slug:
			tag := `"` + visibility + `"`
			w.Header().Set("ETag", tag)
			if r.Header.Get("If-None-Match") == tag {
				validations.Add(1)
				w.WriteHeader(http.StatusNotModified)
				return
			}
		case "/repositories/42":
			reads.Add(1)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 42, "node_id": "R_42", "full_name": slug, "visibility": visibility, "private": private.Load(), "default_branch": "main"})
	}))
	defer fake.Close()
	fixture := newConfiguredProxyGateway(t, fake, proxyOptions{
		policy:   `allow() :- request("gh.read", R), public_repo(R).`,
		resolver: githubpolicy.NewRepoIdentityResolverTransport(githubpolicy.GitHubConfig{Token: secret.New(proxyFixtureToken), APIBaseURL: fake.URL}, fake.Client().Transport, nil),
	})
	work := t.TempDir()
	env := append(runTestEnv(t.TempDir(), fixture.gateway), "PATH="+root+":/usr/bin:/bin", "HTTPS_PROXY=http://127.0.0.1:1")
	if got := runCommand(t, work, append(env, "BX_CLIENT_TOKEN="+enrolled.Token), gw, "init"); got.code != 0 {
		t.Fatal("enrollment failed")
	}
	read := func() commandResult {
		return runCommand(t, work, env, gw, "gh", "api", "repos/"+slug, "--jq", ".full_name")
	}
	for range 2 {
		if got := read(); got.code != 0 || strings.TrimSpace(got.out) != slug {
			t.Fatalf("public gh read failed: %s", got.err)
		}
	}
	view := func() commandResult {
		return runCommand(t, work, env, gw, "gh", "repo", "view", slug, "--json", "nameWithOwner,isPrivate", "--jq", ".nameWithOwner")
	}
	if got := view(); got.code != 0 || strings.TrimSpace(got.out) != slug {
		t.Fatalf("public gh repo view failed: %s", got.err)
	}
	n := reads.Load()
	if n < 2 || validations.Load() == 0 || queries.Load() != 1 {
		t.Fatalf("expected REST and GraphQL reads and revalidation, got %d, %d and %d", n, queries.Load(), validations.Load())
	}
	private.Store(true)
	if got := read(); got.code == 0 || !strings.Contains(got.err, "github:contents:read "+slug) {
		t.Fatalf("expected a refusal for the private repository: %s", got.err)
	}
	if got := view(); got.code == 0 {
		t.Fatal("gh repo view read a private repository")
	}
	if reads.Load() != n || queries.Load() != 1 {
		t.Error("private data requests reached GitHub")
	}
}
