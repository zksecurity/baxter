//go:build e2e

package e2e_test

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/gwclient"
	"github.com/zksecurity/baxter/internal/testfixture/agekey"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// workflowGitHub models the GitHub REST API the skill's workflow reaches
// as GitHub behaves: repository names match case-insensitively and answer
// with the canonical name and unknown repositories return 404.
type workflowGitHub struct {
	t         *testing.T
	token     string
	canonical string // owner/repo as GitHub spells it
	id        int64

	fault atomic.Pointer[func(http.ResponseWriter, *http.Request) bool]
}

func (gh *workflowGitHub) setFault(t *testing.T, respond func(http.ResponseWriter, *http.Request) bool) {
	gh.fault.Store(&respond)
	t.Cleanup(func() { gh.fault.Store(nil) })
}

func (gh *workflowGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.Header.Get("Authorization") != "Bearer "+gh.token {
		reply(http.StatusUnauthorized, map[string]any{"message": "Bad credentials"})
		return
	}
	if fault := gh.fault.Load(); fault != nil && (*fault)(w, r) {
		return
	}
	repo := map[string]any{"id": gh.id, "full_name": gh.canonical, "default_branch": "main"}
	byID := "/repositories/" + strconv.FormatInt(gh.id, 10)
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/"):
		if strings.EqualFold(strings.TrimPrefix(r.URL.Path, "/repos/"), gh.canonical) {
			reply(http.StatusOK, repo)
			return
		}
		reply(http.StatusNotFound, map[string]any{"message": "Not Found", "documentation_url": "https://docs.github.com/rest/repos/repos#get-a-repository"})
	case r.Method == http.MethodGet && r.URL.Path == byID:
		reply(http.StatusOK, repo)
	case r.Method == http.MethodGet && r.URL.Path == "/rate_limit":
		// Baxter's token scope check at startup and reload; a
		// fine-grained token gets no X-OAuth-Scopes header.
		reply(http.StatusOK, map[string]any{"resources": map[string]any{}})
	default:
		gh.t.Errorf("unexpected GitHub call: %s %s", r.Method, r.URL.Path)
		reply(http.StatusNotFound, map[string]any{"message": "Not Found"})
	}
}

// TestIntegrationSkillWorkflow uses the real CLI and gateway with local Git
// and GitHub servers. A user approves signing and opening a pull request.
// The enrollment policy separately authorizes cloning and own-branch pushes.
// GitHub spells the repository Acme/Widgets throughout.
func TestIntegrationSkillWorkflow(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("git for the bx git tests: %v", err)
	}
	const (
		owner = "acme"
		repo  = "widgets"
		slug  = owner + "/" + repo
		// canonical is the repository as GitHub spells it.
		canonical = "Acme/Widgets"
		ghToken   = "ghp_skill_workflow_fixture"
		repoID    = 4242
	)
	root := t.TempDir()
	work := filepath.Join(root, "work")
	home := filepath.Join(root, "home")
	for _, d := range []string{work, home} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)
	upGit := startIntegrationUpstreamGit(t, owner, repo)
	gh := &workflowGitHub{t: t, token: ghToken, canonical: canonical, id: repoID}
	srv := httptest.NewUnstartedServer(gh)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.leafCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	signKey := makeSSHKeyPair(t)
	ca := enrolled.Namespace(t, time.Now())
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	plain := fmt.Sprintf(`# baxter-bootstrap
instance: skill-workflow-e2e
# baxter-bootstrap
listen: {addr: %q, cert: %q, key: %q}
# baxter-bootstrap
status-page: {addr: %q, cert: %q, key: %q, base-url: %q}
agent:
  https-origin: %q
lifetimes: {idle: 1h}
signing:
  key: %q
github:
  token: %q
  api-base-url: %q
  ssh-key: %q
  ssh-upstream-addr: %q
  host-keys: [%q]
  identity: {name: Fixture Owner, email: owner@example.com}
# baxter-bootstrap
idp:
  issuer: %q
  client-id: gateway-enrollment
  groups-claim: groups
  groups-scope: groups
  username-claim: preferred_username
  username-claim-unique: true
owner: owner
clients:
  test-agent:
    policy: |
      allow() :- request("git.fetch","github.com/%[16]s").
      allow() :- request("git.push","github.com/%[16]s",Branch), matches(Branch,"agent/{agent}/.*").
      approval() :- request("sign.commit").
      approval() :- request("gh.pr.create","%[16]s").
    token-hash: %q
`, strings.TrimPrefix(f.agentOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn,
		strings.TrimPrefix(f.uiOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn, f.uiOrigin,
		f.agentOrigin,
		signKey.privPEM,
		ghToken, srv.URL, upGit.owner.privPEM, upGit.addr, upGit.host.pubAuth,
		issuer, slug, config.HashClientToken(enrolled.Token)) + enrolled.YAML(ca)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatalf("ParseStrict: %v", err)
	}
	cfgPath := filepath.Join(root, "baxter.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	submitForm(t, ui, f.uiOrigin, loadForm(t, ui, f.uiOrigin+"/", "/login"), http.StatusOK)

	// The agent's own git configuration: the one-time signing opt-in of
	// references/signing.md and Baxter's commit identity.
	gitConfig := filepath.Join(home, ".gitconfig")
	if err := os.WriteFile(gitConfig, []byte("[user]\n\tname = Fixture Owner\n\temail = owner@example.com\n\tsigningKey = "+
		gwclient.GitSigningKeySentinel+"\n[gpg]\n\tformat = ssh\n[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(runTestEnv(home, f), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+gitConfig, "GIT_TERMINAL_PROMPT=0")
	gw := func(t *testing.T, dir string, args ...string) commandResult {
		t.Helper()
		return runSSHBoxCommand(t, dir, env, nil, gwBin, args...)
	}
	must := func(t *testing.T, dir string, args ...string) commandResult {
		t.Helper()
		res := gw(t, dir, args...)
		if res.code != 0 {
			t.Fatalf("gw %v: exit %d\nstdout:\n%s\nstderr:\n%s", args, res.code, res.out, res.err)
		}
		return res
	}
	init := runSSHBoxCommand(t, work, append(slices.Clone(env), "BX_CLIENT_TOKEN="+enrolled.Token), nil, gwBin, "init")
	if init.code != 0 || init.err != "" {
		t.Fatalf("bx init: %+v", init)
	}
	name := extractCLIField(t, init.out, "name: ")

	// 1. Submit the policy and approve the exact rules.
	policy := fmt.Sprintf(`allow() :- request("gh.pr.create","%s").
allow() :- request("sign.commit").`, slug)
	add := gw(t, work, "request", "--policy", policyPath(t, policy))
	if add.code != 10 || add.err != "" {
		t.Fatalf("bx request: %+v, want exit 10 (needs approval)", add)
	}
	link := extractCLIField(t, add.out, "approval_url: ")
	id := strings.TrimPrefix(link, f.uiOrigin+"/approve/")
	if body := submitForm(t, ui, f.uiOrigin, loadForm(t, ui, link, "/approve/"+id+"/continue"), http.StatusOK); !strings.Contains(body, "Access Approved") {
		t.Fatal("approval page did not confirm approval")
	}
	if got := must(t, work, "wait"); !strings.Contains(got.out, "status: approved") {
		t.Fatalf("bx wait: %+v", got)
	}

	// 2. Clone, branch, commit (signed by Baxter), and push.
	must(t, work, "git", "clone", "https://github.com/"+slug+".git")
	clone := filepath.Join(work, repo)
	if got := strings.TrimSpace(must(t, clone, "git", "remote", "get-url", "origin").out); !strings.HasSuffix(got, "/"+slug+".git") {
		t.Fatalf("origin = %q, want the lowercase remote", got)
	}
	branch := "agent/" + name + "/fix-typo"
	must(t, clone, "git", "checkout", "-b", branch)
	if err := os.WriteFile(filepath.Join(clone, "README.md"), []byte("hello, widgets\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	must(t, clone, "git", "commit", "-am", "fix: correct typo")
	head := strings.TrimSpace(must(t, clone, "git", "rev-parse", "HEAD").out)
	must(t, clone, "git", "push", "-u", "origin", "HEAD")
	if got := strings.TrimSpace(mustIntegrationGit(t, upGit.bare, nil, "rev-parse", "refs/heads/"+branch)); got != head {
		t.Fatalf("upstream %s = %s, want the pushed commit %s", branch, got, head)
	}
	if commit := mustIntegrationGit(t, upGit.bare, nil, "cat-file", "commit", head); !strings.Contains(commit, "\ngpgsig -----BEGIN SSH SIGNATURE-----\n") {
		t.Fatalf("pushed commit is not signed:\n%s", commit)
	}
	must(t, work, "rm", "--all")

	// 3. GitHub rate limits the repository lookup that precedes every
	// operation (here with its primary limit: 403, no requests left, and
	// the reset time). The agent learns it is a rate limit and when to
	// retry, not that GitHub is down or that the repository is not its.
	t.Run("rate limited lookup", func(t *testing.T) {
		reset := time.Now().Add(150 * time.Second)
		gh.setFault(t, func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.URL.Path, "/repos/") {
				return false
			}
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "API rate limit exceeded for installation ID 1.",
				"documentation_url": "https://docs.github.com/rest/overview/rate-limits-for-the-rest-api"})
			return true
		})

		got := gw(t, clone, "git", "fetch", "origin")
		m := regexp.MustCompile(`retry after ([0-9ms]+)`).FindStringSubmatch(got.err)
		if got.code == 0 || !strings.Contains(got.err, "Baxter: GitHub is rate limiting") || m == nil {
			t.Fatalf("expected a GitHub rate limit: %+v", got)
		}
		if wait, err := time.ParseDuration(m[1]); err != nil || wait < 140*time.Second || wait > 151*time.Second {
			t.Fatalf("reset in %s, want about 150s", wait)
		}
	})

	// 4. GitHub refuses the lookup outright (403 with requests left: the
	// credential lacks access). The agent learns it is a refusal that a
	// retry will not fix, not an outage to retry.
	t.Run("refused lookup", func(t *testing.T) {
		gh.setFault(t, func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.URL.Path, "/repos/") {
				return false
			}
			w.Header().Set("X-RateLimit-Remaining", "4999")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "Resource not accessible by integration",
				"documentation_url": "https://docs.github.com/rest/repos/repos#get-a-repository", "status": "403"})
			return true
		})
		if got := gw(t, clone, "git", "fetch", "origin"); got.code == 0 || !strings.Contains(got.err, "Baxter: GitHub refused the repository lookup") || strings.Contains(got.err, "; retry\n") {
			t.Fatalf("bx git fetch: %+v, want the refusal named without retry advice", got)
		}
	})

	// 5. The repository was renamed or transferred: GitHub redirects the
	// lookup to the repository's new location. Baxter does not follow
	// it, and says why.
	t.Run("renamed repository", func(t *testing.T) {
		gh.setFault(t, func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.URL.Path, "/repos/") {
				return false
			}
			w.Header().Set("Location", "https://api.github.com/repositories/"+strconv.Itoa(repoID))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMovedPermanently)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "Moved Permanently", "url": "https://api.github.com/repositories/" + strconv.Itoa(repoID)})
			return true
		})
		if got := gw(t, clone, "git", "fetch", "origin"); got.code == 0 || !strings.Contains(got.err, "Baxter: GitHub reports that this repository was renamed or transferred; use its current name") {
			t.Fatalf("bx git fetch: %+v, want the move named", got)
		}
	})

	// An approved policy is checked against the live repository when used.
	// Changing the ID behind an active binding must still fail closed.
	t.Run("replacement during an active fetch grant", func(t *testing.T) {
		must(t, clone, "git", "fetch", "origin")
		gh.setFault(t, func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.URL.Path, "/repos/") {
				return false
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": repoID + 1, "full_name": canonical, "default_branch": "main"})
			return true
		})

		if got := gw(t, clone, "git", "fetch", "origin"); got.code == 0 || !strings.Contains(got.err, "is no longer the repository") {
			t.Fatalf("fetch after replacement: %+v", got)
		}
	})
}
