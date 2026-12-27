//go:build e2e

package e2e_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

func setFixturePolicy(cfg *config.Config, policy string) {
	cfg.Owner = "approver"
	cfg.Access, cfg.CredentialGroups = nil, nil
	client := cfg.Clients[enrolled.Client]
	client.Policy = policy
	cfg.Clients[enrolled.Client] = client
}

func TestIntegrationPolicySigning(t *testing.T) {
	root := t.TempDir()
	bx := buildRunGW(t, root)
	key := makeSSHKeyPair(t)
	signers := filepath.Join(root, "allowed_signers")
	enrolled.WritePrivateFile(t, signers, []byte("owner@example.com "+key.pubAuth+"\n"))
	for _, op := range []string{"sign.commit", "sign.tag", "gh_full"} {
		t.Run(op, func(t *testing.T) {
			repo := t.TempDir()
			f := newConfiguredBearerFixture(t, time.Hour, func(cfg *config.Config) {
				policy := `allow() :- request("` + op + `").`
				if op == "gh_full" {
					policy = "gh_full()."
				}
				setFixturePolicy(cfg, policy)
				cfg.Signing.Key = secret.New(key.privPEM)
				cfg.GitHub.Identity.Name = "Fixture Owner"
				cfg.GitHub.Identity.Email = "owner@example.com"
			})
			env := append(runTestEnv(repo, f.gateway), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
			if got := runCommand(t, repo, append(slices.Clone(env), "BX_CLIENT_TOKEN="+enrolled.Token), bx, "init"); got.code != 0 {
				t.Fatalf("init: %s", got.err)
			}
			git := func(args ...string) string {
				t.Helper()
				got := runCommand(t, repo, env, "git", args...)
				if got.code != 0 {
					t.Fatalf("git %v: %s", args, got.err)
				}
				return got.out
			}
			git("init", "-b", "main")
			git("config", "user.name", "Fixture Owner")
			git("config", "user.email", "owner@example.com")
			git("config", "gpg.format", "ssh")
			git("config", "user.signingKey", "bx:baxter")
			git("config", "gpg.ssh.allowedSignersFile", signers)
			git("commit", "--allow-empty", "-m", "base")
			before := git("rev-parse", "HEAD")
			commit := runCommand(t, repo, env, bx, "git", "commit", "--allow-empty", "-S", "-m", "test policy")
			if (commit.code == 0) != (op == "sign.commit") {
				t.Fatalf("sign commit returned %d: %s", commit.code, commit.err)
			}
			if op == "sign.commit" {
				git("verify-commit", "HEAD")
			} else if before != git("rev-parse", "HEAD") {
				t.Fatal("HEAD moved after refused signing request")
			}
			tag := runCommand(t, repo, env, bx, "git", "tag", "-s", "v0.1.0", "-m", "test tag")
			if (tag.code == 0) != (op == "sign.tag") {
				t.Fatalf("sign tag returned %d: %s", tag.code, tag.err)
			}
			if op == "sign.tag" {
				git("verify-tag", "v0.1.0")
			} else if git("tag", "--list") != "" {
				t.Fatal("tag created after refused signing request")
			}
		})
	}
}

func TestIntegrationPolicyRaw(t *testing.T) {
	root := t.TempDir()
	bx := buildRunGW(t, root)
	const canary = "testing-raw-redemption-only"
	f := newConfiguredBearerFixture(t, time.Hour, func(cfg *config.Config) {
		setFixturePolicy(cfg, `gh_full().
allow() :- request("secret.use").
allow() :- request("secret.raw", "deploy-key").
allow() :- request("secret.raw", "fixture").`)
		for _, name := range []string{"deploy-key", "other"} {
			cfg.Secrets[name] = secretpolicy.SecretConfig{Raw: true, Value: secret.New(canary)}
		}
	})
	env := runTestEnv(root, f.gateway)
	if got := runCommand(t, root, append(slices.Clone(env), "BX_CLIENT_TOKEN="+enrolled.Token), bx, "init"); got.code != 0 {
		t.Fatalf("init: %s", got.err)
	}
	for _, name := range []string{"other", "fixture", "deploy-key", "other"} {
		marker := filepath.Join(root, "ran-"+name)
		got := runCommand(t, root, append(slices.Clone(env), "KEY=bxref:raw/"+name), bx, "run", "/bin/sh", "-c", `touch "$1" && test "$KEY" = "`+canary+`"`, "sh", marker)
		if strings.Contains(got.out+got.err, canary) {
			t.Fatal("raw credential appeared in diagnostics")
		}
		_, err := os.Stat(marker)
		if name == "deploy-key" {
			if got.code != 0 || err != nil {
				t.Fatalf("approved raw use failed: %s", got.err)
			}
		} else if got.code == 0 || !os.IsNotExist(err) {
			t.Fatalf("unexpected raw access or child execution for %s", name)
		}
	}
}
