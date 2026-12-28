package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/gwclient"
	"golang.org/x/crypto/ssh"
)

func TestCapabilitiesRenderBoxDestinationAndSigningOneshot(t *testing.T) {
	var out bytes.Buffer
	printCapabilities(&out, gwclient.CapabilitiesResponse{
		Name:             "dev",
		Client:           "test-agent",
		CommitIdentity:   &gwclient.CommitIdentityCapability{Name: "Jane Doe", Email: "jane@example.com"},
		SigningPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest",
		RepoPolicies:     []gwclient.RepoPolicyCapability{{Repo: "acme/widgets"}},
		Boxes: []gwclient.BoxCapability{{
			Name:     "build1",
			Accounts: []string{"deploy", "ops"},
			Host:     "127.0.0.1:2200",
		}},
	})
	got := out.String()
	for _, want := range []string{
		"signing_public_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest\n",
		"git_signing_config: git config --global gpg.format ssh && git config --global user.signingKey bx:baxter\n",
		`git_signing_oneshot: bx git -c gpg.format=ssh -c user.signingKey=bx:baxter -c user.name='Jane Doe' -c user.email='jane@example.com' commit -S -m "..."`,
		"box: build1 (deploy, ops)",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("bx caps missing %q:\n%s", want, got)
		}
	}

	// Suppress both git_signing_config and git_signing_oneshot when signing is
	// unavailable, while keeping signing_public_key for verification.
	for _, tc := range []struct {
		name           string
		caps           gwclient.CapabilitiesResponse
		wantPublicKey  bool
		wantGlobalConf bool
	}{
		{
			name: "no_commit_identity",
			caps: gwclient.CapabilitiesResponse{
				Name:             "dev",
				SigningPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest",
			},
			wantPublicKey: true,
		},
		{
			name: "empty_commit_identity",
			caps: gwclient.CapabilitiesResponse{
				Name:             "dev",
				CommitIdentity:   &gwclient.CommitIdentityCapability{Name: "", Email: "jane@example.com"},
				SigningPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest",
			},
			wantPublicKey: true,
		},
		{
			name: "no_signing_key",
			caps: gwclient.CapabilitiesResponse{
				Name:           "dev",
				CommitIdentity: &gwclient.CommitIdentityCapability{Name: "Jane Doe", Email: "jane@example.com"},
			},
		},
		{
			name: "unsafe_bidi_in_identity",
			caps: gwclient.CapabilitiesResponse{
				Name:             "dev",
				CommitIdentity:   &gwclient.CommitIdentityCapability{Name: "Ada\u202eLovelace", Email: "ada@example.com"},
				SigningPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest",
			},
			wantPublicKey:  true,
			wantGlobalConf: true,
		},
		{
			name: "line_separator_u2028",
			caps: gwclient.CapabilitiesResponse{
				Name:             "dev",
				CommitIdentity:   &gwclient.CommitIdentityCapability{Name: "Ada\u2028Lovelace", Email: "ada@example.com"},
				SigningPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest",
			},
			wantPublicKey:  true,
			wantGlobalConf: true,
		},
		{
			name: "paragraph_separator_u2029",
			caps: gwclient.CapabilitiesResponse{
				Name:             "dev",
				CommitIdentity:   &gwclient.CommitIdentityCapability{Name: "Ada\u2029Lovelace", Email: "ada@example.com"},
				SigningPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest",
			},
			wantPublicKey:  true,
			wantGlobalConf: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			printCapabilities(&b, tc.caps)
			text := b.String()
			if strings.Contains(text, "git_signing_oneshot:") {
				t.Fatalf("unexpected git_signing_oneshot for %s:\n%s", tc.name, text)
			}
			if gotConf := strings.Contains(text, "git_signing_config:"); gotConf != tc.wantGlobalConf {
				t.Fatalf("git_signing_config present=%t, want %t for %s:\n%s", gotConf, tc.wantGlobalConf, tc.name, text)
			}
			if gotPub := strings.Contains(text, "signing_public_key:"); gotPub != tc.wantPublicKey {
				t.Fatalf("signing_public_key present=%t, want %t for %s:\n%s", gotPub, tc.wantPublicKey, tc.name, text)
			}
		})
	}
}

// Executing the printed git_signing_oneshot line through /bin/sh must pass the
// exact raw commit identity (including backslashes, single quotes, and U+00A0)
// through to git commit without display-escaping corruption.
func TestCapabilitiesSigningOneshotExecutesExactIdentity(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not found in PATH")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not found in PATH")
	}

	root := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubAuth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	keyPath := filepath.Join(root, "signing_key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}

	// Fake gw shim: expects `bx git ...`, replaces `user.signingKey=bx:baxter`
	// with the local ed25519 key path, and execs the real git binary.
	shimDir := filepath.Join(root, "bin")
	if err := os.Mkdir(shimDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Use a POSIX sh loop (dash does not support bash's ${@/#.../...}).
	shimScript := "#!/bin/sh\n" +
		"set -eu\n" +
		"if [ \"$1\" != \"git\" ]; then echo \"unexpected subcommand: $1\" >&2; exit 2; fi\n" +
		"shift\n" +
		"for arg in \"$@\"; do\n" +
		"  if [ \"$arg\" = \"user.signingKey=bx:baxter\" ]; then\n" +
		"    set -- \"$@\" \"user.signingKey=" + keyPath + "\"\n" +
		"  else\n" +
		"    set -- \"$@\" \"$arg\"\n" +
		"  fi\n" +
		"  shift\n" +
		"done\n" +
		"exec \"" + gitBin + "\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(shimDir, "bx"), []byte(shimScript), 0o700); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		label string
		name  string
		email string
	}{
		{"plain", "Fixture Owner", "owner@example.com"},
		{"single_quote", "Aoife O'Connor", "aoife@example.com"},
		{"backslash", `Example\Owner`, "backslash@example.com"},
		{"nbsp", "Ada\u00a0Lovelace", "ada@example.com"},
	}

	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			var out bytes.Buffer
			printCapabilities(&out, gwclient.CapabilitiesResponse{
				Name:             "dev",
				CommitIdentity:   &gwclient.CommitIdentityCapability{Name: tc.name, Email: tc.email},
				SigningPublicKey: pubAuth,
			})
			var recipe string
			for _, line := range strings.Split(out.String(), "\n") {
				if rest, ok := strings.CutPrefix(line, "git_signing_oneshot: "); ok {
					recipe = rest
					break
				}
			}
			if recipe == "" {
				t.Fatalf("git_signing_oneshot missing for %q:\n%s", tc.name, out.String())
			}

			repo := filepath.Join(root, "repo-"+tc.label)
			if err := os.Mkdir(repo, 0o700); err != nil {
				t.Fatal(err)
			}
			env := []string{
				"PATH=" + shimDir + ":" + os.Getenv("PATH"),
				"HOME=" + root,
				"GIT_CONFIG_NOSYSTEM=1",
				"LC_ALL=C.UTF-8",
			}
			runGit := func(args ...string) string {
				t.Helper()
				cmd := exec.Command(gitBin, args...)
				cmd.Dir = repo
				cmd.Env = env
				raw, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("git %v: %v\n%s", args, err, raw)
				}
				return string(raw)
			}
			runGit("init", "-q")
			runGit("config", "user.name", "Wrong Local User")
			runGit("config", "user.email", "wrong@example.invalid")
			if err := os.WriteFile(filepath.Join(repo, "f.txt"), []byte("hello\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			runGit("add", "f.txt")

			sh := exec.Command("/bin/sh", "-c", recipe)
			sh.Dir = repo
			sh.Env = env
			if raw, err := sh.CombinedOutput(); err != nil {
				t.Fatalf("/bin/sh -c %q failed: %v\n%s", recipe, err, raw)
			}

			gotIdent := runGit("log", "-1", "--format=%an%x00%ae%x00%cn%x00%ce")
			wantIdent := tc.name + "\x00" + tc.email + "\x00" + tc.name + "\x00" + tc.email + "\n"
			if gotIdent != wantIdent {
				t.Fatalf("commit identity = %q, want %q (recipe: %s)", gotIdent, wantIdent, recipe)
			}

			allowedSigners := filepath.Join(repo, "allowed_signers")
			if err := os.WriteFile(allowedSigners, []byte(tc.email+" "+pubAuth+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			runGit("-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")
		})
	}
}
