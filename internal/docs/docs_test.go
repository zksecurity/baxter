package docs_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/docs"
)

func TestTopicsGWFirstAndNoRemovedCommands(t *testing.T) {
	topics := []string{
		"overview",
		"enrollment",
		"requests",
		"github",
		"git",
		"aws",
		"hcloud",
		"kubectl",
		"cloudflare",
		"raw",
		"tokenize",
		"ssh",
		"bearers",
		"run",
		"logs",
	}
	forbidden := []string{
		"bx add ",
		":full",
		"--max-redemptions",
		"bx env",
		"bx aws-ip",
		"bx ci-log",
		"bx use",
		"bx clone",
		"bx wire",
		"bx sign",
		"bx whoami",
		"bx release",
		"mcp",
		"```yaml",
		"credential-groups:",
	}

	for _, name := range topics {
		raw, ok := docs.Topic(name)
		if !ok || len(raw) == 0 {
			t.Fatalf("Topic(%q) missing or empty", name)
		}
		text := string(raw)
		if !strings.HasPrefix(text, "# ") {
			t.Fatalf("Topic(%q) does not start with H1 heading", name)
		}
		bxIdx := strings.Index(text, "bx ")
		if bxIdx < 0 {
			t.Fatalf("Topic(%q) does not demonstrate bx CLI usage", name)
		}
		if httpIdx := strings.Index(text, "\n## HTTP"); httpIdx >= 0 && bxIdx > httpIdx {
			t.Fatalf("Topic(%q) mentions bx CLI after HTTP section (bx=%d http=%d)", name, bxIdx, httpIdx)
		}
		lower := strings.ToLower(text)
		for _, bad := range forbidden {
			if strings.Contains(lower, bad) {
				t.Fatalf("Topic(%q) contains removed or operator-only term %q", name, bad)
			}
		}
	}
}

func TestGitTopicCoversSigningSetupAndCaveats(t *testing.T) {
	raw, ok := docs.Topic("git")
	if !ok {
		t.Fatal("Topic(\"git\") missing")
	}
	text := string(raw)
	for _, want := range []string{
		"never writes any Git config file",
		"git config --global gpg.format ssh",
		"git config --global user.signingKey bx:baxter",
		"commit.gpgSign true",
		"bx caps",
		"allowedSignersFile",
		"gpg.format=openpgp",
		"gpg.ssh.program",
		"sign.commit",
		"sign.tag",
		"git.fetch",
		"commit_identity",
		"tag signing",
		"signed pushes",
		"./bx:baxter",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("docs topic git missing %q", want)
		}
	}
	if strings.Contains(text, "--gw-signing-key") || strings.Contains(text, "--bx-signing-key") {
		t.Error("docs topic git still mentions removed signing-key flag")
	}
	commitIdx := strings.Index(text, "commit -S")
	if commitIdx < 0 {
		t.Fatal("docs topic git missing commit -S example")
	}
	for _, optIn := range []string{
		"git config --global gpg.format ssh",
		"git config --global user.signingKey bx:baxter",
	} {
		if idx := strings.Index(text, optIn); idx < 0 || idx > commitIdx {
			t.Errorf("docs topic git must show %q before commit -S example (optIn=%d commit=%d)", optIn, idx, commitIdx)
		}
	}
}

// TestGitDroppedConnectionQualified checks what the SSH docs and the agent
// skill say about a git fetch or push whose grant ends: the SSH helper's
// line and exit status, and git's own result only as depending on how far
// it got (exit 128 when dropped early), never as always 128.
func TestGitDroppedConnectionQualified(t *testing.T) {
	norm := func(b []byte) string { return strings.Join(strings.Fields(string(b)), " ") }
	topic, ok := docs.Topic("ssh")
	if !ok {
		t.Fatal(`Topic("ssh") missing`)
	}
	skill, err := os.ReadFile(filepath.Join("..", "..", "skill", "references", "github.md"))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		text      string
		want      []string
		forbidden []string
	}{
		"docs topic ssh": {norm(topic), []string{
			"prints OpenSSH's `Connection to github.com closed by remote host.` and exits 255",
			"What git then reports depends on how far it got",
			"dropped before GitHub answered, git prints `fatal: Could not read from remote repository.` and exits 128",
			"(a push with nothing left to send exits 1)",
		}, []string{"with exit status 128."}},
		"skill reference github.md": {norm(skill), []string{
			"prints `Connection to github.com closed by remote host.`",
			"git's result depends on how far it got",
			"later it may exit 1 or even 0",
		}, []string{"git fails with exit 128"}},
	} {
		for _, w := range c.want {
			if !strings.Contains(c.text, w) {
				t.Errorf("%s does not say %q", name, w)
			}
		}
		for _, f := range c.forbidden {
			if strings.Contains(c.text, f) {
				t.Errorf("%s still says %q", name, f)
			}
		}
	}
}

func TestProviderDocsSeparateRoutingFromPolicy(t *testing.T) {
	for _, p := range []struct {
		topic, skill, selector, operation string
	}{
		{"hcloud", "hetzner", "BX_HCLOUD_PROJECT", `request("hcloud",`},
		{"kubectl", "kubernetes", "BX_KUBE_CLUSTER", `request("k8s",`},
		{"cloudflare", "cloudflare", "BX_CLOUDFLARE_GRANT", `request("cloudflare",`},
	} {
		topic, ok := docs.Topic(p.topic)
		if !ok {
			t.Fatalf("Topic(%q) missing", p.topic)
		}
		skill, err := os.ReadFile(filepath.Join("..", "..", "skill", "references", p.skill+".md"))
		if err != nil {
			t.Fatal(err)
		}
		for source, b := range map[string][]byte{"docs": topic, "skill": skill} {
			for _, term := range []string{p.selector, p.operation, "bx caps --full"} {
				if !strings.Contains(string(b), term) {
					t.Errorf("%s %s lacks %q", p.topic, source, term)
				}
			}
		}
	}
}
