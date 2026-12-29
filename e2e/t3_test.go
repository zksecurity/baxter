//go:build e2e

package e2e_test

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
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
	"time"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/gwclient"
	"github.com/zksecurity/baxter/internal/testfixture/agekey"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/t3mcp"
)

// Exercise the host launcher with the T3 CLI's thread metadata. Only these
// two settings cross the sandbox boundary, never the T3 CLI's credentials.
func t3Launcher(t *testing.T, root string) func(string) map[string]string {
	t.Helper()
	cli := filepath.Join(root, "t3")
	if err := os.WriteFile(cli, []byte(`#!/usr/bin/python3 -I
import json, os, sys
assert sys.argv[1:4] == ["thread", "show", "--base-dir"]
assert sys.argv[5:8] == ["--messages", "0", "--json"]
assert "BX_CLIENT_TOKEN" not in os.environ
current = sys.argv[8]
parent = {"first-thread": None, "task": "first-thread", "command%3Achild": "task",
          "sibling": "first-thread", "fork": "first-thread"}[current]
relation = "fork" if current == "fork" else "subagent" if parent else None
print(json.dumps({"thread": {"threadId": current, "parentThreadId": parent,
                              "relationshipToParent": relation}, "messages": []}))
`), 0o700); err != nil {
		t.Fatal(err)
	}
	return launchT3Thread(t, root, cli)
}

func launchT3Thread(t *testing.T, root, cli string) func(string) map[string]string {
	t.Helper()
	helper, err := filepath.Abs("../examples/t3/baxter_t3.py")
	if err != nil {
		t.Fatal(err)
	}
	return func(id string) map[string]string {
		t.Helper()
		env := []string{"T3CODE_THREAD_ID=" + id, "BX_T3_ROOT_THREAD_ID=ignored", "BX_DIR=/ignored"}
		result := runCommand(t, root, env, "/usr/bin/python3", "-I", helper, "--t3", cli,
			"--base-dir", filepath.Join(root, ".t3"), "--storage", filepath.Join(root, "baxter"))
		var selection map[string]string
		if result.code != 0 || json.Unmarshal([]byte(result.out), &selection) != nil || len(selection) != 2 ||
			selection[gwclient.EnvDir] == "" || selection[gwclient.EnvT3RootThreadID] == "" {
			t.Fatalf("T3 launcher failed for %s: %s", id, result.err)
		}
		return selection
	}
}

// Exercise the enrollment and policy protocols between separate bx and
// Baxter processes. T3 and the policy model are local HTTPS fixtures.
func TestIntegrationT3Enrollment(t *testing.T) {
	root := t.TempDir()
	bx, server := buildRunGW(t, root), buildGatewayBinary(t)
	pki := newE2EPKI(t, root)
	f := newLifecycle(t, pki)
	proxy := func(target string) string {
		return startTLSProxy(t, pki, "127.0.0.1:0", target)
	}
	const thread = "first-thread"
	const instruction = "List my stored references."
	at := time.Now().UTC().Add(-time.Minute)
	var offline atomic.Bool
	var reads, policies atomic.Int32
	chat := t3mcp.New(t, func(a t3mcp.Arguments) any {
		reads.Add(1)
		if a.ThreadID != thread {
			t.Error("a later command changed the enrolled thread")
			return nil
		}
		if offline.Load() {
			return nil
		}
		return map[string]any{
			"thread": map[string]any{"threadId": thread, "updatedAt": at},
			"items": []any{map[string]any{
				"itemId": "u", "position": 0, "type": "user_message", "createdBy": "user",
				"creationSource": "web", "sourceThreadId": thread, "text": instruction, "updatedAt": at,
			}},
			"hasMore": false,
		}
	})
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		policies.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Header.Get("Authorization") != "Bearer fixture-model-key" ||
			!bytes.Contains(body, []byte(instruction)) || bytes.Contains(body, []byte(t3mcp.Token)) {
			t.Error("wrong policy input or credential")
			http.Error(w, "bad input", 400)
			return
		}
		writePolicyResponse(t, w, r, "# @quote user: "+instruction+"\n"+`allow() :- request("secret.list").`)
	}))
	t.Cleanup(model.Close)

	policy := `auto() :- request("secret.list").`
	plain := f.yaml(integrationIssuer(t, pki), "gateway-enrollment", "groups", "owner",
		policy, enrolled.Namespace(t, time.Now()), enrolled.Token, "")
	plain += fmt.Sprintf(`
policy-agent:
  endpoint: %q
  api-key: fixture-model-key
  t3:
    client: test-agent
    endpoint: %q
    token: %q
`, proxy(model.URL)+"/v1/responses", proxy(strings.TrimSuffix(chat, "/mcp"))+"/mcp", t3mcp.Token)
	leaf, err := x509.ParseCertificate(pki.leafCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	leafPin := agentpki.SPKIDigest(leaf.RawSubjectPublicKeyInfo)
	issuerPin := agentpki.SPKIDigest(pki.caCert.RawSubjectPublicKeyInfo)
	identity := agekey.NewX25519(t)
	keyPath, cfgPath := filepath.Join(root, "identity.age"), filepath.Join(root, "baxter.yaml")
	recipients := []string{identity.Recipient().String()}
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	start := func(pins ...string) *gatewayProc {
		t.Helper()
		data := []byte(plain + "    spki-pins: [" + strings.Join(pins, ", ") + "]\n")
		if _, err := config.ParseStrict(data); err != nil {
			t.Fatal(err)
		}
		enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, data, recipients, nil))
		proc := startGatewayProcess(t, server, f, cfgPath, recipients, keyPath)
		f.wait(t)
		return proc
	}
	work := t.TempDir()
	childWork := t.TempDir()
	launch := t3Launcher(t, root)
	const child = "command%3Achild"
	parent, nested, sibling, fork := launch(thread), launch(child), launch("sibling"), launch("fork")
	if parent[gwclient.EnvT3RootThreadID] != thread || nested[gwclient.EnvT3RootThreadID] != thread ||
		parent[gwclient.EnvDir] != nested[gwclient.EnvDir] || parent[gwclient.EnvDir] != sibling[gwclient.EnvDir] ||
		fork[gwclient.EnvDir] == parent[gwclient.EnvDir] || fork[gwclient.EnvT3RootThreadID] != "fork" {
		t.Fatal("wrong T3 workspace selection")
	}
	env := func(dir, id string) []string {
		return append(runTestEnv(dir, f), "BX_CLIENT_TOKEN="+enrolled.Token, "T3CODE_THREAD_ID="+id)
	}
	list := func(id string, want int) {
		t.Helper()
		dir, selected := work, parent
		switch id {
		case child:
			dir, selected = childWork, nested
		case "sibling":
			dir, selected = t.TempDir(), sibling
		}
		settings := env(dir, id)
		for k, v := range selected {
			settings = append(settings, k+"="+v)
		}
		result := runCommand(t, dir, settings, bx, "tokenize", "--list")
		if result.code != want || want != 0 && !strings.Contains(result.err, "502 upstream_unavailable") {
			t.Fatalf("list exited %d, want %d after %d reads and %d model calls: %s", result.code, want, reads.Load(), policies.Load(), result.err)
		}
	}
	// A nested subagent reaches bx first. A trusted chain alone cannot
	// satisfy a leaf pin. Fixing the pin must preserve that enrollment.
	proc := start(issuerPin)
	list(child, 1)
	if reads.Load() != 0 || policies.Load() != 0 {
		t.Fatal("a mismatched T3 key reached the conversation or the model")
	}
	proc.stop()
	proc = start(issuerPin, leafPin)
	list(child, 0)
	list(thread, 0)
	list("sibling", 0)
	// A bootstrap credential and the right thread ID cannot stand in for
	// the workspace certificate, even after the policy has granted access.
	t.Run("bootstrap cannot use the policy", func(t *testing.T) {
		before := reads.Load()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.agentOrigin+gwclient.RouteTokenize, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+enrolled.Token)
		req.Header.Set("X-Thread-Id", thread)
		resp, err := f.agent(t, nil).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.ProtoMajor != 3 || resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
			t.Fatal("expected HTTP/3 over TLS 1.3")
		}
		if resp.StatusCode != http.StatusUnauthorized || reads.Load() != before {
			t.Fatal("expected a certificate check before consulting T3")
		}
	})
	list("changed", 0)
	if policies.Load() != 1 {
		t.Fatalf("unchanged conversation needed %d model calls", policies.Load())
	}
	before := reads.Load()
	offline.Store(true)
	list(thread, 1)
	if reads.Load() <= before || policies.Load() != 1 {
		t.Fatal("used the old policy without a current thread")
	}
	offline.Store(false)

	proc.stop()
	start(leafPin)
	other := t.TempDir()
	result := runCommand(t, other, env(other, thread), bx, "init")
	if result.code == 0 || !strings.Contains(result.err, "permanently bound") {
		t.Fatalf("second claim returned %d: %s", result.code, result.err)
	}
	list("changed", 0)
	if policies.Load() != 2 {
		t.Fatal("the original workspace lost access after restart")
	}
}
