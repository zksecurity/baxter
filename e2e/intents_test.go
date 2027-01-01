//go:build e2e

package e2e_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/gwclient"
	"github.com/zksecurity/baxter/internal/testfixture/agekey"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// policyEndpoint substitutes the model only. The CLI, UI, mTLS and policy
// evaluation all run through a real gateway process.
func policyEndpoint(t *testing.T, pki *e2ePKI, decide func(string) string) string {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-model-key" {
			t.Error("wrong model authorization")
		}
		var req struct {
			Store *bool `json:"store"`
			Input []struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Input) != 2 || req.Store == nil || *req.Store {
			t.Error("bad policy model input")
			w.WriteHeader(400)
			return
		}
		var user strings.Builder
		for _, p := range req.Input[1].Content {
			user.WriteString(p.Text)
		}
		if !strings.Contains(user.String(), "# What the user approved") || strings.Contains(user.String(), "# Conversation") {
			t.Error("intents-only input included conversation context or omitted approved messages")
		}
		writePolicyResponse(t, w, r, decide(user.String()))
	}))
	t.Cleanup(backend.Close)
	return startTLSProxy(t, pki, "127.0.0.1:0", backend.URL) + "/v1/responses"
}

// Follow the History link in single-agent fixtures, just as an owner
// would when withdrawing a live approval during an operation.
func loadApprovalRevocation(t *testing.T, ui *http.Client, origin string) uiForm {
	t.Helper()
	resp, err := ui.Get(origin + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("Agents: status %d, error %v", resp.StatusCode, err)
	}
	page := string(body)
	links := regexp.MustCompile(`href="(/policy/[0-9a-f]{64})"`).FindAllStringSubmatch(page, -1)
	if len(links) != 1 || strings.Contains(page, `action="/revoke/intent"`) {
		t.Fatal("expected one History link and no approval controls on Agents")
	}
	return loadForm(t, ui, origin+links[0][1], "/revoke/intent")
}

func TestIntegrationIntentAutoDecisionWorkflow(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)

	const first = "Read the raw-fixture secret during release checks."
	const second = "Also redeem the stored release reference I approved."
	const hidden = "not-part-of-the-approved-instruction"
	var calls atomic.Int32
	var stored atomic.Value
	const rawRule = `allow() :- request("secret.raw","raw-fixture").`
	endpoint := policyEndpoint(t, pki, func(input string) string {
		calls.Add(1)
		if strings.Contains(input, hidden) || strings.Contains(input, "test-only-raw-secret") {
			t.Error("a secret reached the model")
		}
		ref, _ := stored.Load().(string)
		var policy string
		if strings.Contains(input, first) {
			policy = "# @quote user: " + first + "\n" + rawRule
		}
		if ref != "" && strings.Contains(input, ref) {
			if !strings.Contains(input, second) {
				return "refuse"
			}
			policy += "\n# @quote user: " + second + "\n" + fmt.Sprintf(`allow() :- request("secret.redeem",%q).`, ref)
		}
		if policy == "" {
			return "refuse"
		}
		return policy
	})
	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	plain := f.yaml(issuer, "gateway-enrollment", "groups", "owner", `auto() :- request("secret.raw").
allow() :- request("secret.store").
auto() :- request("secret.redeem").`, ca, enrolled.Token, "")
	plain += fmt.Sprintf(`
policy-agent:
  intents: true
  endpoint: %q
  api-key: fixture-model-key
`, endpoint)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatalf("ParseStrict e2e intent config: %v", err)
	}
	cfgPath := filepath.Join(root, "baxter.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)

	env := runTestEnv(root, f)
	runGW := func(extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, append(slices.Clone(env), extra...), gwBin, args...)
	}

	if got := runGW([]string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init"); got.code != 0 || got.err != "" {
		t.Fatalf("bx init: %+v", got)
	}

	read := func(want bool) {
		t.Helper()
		got := runGW([]string{"RELEASE=bxref:raw/raw-fixture"}, "run", "sh", "-c", `test "$RELEASE" = test-only-raw-secret`)

		if want && got.code != 0 || !want && got.code != 4 {
			t.Fatalf("raw use (%t): exit %d %q", want, got.code, got.err)
		}
	}
	page := func(link string) string {
		t.Helper()
		resp, err := ui.Get(link)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("page %d %v", resp.StatusCode, err)
		}
		return string(body)
	}
	var history string
	submit := func(message string) string {
		t.Helper()
		out := runGW(nil, "intent", message)
		if out.code != 10 {
			t.Fatalf("submit: %+v", out)
		}
		link := extractCLIField(t, out.out, "approval_url: ")
		id := extractCLIField(t, out.out, "request_id: ")
		view := page(link)
		if !strings.Contains(view, "Policy Update") || !strings.Contains(view, message) || message == second && strings.Contains(view, first) {
			t.Fatal("review must show only the pending message")
		}
		path := regexp.MustCompile(`href="(/policy/[0-9a-f]{64})"`).FindStringSubmatch(view)
		if path == nil {
			t.Fatal("review omitted the link to History")
		}
		history = f.uiOrigin + path[1]
		if message == first {
			read(false)
			if calls.Load() != 0 {
				t.Fatal("unapproved draft was used by the policy agent")
			}
		}
		wait := make(chan commandResult, 1)
		go func() { wait <- runGW(nil, "wait") }()
		form := loadForm(t, ui, link, "/approve/"+id+"/continue")
		submitForm(t, ui, f.uiOrigin, form, http.StatusOK)
		if got := <-wait; got.code != 0 || !strings.Contains(got.out, "status: approved") {
			t.Fatalf("wait: %+v", got)
		}
		return extractCLIField(t, out.out, "intent_id: ")
	}
	read(false)
	firstID := submit(first)
	read(true)
	read(true)
	if calls.Load() != 1 {
		t.Fatalf("policy reuse: %d calls", calls.Load())
	}

	// A refused operation can be reconsidered once another user message arrives.
	out := runCommandInput(t, work, env, hidden, gwBin, "tokenize", "--name", "fixture")
	if out.code != 0 {
		t.Fatalf("store: %d %q", out.code, out.err)
	}
	ref := strings.TrimSpace(out.out)
	stored.Store(ref)
	redeem := func(want bool) {
		t.Helper()
		got := runGW([]string{"RELEASE=" + ref}, "run", "sh", "-c", `test -n "$RELEASE"`)
		if want && got.code != 0 || !want && got.code != 4 {
			t.Fatalf("redeem (%t): exit %d %q", want, got.code, got.err)
		}
	}
	redeem(false)
	if calls.Load() != 2 {
		t.Fatalf("uncovered use reached model %d times", calls.Load())
	}
	secondID := submit(second)
	redeem(true)
	read(true)
	if got := runGW(nil, "intent", "list"); got.code != 0 || !strings.Contains(got.out, firstID) || !strings.Contains(got.out, secondID) {
		t.Fatalf("active messages: %+v", got)
	}
	view := page(history)
	for _, want := range []string{first, second, "View Policy", "Show Changes", "secret.redeem", "Manage Approvals"} {
		if !strings.Contains(view, want) {
			t.Fatalf("missing %q in History", want)
		}
	}
	if strings.Contains(view, hidden) || strings.Contains(view, "test-only-raw-secret") {
		t.Fatal("history exposed a secret")
	}
	// Only the owner can withdraw one message without discarding the rest.
	revoke := loadForm(t, ui, history, "/revoke/intent")
	if revoke.Fields.Get("intent_id") != secondID || f.uiOrigin+revoke.Fields.Get("next") != history {
		t.Fatal("expected the newest approval first with a return link to History")
	}
	submitForm(t, ui, f.uiOrigin, revoke, http.StatusOK)
	redeem(false)
	read(true)
	secondID = submit(second)
	redeem(true)
	// An untrusted caller cannot erase a later restriction to regain earlier authority.
	if got := runGW(nil, "intent", "rm", secondID); got.code != 0 {
		t.Fatalf("withdraw: %+v", got)
	}
	if got := runGW(nil, "intent", "list"); got.code != 0 || strings.Contains(got.out, firstID) || strings.Contains(got.out, secondID) {
		t.Fatalf("withdraw left an earlier message: %+v", got)
	}
	read(false)
	redeem(false)
}

func TestIntegrationIntentAutoDecisionSigning(t *testing.T) {
	root := t.TempDir()
	wsDir := filepath.Join(root, "ws")
	repoDir := filepath.Join(wsDir, "repo")
	homeDir := filepath.Join(root, "home")
	for _, d := range []string{wsDir, repoDir, homeDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)

	var deciderCalls atomic.Int32
	deciderEndpoint := policyEndpoint(t, pki, func(input string) string {
		if !strings.Contains(input, "Sign release commit and tag") {
			t.Error("missing approved message")
		}
		n := deciderCalls.Add(1)
		program := `# @quote user: Sign release commit and tag
allow() :- request("sign.commit").`
		if n > 1 {
			program += `
# @quote user: Sign release commit and tag
allow() :- request("sign.tag").`
		}
		return program
	})
	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	signKey := makeSSHKeyPair(t)

	allowedSigners := filepath.Join(root, "allowed_signers")
	enrolled.WritePrivateFile(t, allowedSigners, []byte("owner@example.com "+signKey.pubAuth+"\n"))

	plain := fmt.Sprintf(`# baxter-bootstrap
instance: intent-sign-e2e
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
  token: "ghp_intent_sign_e2e"
  api-base-url: %q
  ssh-key: %q
  ssh-upstream-addr: "127.0.0.1:1"
  identity: {name: Fixture Owner, email: owner@example.com}
# baxter-bootstrap
idp:
  issuer: %q
  client-id: gateway-enrollment
  groups-claim: groups
  groups-scope: groups
  username-claim: preferred_username
  username-claim-unique: true
policy-agent:
  intents: true
  endpoint: %q
  api-key: fixture-model-key
owner: owner
clients:
  test-agent:
    token-hash: %q
    policy: |
      auto() :- request("sign.commit").
      auto() :- request("sign.tag").
`, strings.TrimPrefix(f.agentOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn,
		strings.TrimPrefix(f.uiOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn, f.uiOrigin,
		f.agentOrigin,
		signKey.privPEM,
		f.githubOrigin, makeSSHKeyPair(t).privPEM,
		issuer,
		deciderEndpoint,
		config.HashClientToken(enrolled.Token)) + enrolled.YAML(ca)

	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatalf("ParseStrict intent sign config: %v", err)
	}
	cfgPath := filepath.Join(root, "baxter.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)

	env := append(runTestEnv(root, f),
		"HOME="+homeDir,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"BX_DIR="+filepath.Join(wsDir, ".bx"),
	)
	runGW := func(dir string, extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, dir, append(slices.Clone(env), extra...), gwBin, args...)
	}

	if got := runGW(wsDir, []string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init"); got.code != 0 || got.err != "" {
		t.Fatalf("bx init: %+v", got)
	}

	// Initialize a git repo configured to sign via bx:baxter.
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.name", "Fixture Owner"},
		{"config", "user.email", "owner@example.com"},
		{"config", "gpg.format", "ssh"},
		{"config", "user.signingKey", "bx:baxter"},
		{"config", "gpg.ssh.allowedSignersFile", allowedSigners},
	} {
		if got := runCommand(t, repoDir, env, "git", args...); got.code != 0 {
			t.Fatalf("git %v: %+v", args, got)
		}
	}

	// 1. Before any intent: bx git commit -S fails closed with bx intent hint and 0 decider calls.
	preCommit := runGW(repoDir, nil, "git", "commit", "--allow-empty", "-S", "-m", "before intent")
	if preCommit.code == 0 {
		t.Fatalf("bx git commit -S unexpectedly succeeded without intent: %+v", preCommit)
	}
	if !strings.Contains(preCommit.err, "missing sign:commit grant") || !strings.Contains(preCommit.err, "bx intent") {
		t.Fatalf("pre-intent sign stderr = %q, want missing sign:commit + bx intent hint", preCommit.err)
	}
	if deciderCalls.Load() != 0 {
		t.Fatalf("deciderCalls before intent = %d, want 0", deciderCalls.Load())
	}

	// Approve a message, then let a later tag request update the policy.
	intentRes := runGW(wsDir, nil, "intent", "Sign release commit and tag")
	if intentRes.code != 10 {
		t.Fatalf("bx intent: %+v", intentRes)
	}
	reqID := extractCLIField(t, intentRes.out, "request_id: ")
	approveURL := extractCLIField(t, intentRes.out, "approval_url: ")

	waitCh := make(chan commandResult, 1)
	go func() {
		waitCh <- runGW(wsDir, nil, "wait")
	}()
	approveForm := loadForm(t, ui, approveURL, "/approve/"+reqID+"/continue")
	submitForm(t, ui, f.uiOrigin, approveForm, http.StatusOK)
	if waitRes := <-waitCh; waitRes.code != 0 {
		t.Fatalf("bx wait after intent approval: %+v", waitRes)
	}

	commitRes := runGW(repoDir, nil, "git", "commit", "--allow-empty", "-S", "-m", "signed under intent")
	if commitRes.code != 0 {
		t.Fatalf("bx git commit -S under intent failed: %+v", commitRes)
	}
	if deciderCalls.Load() != 1 {
		t.Fatalf("deciderCalls after first commit = %d, want 1", deciderCalls.Load())
	}
	if verify := runCommand(t, repoDir, env, "git", "verify-commit", "HEAD"); verify.code != 0 {
		t.Fatalf("git verify-commit HEAD: %+v", verify)
	}

	// 4. Second `bx git commit -S` reuses installed auto grant (0 extra decider calls).
	commitRes2 := runGW(repoDir, nil, "git", "commit", "--allow-empty", "-S", "-m", "second signed commit")
	if commitRes2.code != 0 {
		t.Fatalf("second bx git commit -S failed: %+v", commitRes2)
	}
	if deciderCalls.Load() != 1 {
		t.Fatalf("deciderCalls after second commit = %d, want 1 (grant reused)", deciderCalls.Load())
	}

	tagRes := runGW(repoDir, nil, "git", "tag", "-s", "v0.4.0-test", "-m", "signed tag under intent")
	if tagRes.code != 0 {
		t.Fatalf("bx git tag -s under intent failed: %+v", tagRes)
	}
	if deciderCalls.Load() != 2 {
		t.Fatalf("deciderCalls after tag = %d, want 2", deciderCalls.Load())
	}
	if verify := runCommand(t, repoDir, env, "git", "verify-tag", "v0.4.0-test"); verify.code != 0 {
		t.Fatalf("git verify-tag: %+v", verify)
	}

	// Both signing decisions follow the amended policy. The fixture's
	// one-hour grant limit must not appear on either of them.
	got := runGW(wsDir, nil, "caps", "--full", "--json")
	var caps gwclient.CapabilitiesResponse
	if got.code != 0 || json.Unmarshal([]byte(got.out), &caps) != nil || len(caps.LiveGrants) != 2 ||
		caps.Lifetimes.PolicyIdle != "1d" || caps.Lifetimes.Idle != "1h" {
		t.Fatal("expected both signing decisions and separate policy and grant settings")
	}
	for _, g := range caps.LiveGrants {
		if g.Lifetime != "policy" || g.AccessDuration != "" || g.MaxLifetime != "" || g.Deadline != nil ||
			g.ExpiresAt == nil || !g.ExpiresAt.Equal(*caps.LiveGrants[0].ExpiresAt) {
			t.Fatal("signing decisions do not share the policy deadline")
		}
	}
	resp, err := ui.Get(f.uiOrigin + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	page := string(body)
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(page, `/current">Policy</a>`) ||
		strings.Contains(page, "Policy pauses ") || strings.Contains(page, "Policy Paused") ||
		strings.Contains(page, "1h Idle") || strings.Contains(page, "Lifetime Unavailable") {
		t.Fatal("Agents should link to the live policy without showing an idle deadline")
	}
}
