package credservice

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

// policyFixture has rules that Alice approves, one that only Bob does, and no model that answers.
func policyFixture(t *testing.T, change func(*config.Config)) (*Manager, *lockedAuditBuffer, Identity, *fakeDeciderState) {
	t.Helper()
	srv, model := newFakeDeciderServer(t, func(*http.Request, []byte) (int, string) { return http.StatusInternalServerError, "" })
	cfg := intentTestConfig(t, srv.URL+"/v1/decisions")
	cfg.CredentialGroups["work"] = []string{"github:contents:read acme/*", "github:contents:write acme/*@*", "ssh:staging:readonly:exec staging", "sign:commit"}
	cfg.CredentialGroups["bobs"] = []string{"github:contents:read bobs/*"}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermRevoke: {Principals: []string{"user:alice"}},
		"work":                   {Principals: []string{"user:alice"}},
		"bobs":                   {Principals: []string{"user:bob"}},
	}
	cfg.Boxes = map[string]sshpolicy.BoxConfig{"staging": {Host: "staging.example", HostKey: "k", Accounts: accountsForTest("readonly")}}
	if change != nil {
		change(cfg)
	}
	m, log, id := newIntentTestManager(t, cfg, srv.Client(), nil)
	return m, log, id, model
}

func askPolicy(t *testing.T, m *Manager, id Identity, in CreateIntentInput) string {
	t.Helper()
	created, err := m.CreateIntent(t.Context(), id, in)
	if err != nil {
		t.Fatal(err)
	}
	return approveIntentForTest(t, m, created.RequestID, "alice").IntentID
}

const readAndPush = `# Fix the docs
allow() :- request("github.read", R), matches(R, "(acme|bobs)/.*").
allow() :- request("git.push", "github.com/acme/widgets", B), matches(B, "agent/.*"), B != "agent/release".`

// A person approves a policy, and Baxter runs it on each request. It needs no model, and gives no
// more than its approver could.
func TestApprovedPolicyGives(t *testing.T) {
	m, log, id, model := policyFixture(t, nil)
	try := func(permission, target string) bool {
		_, err := authorizeTool(t, m, id, permission, target)
		var missing *MissingGrantError
		if err != nil && !errors.As(err, &missing) && !errors.Is(err, ErrInvalidSession) {
			t.Fatalf("%s %s: %v", permission, target, err)
		}
		return err == nil
	}
	if try("github:contents:read", "acme/widgets") {
		t.Fatal("allowed without a policy")
	}
	created, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Policy: readAndPush})
	if err != nil {
		t.Fatal(err)
	}
	if try("github:contents:read", "acme/widgets") {
		t.Fatal("allowed before a person approved")
	}
	if _, err := m.ReviewRequest(t.Context(), created.RequestID, "mallory", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Errorf("a stranger reviews it: %v", err)
	}
	view, err := m.ReviewRequest(t.Context(), created.RequestID, "alice", nil)
	if err != nil || view.Intent.Policy != readAndPush || len(view.Intent.Ceiling) != 4 {
		t.Fatalf("what Alice sees: %+v, %v", view.Intent, err)
	}
	approveIntentForTest(t, m, created.RequestID, "alice")
	for _, tc := range []struct {
		permission, target string
		want               bool
	}{
		{"github:contents:read", "acme/widgets", true},
		{"github:contents:write", "acme/widgets@agent/docs", true},
		{"github:contents:write", "acme/widgets@agent/release", false},
		{"github:contents:write", "acme/widgets@main", false},
		{"github:contents:write", "acme/other@agent/docs", false},
		{"github:contents:read", "bobs/secrets", false}, // the policy says yes, but Alice cannot approve it
		{"sign:commit", "", false},
	} {
		if got := try(tc.permission, tc.target); got != tc.want {
			t.Errorf("%s %s: %v, want %v", tc.permission, tc.target, got, tc.want)
		}
	}
	if model.callCount() != 0 {
		t.Errorf("%d calls of a model", model.callCount())
	}
	if !strings.Contains(log.String(), `"decided_by":"policy"`) || !strings.Contains(log.String(), "Fix the docs") {
		t.Error("the log has neither the policy nor its decisions")
	}
}

// Policies add to each other. One that denies takes away, also what is in use.
func TestApprovedPoliciesAdd(t *testing.T) {
	m, _, id, _ := policyFixture(t, nil)
	can := func(target string) bool {
		_, err := authorizeTool(t, m, id, "github:contents:read", target)
		return err == nil
	}
	first := askPolicy(t, m, id, CreateIntentInput{Policy: `allow() :- request("github.read", "acme/one").`})
	askPolicy(t, m, id, CreateIntentInput{Policy: `allow() :- request("github.read", "acme/two").`})
	if !can("acme/one") || !can("acme/two") || can("acme/three") {
		t.Error("two policies do not add up")
	}
	deny := askPolicy(t, m, id, CreateIntentInput{Policy: `deny() :- request("github.read", "acme/two").`})
	if !can("acme/one") || can("acme/two") {
		t.Error("a deny does not take away")
	}
	session := func() string {
		snap, err := m.StatusSnapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return snap.Sessions[0].ID
	}()
	for _, intent := range []string{deny, first} {
		if err := m.RevokeIntent(t.Context(), session, intent, "alice", nil); err != nil {
			t.Fatal(err)
		}
	}
	if can("acme/one") || !can("acme/two") {
		t.Error("what a policy gave does not end with it")
	}
	for i := range maxPoliciesPerIdentity - 1 {
		askPolicy(t, m, id, CreateIntentInput{Policy: `allow() :- request("github.read", "acme/` + strings.Repeat("x", i+1) + `").`})
	}
	var invalid *intentValidationError
	if _, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Policy: `allow() :- request("github.read", "acme/y").`}); !errors.As(err, &invalid) || invalid.code != errcode.LimitReached {
		t.Errorf("one too many: %v", err)
	}
}

// A policy that does not work is refused when the agent asks, and says why.
func TestBadPolicyRefused(t *testing.T) {
	m, _, id, _ := policyFixture(t, nil)
	for policy, want := range map[string]string{
		`allow() :- request("git.pusch", "github.com/acme/widgets").`: "git.pusch",
		`allow( :-`: "line 1",
		`auto() :- request("github.read", "acme/widgets").`:     "only the configuration can have auto()",
		`approval() :- request("github.read", "acme/widgets").`: "only the configuration can have approval()",
		"# nothing": "",
	} {
		var invalid *intentValidationError
		if _, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Policy: policy}); !errors.As(err, &invalid) || invalid.code != errcode.InvalidPolicy || !strings.Contains(invalid.message, want) {
			t.Errorf("%s: %v", policy, err)
		}
	}
}

// Each command is decided, and works without a decider in the configuration.
func TestApprovedPolicyForCommands(t *testing.T) {
	m, _, id, _ := policyFixture(t, func(cfg *config.Config) { cfg.Decider = nil })
	askPolicy(t, m, id, CreateIntentInput{Policy: `allow() :- request("ssh.exec", "staging", "readonly", "uptime").`})
	pair := concPair(t, "ssh:staging:readonly:exec", "staging")
	for command, want := range map[string]bool{"uptime": true, "reboot": false, "": false} {
		if _, err := m.Authorize(WithCommand(t.Context(), command), id, pair); (err == nil) != want {
			t.Errorf("%q: %v", command, err)
		}
	}
}

// github:full is the whole account. A policy that allows one request to the API gives only that one.
func TestApprovedPolicyForGitHubAPI(t *testing.T) {
	m, _, id, _ := policyFixture(t, func(cfg *config.Config) {
		cfg.Decider = nil
		cfg.CredentialGroups["work"] = append(cfg.CredentialGroups["work"], "github:full")
	})
	askPolicy(t, m, id, CreateIntentInput{Policy: `allow() :- request("github.api", "GET", "api.github.com/user/keys").`})
	try := func(request string, want bool) {
		t.Helper()
		if _, err := m.Authorize(WithGitHubRequest(t.Context(), request), id, grants.Pair{Permission: "github:full"}); (err == nil) != want {
			t.Errorf("%s: %v", request, err)
		}
	}
	const merge = "PUT api.github.com/repos/acme/widgets/pulls/7/merge"
	try(merge, false)
	try("GET api.github.com/user/keys", true)
	try(merge, false)
	try("GET api.github.com/user/keys", true)

	// The path of GraphQL does not say what the request does.
	askPolicy(t, m, id, CreateIntentInput{Policy: `allow() :- request("github.api").`})
	try(merge, true)
	try("POST api.github.com/graphql", false)
}

// Approving another message leaves the approved policies and previous messages in place.
func TestPolicyNextToIntent(t *testing.T) {
	m, _, id, _ := policyFixture(t, func(cfg *config.Config) { cfg.Access["work"].Auto = true })
	can := func(target string) bool {
		_, err := authorizeTool(t, m, id, "github:contents:read", target)
		return err == nil
	}
	askPolicy(t, m, id, CreateIntentInput{Policy: `allow() :- request("github.read", "acme/alone").`})
	askPolicy(t, m, id, CreateIntentInput{Text: "Read acme/both", Policy: `allow() :- request("github.read", "acme/both").`})
	if !can("acme/alone") || !can("acme/both") {
		t.Error("a policy next to an intent")
	}
	askPolicy(t, m, id, CreateIntentInput{Text: "Something else"})
	if list, err := m.ListIntents(t.Context(), id); err != nil || len(list.Intents) != 3 {
		t.Errorf("%+v, %v", list, err)
	}
	if !can("acme/alone") || !can("acme/both") {
		t.Error("the policy alone ended with the intent")
	}
}

// An approved policy survives a restart, and ends when the approver may no longer give it.
func TestApprovedPolicyAcrossRestart(t *testing.T) {
	srv, _ := newFakeDeciderServer(t, func(*http.Request, []byte) (int, string) { return http.StatusInternalServerError, "" })
	now, advance := reviewTestClock()
	cfg := enrolled.Config(t, intentTestConfig(t, srv.URL+"/v1/decisions"), now())
	open := func() *Manager {
		m, err := NewUnlocked(cfg, nil, WithClock(now), WithDeciderHTTPClient(srv.Client()), WithGitHubRepoResolver(githubrepo.Resolve))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	m := open()
	req, id := enrollTestPeer(t, m)
	askPolicy(t, m, id, CreateIntentInput{Policy: `allow() :- request("github.read", "acme/one").`, Lifetime: "1h"})
	askPolicy(t, m, id, CreateIntentInput{Policy: `allow() :- request("github.read", "acme/two").`, Lifetime: "1h"})
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	advance(time.Minute)
	m = open()
	id = admitTestPeer(t, m, req)
	for target, want := range map[string]bool{"acme/one": true, "acme/two": true, "acme/three": false} {
		if _, err := authorizeTool(t, m, id, "github:contents:read", target); (err == nil) != want {
			t.Errorf("after a restart, %s: %v", target, err)
		}
	}
}
