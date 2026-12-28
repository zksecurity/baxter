package credservice

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

const clientPolicy = `
	allow() :- request("gh.read", R), matches(R, "acme/.*").
	allow() :- request("ssh.exec", "staging", "readonly", "uptime").
	allow() :- request("gh.api", "GET", "api.github.com/user").
	auto() :- request("git.push", "github.com/acme/widgets").
	approval() :- request("git.push", R, _), matches(R, "github[.]com/acme/.*").
	approval() :- request("ssh.exec", "staging").
	deny() :- request("git.push", "github.com/acme/widgets", "main").`

// clientPolicyFixture has a client that its policy decides.
// The model writes the policy in answer.
func clientPolicyFixture(t *testing.T, policy string, answer *atomic.Value) (*Manager, *lockedAuditBuffer, Identity, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		text, _ := answer.Load().(string)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []any{
			map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": text}}}}})
	}))
	t.Cleanup(srv.Close)
	cfg := intentTestConfig(t, srv.URL+"/v1/decisions")
	cfg.Owner = "alice"
	cfg.Boxes = map[string]sshpolicy.BoxConfig{"staging": {Host: "staging.example", HostKey: "k", Accounts: accountsForTest("readonly")}}
	client := config.ClientConfig{TokenHash: config.HashClientToken(enrolled.Token)}
	client.Policy = policy
	cfg.Clients = map[string]config.ClientConfig{enrolled.Client: client}
	m, log, id := newIntentTestManager(t, cfg, srv.Client(), nil)
	return m, log, id, &calls
}

type tryAccess struct {
	t  *testing.T
	m  *Manager
	id Identity
}

func (a tryAccess) want(want bool, permission, target string) {
	a.t.Helper()
	_, err := authorizeTool(a.t, a.m, a.id, permission, target)
	var missing *MissingGrantError
	if err != nil && !errors.As(err, &missing) {
		a.t.Errorf("%s %s: %v", permission, target, err)
	} else if (err == nil) != want {
		a.t.Errorf("%s %s: %v, want %v", permission, target, err == nil, want)
	}
}

func (a tryAccess) command(want bool, command string) {
	a.t.Helper()
	if _, err := a.m.Authorize(WithCommand(a.t.Context(), command), a.id, concPair(a.t, "ssh:staging:readonly:exec", "staging")); (err == nil) != want {
		a.t.Errorf("command %q: %v, want %v", command, err, want)
	}
}

// Without any request, an agent may do what allow() says, and nothing else, whatever the access rules say.
func TestClientPolicyAllows(t *testing.T) {
	m, log, id, calls := clientPolicyFixture(t, clientPolicy, &atomic.Value{})
	try := tryAccess{t, m, id}
	for range 2 {
		try.want(false, "sign:commit", "") // the first request of an agent can be one that is refused
		try.want(true, "github:contents:read", "acme/widgets")
		try.want(false, "github:contents:read", "other/repo")
		try.want(false, "github:contents:write", "acme/widgets@dev")
		try.want(false, "github:contents:write", "acme/widgets@main")
		try.command(true, "uptime")
		try.command(false, "reboot")
		try.command(false, "")
	}
	for request, want := range map[string]bool{"GET api.github.com/user": true, "GET api.github.com/user/keys": false, "POST api.github.com/graphql": false} {
		if _, err := m.Authorize(WithGitHubRequest(t.Context(), request), id, grants.Pair{Permission: "github:api"}); (err == nil) != want {
			t.Errorf("%s: %v", request, err)
		}
	}
	if calls.Load() != 0 {
		t.Errorf("asked a model %d times", calls.Load())
	}
	var approved, denied bool
	for _, entry := range logLines(t, []byte(log.String())) {
		if entry["msg"] != "auto_decision" && entry["msg"] != "grant_auto_approved" {
			continue
		}
		if _, ok := entry["intent"]; ok {
			t.Error("a client policy decision or grant was attributed to an intent")
		}
		if entry["client"] != enrolled.Client || entry["agent_id"] != id.AgentID() {
			t.Error("missing client or agent on policy event")
		}
		if entry["msg"] == "auto_decision" && entry["decided_by"] == "policy" {
			approved = approved || entry["decision"] == "approve"
			denied = denied || entry["decision"] == "deny"
		}
	}
	if !approved || !denied {
		t.Error("the log must identify both approvals and denials by the client policy")
	}
	// Legacy pair requests have no route.
	peer, _ := enrollTestPeer(t, m)
	resp := control(m, t.Context(), peer, http.MethodPost, "/gw/v1/requests", `{"pairs":[{"permission":"sign:commit"}]}`)
	if resp.Code != http.StatusMethodNotAllowed && resp.Code != http.StatusNotFound {
		t.Errorf("legacy submission: HTTP %d", resp.Code)
	}
}

// A policy that a person approved gives what the policy of the client lets this person approve.
func TestClientPolicyApproval(t *testing.T) {
	const ask = `allow() :- request("git.push", R, _), matches(R, ".*/.*"). allow() :- request("ssh.exec", "staging").`
	m, _, id, _ := clientPolicyFixture(t, clientPolicy, &atomic.Value{})
	created, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Policy: ask})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ReviewRequest(t.Context(), created.RequestID, "mallory", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Errorf("not the owner: %v", err)
	}
	try := tryAccess{t, m, id}
	try.want(false, "github:contents:write", "acme/widgets@dev")
	approveIntentForTest(t, m, created.RequestID, "alice")
	try.want(true, "github:contents:write", "acme/widgets@dev")
	try.want(false, "github:contents:write", "acme/widgets@main")
	try.want(false, "github:contents:write", "other/repo@dev")
	try.command(true, "reboot")
}

func TestClientPolicyIntent(t *testing.T) {
	var answer atomic.Value
	answer.Store(`# @goal: Fix
# @quote user: Push the fix to acme/widgets
allow() :- request("git.push", R, _), matches(R, "github[.]com/acme/.*").`)
	m, _, id, calls := clientPolicyFixture(t, clientPolicy, &answer)
	created, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Push the fix to acme/widgets and acme/other"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ReviewRequest(t.Context(), created.RequestID, "bob", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Errorf("not the owner: %v", err)
	}
	approveIntentForTest(t, m, created.RequestID, "alice")
	try := tryAccess{t, m, id}
	try.want(true, "github:contents:write", "acme/widgets@dev")
	try.want(false, "github:contents:write", "acme/widgets@main")
	try.want(false, "github:contents:write", "acme/other@dev")
	if calls.Load() != 1 {
		t.Errorf("asked the model %d times", calls.Load())
	}
}

// Nobody can approve something for a client if its policy names nobody.
func TestClientPolicyWithoutPeople(t *testing.T) {
	m, _, id, _ := clientPolicyFixture(t, `allow() :- request("gh.read", "acme/widgets").`, &atomic.Value{})
	for _, in := range []CreateIntentInput{{Text: "Fix the docs"}, {Policy: `allow() :- request("sign.commit").`}} {
		var invalid *intentValidationError
		if _, err := m.CreateIntent(t.Context(), id, in); !errors.As(err, &invalid) || invalid.code != errcode.PermissionDenied {
			t.Errorf("%+v: %v", in, err)
		}
	}
}

// A push starts before Baxter knows the branches.
func TestClientPolicyAdmitsPush(t *testing.T) {
	for policy, want := range map[string]bool{
		`allow() :- request("git.push", "github.com/acme/widgets", "dev").`:                                           true,
		`allow() :- request("git.push", R, B), matches(R, "github[.]com/acme/.*"), matches(B, "release/[0-9]+\\.x").`: true,
		`allow() :- request("git.create_tag", "github.com/acme/widgets", "v1").`:                                      true,
		`allow() :- request("git.delete_branch", "github.com/acme/widgets", B), matches(B, "agent/{agent}/.*").`:      true,
		`allow() :- request("git.push", "github.com/acme/other", "dev").`:                                             false,
		`allow() :- request("gh.read").`:     false,
		`approval() :- request("git.push").`: false,
	} {
		m, _, id, _ := clientPolicyFixture(t, policy+` allow() :- request("sign.commit").`, &atomic.Value{})
		signed, err := authorizeTool(t, m, id, "sign:commit", "") // an SSH connection has a session
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.AuthorizeGitPush(t.Context(), signed.SessionID, "acme", "widgets"); (err == nil) != want {
			t.Errorf("%s\n%v", policy, err)
		}
	}
}

// What a policy gave ends when it changes, also what a person approved with it.
func TestClientPolicyReload(t *testing.T) {
	m, _, _, _ := clientPolicyFixture(t, clientPolicy, &atomic.Value{})
	peer, id := enrollTestPeer(t, m)
	created, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Policy: `allow() :- request("git.push", "github.com/acme/widgets", "dev").`})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, created.RequestID, "alice")
	read, err := authorizeTool(t, m, id, "github:contents:read", "acme/widgets")
	if err != nil {
		t.Fatal(err)
	}
	push, err := authorizeTool(t, m, id, "github:contents:write", "acme/widgets@dev")
	if err != nil {
		t.Fatal(err)
	}
	core, err := m.getCore()
	if err != nil {
		t.Fatal(err)
	}
	next := *core.cfg
	client := next.Clients[enrolled.Client]
	client.Policy = `allow() :- request("sign.commit"). approval() :- request("git.push", "github.com/other/repo").`
	next.Clients = map[string]config.ClientConfig{enrolled.Client: client}
	if err := m.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	if !isClosed(read.Done) || !isClosed(push.Done) {
		t.Error("work under the old policy goes on")
	}
	try := tryAccess{t, m, admitTestPeer(t, m, peer)}
	try.want(false, "github:contents:read", "acme/widgets")
	try.want(false, "github:contents:write", "acme/widgets@dev")
	try.want(true, "sign:commit", "")
}

func TestApprovedPolicyBindsDestination(t *testing.T) {
	m, _, _, _ := clientPolicyFixture(t, clientPolicy, &atomic.Value{})
	peer, id := enrollTestPeer(t, m)
	ask, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Policy: `allow() :- request("ssh.exec","staging","readonly","reboot").`})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, ask.RequestID, "alice")
	tryAccess{t, m, id}.command(true, "reboot")
	core, err := m.getCore()
	if err != nil {
		t.Fatal(err)
	}
	reload := func(host, key string) tryAccess {
		t.Helper()
		next := *core.cfg
		box := next.Boxes["staging"]
		box.Host, box.HostKey = host, key
		next.Boxes = map[string]sshpolicy.BoxConfig{"staging": box}
		if err := m.applyConfig(core, &next, nil); err != nil {
			t.Fatal(err)
		}
		return tryAccess{t, m, admitTestPeer(t, m, peer)}
	}
	reload("staging.example", "rotated").command(true, "reboot")
	after := reload("another.example", "different")
	after.command(false, "reboot")
	after.command(true, "uptime") // The configured client rule still applies.
}

func TestHelperRiskChangesOnlyTheGrantDisplay(t *testing.T) {
	library := func(level string) *convscope.Library {
		t.Helper()
		l, err := convscope.NewLibrary(map[string]string{
			"read_notes.dl": "# read_notes()\n# @risk: " + level + "\n" + `allow() :- read_notes(), request("gh.read", "example/test-repo").`,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	cfg := testConfig()
	cfg.Library = library("high")
	code, err := cfg.Library.Expand("read_notes().")
	if err != nil {
		t.Fatal(err)
	}
	testPolicy(cfg, code)
	m := newConcManager(t, cfg)
	id := newTestIdentity(t, m)
	auth, err := m.Authorize(t.Context(), id, timingPair(t))
	if err != nil {
		t.Fatal(err)
	}
	if auth.AgentID != id.AgentID() || id.AgentID() == "" || id.AgentID() == id.ID() {
		t.Fatal("authorization lost the enrolled agent ID")
	}
	check := func(want convscope.RiskLevel) {
		t.Helper()
		snap, err := m.StatusSnapshot(t.Context())
		if err != nil || len(snap.Sessions) != 1 || len(snap.Sessions[0].Grants) != 1 || isClosed(auth.Done) {
			t.Fatalf("display change affected the live grant: %v", err)
		}
		r := snap.Library.DisplayRating(t.Context(), snap.Sessions[0].Grants[0].Display)
		if r.Level != want || r.Automatic {
			t.Errorf("rating = %+v, want %s", r, want)
		}
	}
	check(convscope.RiskHigh)
	core, err := m.getCore()
	if err != nil {
		t.Fatal(err)
	}
	next := *core.cfg
	before := core.cfg
	next.Library = library("low")
	if err := m.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	check(convscope.RiskLow)
	if core.cfg != before || m.Config().Generation != before.Generation {
		t.Fatal("presentation change replaced the active authority")
	}
}
