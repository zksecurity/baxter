package credservice

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
)

// With decider-method: auto, a policy decides under an intent. The rules of the operator still
// limit it, and the other rules still ask a model about each request.
func TestIntentsDecidedByPolicy(t *testing.T) {
	const text = "Fix the docs of acme/widgets"
	var written atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		written.Add(1)
		if r.Header.Get("Authorization") != "Bearer luna-key" {
			t.Error("no key")
		}
		// It allows more than the rules of the operator.
		policy := "# @goal: Docs\n# @quote user: " + text + "\nallow() :- request(\"gh.read\", \"acme/widgets\").\n" +
			"# @quote user: " + text + "\nallow() :- request(\"git.push\", \"github.com/other/repo\", \"main\")."
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []any{
			map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": policy}}}}})
	}))
	defer srv.Close()
	cfg := intentTestConfig(t, srv.URL+"/v1/decisions")
	m, log, id := newIntentTestManager(t, cfg, srv.Client(), nil)
	created, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: text})
	if err != nil {
		t.Fatal(err)
	}
	approved := approveIntentForTest(t, m, created.RequestID, "alice")
	revoke := func() error {
		snap, err := m.StatusSnapshot(t.Context())
		if err != nil {
			return err
		}
		return m.RevokeIntent(t.Context(), snap.Sessions[0].ID, approved.IntentID, "alice", nil)
	}

	if _, err := authorizeTool(t, m, id, "github:contents:read", "acme/widgets"); err != nil {
		t.Errorf("what the policy allows: %v", err)
	}
	var missing *MissingGrantError
	if _, err := authorizeTool(t, m, id, "github:contents:read", "acme/secrets"); !errors.As(err, &missing) {
		t.Errorf("what the policy does not allow: %v", err)
	}
	if written.Load() != 2 {
		t.Errorf("%d policy writes, want 2", written.Load())
	}
	// The policy says yes, but no rule of the operator gives this to the decider.
	if _, err := authorizeTool(t, m, id, "github:contents:write", "other/repo@main"); !errors.As(err, &missing) {
		t.Errorf("beyond the rules: %v", err)
	}
	if out := log.String(); !strings.Contains(out, `"stage":"policy"`) {
		t.Errorf("the log does not name the policy as what decided:\n%s", out)
	}
	if err := revoke(); err != nil {
		t.Fatal(err)
	}
	if _, err := authorizeTool(t, m, id, "github:contents:read", "acme/widgets"); err == nil {
		t.Error("the policy outlived its intent")
	}
}

// Work on many files needs one policy, and not a model for each file.
func TestOnePolicyForManyFiles(t *testing.T) {
	const text = "Upload the reports to example-bucket/reports"
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		calls.Add(1)
		policy := "# @quote user: " + text + "\nallow() :- request(\"aws\", \"s3\", \"PutObject\", _, R), matches(R, \"arn:aws:s3:::example-bucket/reports/.*\")."
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []any{
			map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": policy}}}}})
	}))
	defer srv.Close()
	cfg := intentTestConfig(t, srv.URL+"/v1/decisions")
	testPolicy(cfg, `auto() :- request("aws","s3","PutObject","us-east-1").`)
	// All requests must land in the same rate-limit window, including on
	// slow filesystems and under the race detector.
	now, advance := reviewTestClock()
	m, _, id := newIntentTestManager(t, cfg, srv.Client(), now)
	created, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: text})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, created.RequestID, "alice")
	put := func(name string) error {
		_, err := authorizeTool(t, m, id, "aws:s3:PutObject", "us-east-1@arn:aws:s3:::example-bucket/"+name)
		return err
	}
	for i := range maxLiveGrantsPerIdentity + 100 {
		if err := put(fmt.Sprintf("reports/%d.csv", i)); err != nil {
			t.Fatalf("file %d: %v", i, err)
		}
	}
	if err := put("reports/0.csv"); err != nil { // its grant made room for another
		t.Errorf("the first file again: %v", err)
	}
	if calls.Load() != 1 {
		t.Errorf("%d model calls for all files, want 1", calls.Load())
	}
	// Each file outside needs the model, so the limit for calls applies.
	var limited *AutoDecideRateLimitError
	for i := range config.DefaultDeciderMaxCallsPerMinute + 1 {
		if err = put(fmt.Sprintf("other/%d.csv", i)); err == nil {
			t.Fatal("a file outside was allowed")
		}
	}
	if !errors.As(err, &limited) || limited.RetryAfter <= 0 || calls.Load() != config.DefaultDeciderMaxCallsPerMinute {
		t.Errorf("%v after %d calls", err, calls.Load())
	}
	if err := put("reports/new.csv"); err != nil {
		t.Errorf("the limit also stopped what the policy allows: %v", err)
	}
	advance(time.Minute)
	if err := put("other/retry.csv"); err == nil || errors.As(err, &limited) || calls.Load() != config.DefaultDeciderMaxCallsPerMinute+1 {
		t.Errorf("limit did not reset after one minute: %v after %d calls", err, calls.Load())
	}
}

// Both the agent and the owner can authorize individual commands.
func TestPolicyDecidesEachCommand(t *testing.T) {
	const text = "Report the uptime of staging, read-only commands only"
	var written atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		written.Add(1)
		policy := "# @quote user: " + text + "\nallow() :- request(\"ssh.exec\", \"staging\", \"readonly\", \"uptime\").\n" +
			"allow() :- request(\"ssh.exec\", \"staging\", \"readonly\", \"free -m\")."
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []any{
			map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": policy}}}}})
	}))
	defer srv.Close()
	cfg := intentTestConfig(t, srv.URL+"/v1/decisions")
	cfg.Boxes = map[string]sshpolicy.BoxConfig{"staging": {Host: "staging.example", HostKey: "k", Accounts: accountsForTest("readonly")}}
	testPolicy(cfg, `auto() :- request("ssh.exec","staging"). approval() :- request("ssh.exec","staging").`)
	m, _, id := newIntentTestManager(t, cfg, srv.Client(), nil)
	created, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: text})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, created.RequestID, "alice")
	pair := concPair(t, "ssh:staging:readonly:exec", "staging")
	run := func(command string) error {
		_, err := m.Authorize(WithCommand(t.Context(), command), id, pair)
		return err
	}
	for _, tc := range []struct {
		command string
		allowed bool
	}{{"uptime", true}, {"rm -rf /srv", false}, {"uptime; rm -rf /srv", false}, {"free -m", true}, {"uptime", true}, {"", false}} {
		want := tc.allowed
		if err := run(tc.command); (err == nil) != want {
			t.Errorf("%q: %v, want allowed %v", tc.command, err, want)
		}
	}
	askPolicy(t, m, id, CreateIntentInput{Policy: `allow() :- request("ssh.exec","staging","readonly","systemctl status").`})
	if err := run("systemctl status"); err != nil {
		t.Errorf("owner-approved command: %v", err)
	}
	if err := run("rm -rf /srv"); err == nil {
		t.Error("grant covered a different command")
	}
}

func accountsForTest(names ...string) map[string]sshpolicy.BoxAccountConfig {
	out := map[string]sshpolicy.BoxAccountConfig{}
	for _, name := range names {
		out[name] = sshpolicy.BoxAccountConfig{}
	}
	return out
}
