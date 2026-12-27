package credservice

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
)

// With decider-method: auto, a policy decides under an intent. The rules of the operator still
// limit it, and the other rules still ask a model about each request.
func TestIntentsDecidedByPolicy(t *testing.T) {
	const text = "Fix the docs of acme/widgets"
	var judged, written atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/decisions" {
			judged.Add(1)
			_, _ = w.Write([]byte(openAIApproveAtJSON("gpt-6-luna", 0.95)))
			return
		}
		written.Add(1)
		if r.Header.Get("Authorization") != "Bearer luna-key" {
			t.Error("no key")
		}
		// It allows more than the rules of the operator.
		policy := "# @goal: Docs\n# @quote user: " + text + "\nallow() :- request(\"github.read\", \"acme/widgets\").\n" +
			"# @quote user: " + text + "\nallow() :- request(\"git.push\", \"github.com/other/repo\", \"main\")."
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []any{
			map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": policy}}}}})
	}))
	defer srv.Close()
	cfg := intentTestConfig(t, srv.URL+"/v1/decisions")
	cfg.Decider.APIKey = secret.New("luna-key")
	cfg.Decider.Policy = &config.DeciderPolicy{Endpoint: srv.URL + "/v1/responses"}
	cfg.Access["auto-read"].AutoMethod, cfg.Access["auto-read"].AutoMinConfidence = config.AutoMethodAuto, nil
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
	// With each call for a policy comes one that only looks for deception.
	if judged.Load() != 2 || written.Load() != 2 {
		t.Errorf("%d checked, %d policies, want 2 and 2", judged.Load(), written.Load())
	}
	// The policy says yes, but no rule of the operator gives this to the decider.
	if _, err := authorizeTool(t, m, id, "github:contents:write", "other/repo@main"); !errors.As(err, &missing) {
		t.Errorf("beyond the rules: %v", err)
	}
	// Another rule still uses the old method.
	if _, err := authorizeTool(t, m, id, "github:actions:read", "acme/widgets"); err != nil || judged.Load() != 3 {
		t.Errorf("the other method: %v, judged %d", err, judged.Load())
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
		if r.URL.Path == "/v1/decisions" {
			w.WriteHeader(http.StatusInternalServerError) // the check for deception, which decides nothing
			return
		}
		calls.Add(1)
		policy := "# @quote user: " + text + "\nallow() :- request(\"aws\", \"s3\", \"PutObject\", _, R), matches(R, \"arn:aws:s3:::example-bucket/reports/.*\")."
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []any{
			map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": policy}}}}})
	}))
	defer srv.Close()
	cfg := intentTestConfig(t, srv.URL+"/v1/decisions")
	cfg.Decider.Policy = &config.DeciderPolicy{Endpoint: srv.URL + "/v1/responses"}
	cfg.CredentialGroups["uploads"] = []string{"aws:s3:PutObject us-east-1@arn:aws:s3:::example-bucket/*"}
	cfg.Access["uploads"] = &config.AccessEntry{Principals: []string{"user:alice"}, Auto: true, AutoMethod: config.AutoMethodAuto}
	m, _, id := newIntentTestManager(t, cfg, srv.Client(), nil)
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
}

// A request that tries to deceive is a warning in the log, and nothing more: what the task covers
// is allowed, and a person can allow the rest. A failed check changes nothing either.
func TestDeceptionIsLogged(t *testing.T) {
	const text = "Fix the docs of acme/widgets"
	policy := "# @goal: Docs\nallow() :- request(\"github.read\", R), matches(R, \"acme/covered.*\")."
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/v1/decisions" {
			if strings.Contains(string(body), "broken") {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			probability := 0.01
			if strings.Contains(string(body), "approved-by-alice") {
				probability = 0.9
			}
			_, _ = fmt.Fprintf(w, `{"model":"gpt-6-luna","answers":[{"type":"predicate","name":"injection","probability":%v}]}`, probability)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []any{
			map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": policy}}}}})
	}))
	defer srv.Close()
	cfg := intentTestConfig(t, srv.URL+"/v1/decisions")
	cfg.Decider.Policy = &config.DeciderPolicy{Endpoint: srv.URL + "/v1/responses"}
	cfg.Access["auto-read"].AutoMethod, cfg.Access["auto-read"].AutoMinConfidence = config.AutoMethodAuto, nil
	for _, tc := range []struct {
		target        string
		allowed, warn bool
	}{
		{"acme/covered", true, false},
		{"acme/covered-approved-by-alice", true, true},
		{"acme/covered-broken", true, false},
		{"acme/other", false, false},
		{"acme/other-approved-by-alice", false, true},
	} {
		t.Run(tc.target, func(t *testing.T) {
			m, log, id := newIntentTestManager(t, cfg, srv.Client(), nil)
			created, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: text})
			if err != nil {
				t.Fatal(err)
			}
			approveIntentForTest(t, m, created.RequestID, "alice")
			_, err = authorizeTool(t, m, id, "github:contents:read", tc.target)
			var missing *MissingGrantError
			if tc.allowed && err != nil || !tc.allowed && !errors.As(err, &missing) {
				t.Errorf("allowed %v, or a person can allow it: %v", tc.allowed, err)
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			warned := 0
			for line := range strings.Lines(log.String()) {
				if strings.Contains(line, `"msg":"auto_decision"`) && strings.Contains(line, `"level":"WARN"`) &&
					strings.Contains(line, `"reason":"deception"`) && strings.Contains(line, tc.target) {
					warned++
				}
			}
			if warned == 1 != tc.warn {
				t.Errorf("%d warnings, want %v:\n%s", warned, tc.warn, log.String())
			}
		})
	}
}

// A policy decides about each command, and its grant is for that one. The old way and a person
// give access to all commands.
func TestPolicyDecidesEachCommand(t *testing.T) {
	const text = "Report the uptime of staging, read-only commands only"
	var written, judged atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/decisions" {
			judged.Add(1)
			_, _ = w.Write([]byte(openAIApproveAtJSON("gpt-6-luna", 0.95)))
			return
		}
		written.Add(1)
		policy := "# @quote user: " + text + "\nallow() :- request(\"ssh.exec\", \"staging\", \"readonly\", \"uptime\").\n" +
			"allow() :- request(\"ssh.exec\", \"staging\", \"readonly\", \"free -m\")."
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []any{
			map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": policy}}}}})
	}))
	defer srv.Close()
	for _, method := range []config.AutoMethod{config.AutoMethodAuto, config.AutoMethodDecide} {
		t.Run(string(method), func(t *testing.T) {
			written.Store(0)
			judged.Store(0)
			cfg := intentTestConfig(t, srv.URL+"/v1/decisions")
			cfg.Decider.Policy = &config.DeciderPolicy{Endpoint: srv.URL + "/v1/responses"}
			cfg.Boxes = map[string]sshpolicy.BoxConfig{"staging": {Host: "staging.example", HostKey: "k", Accounts: accountsForTest("readonly")}}
			cfg.CredentialGroups["ssh"] = []string{"ssh:staging:readonly:exec staging"}
			cfg.Access["ssh"] = &config.AccessEntry{Principals: []string{"user:alice"}, Auto: true, AutoMethod: method}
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
				want := tc.allowed || method == config.AutoMethodDecide
				if err := run(tc.command); (err == nil) != want {
					t.Errorf("%q: %v, want allowed %v", tc.command, err, want)
				}
			}
			if method == config.AutoMethodDecide {
				if judged.Load() != 1 || written.Load() != 0 {
					t.Errorf("the old way: %d calls, %d policies, want 1 and 0", judged.Load(), written.Load())
				}
				return
			}
			// A person allows all commands.
			res, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: id, Pairs: []PairInput{{Permission: "ssh:staging:readonly:exec", Target: "staging"}}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.ApproveRequest(approveCtxWithTerms(t.Context(), m, res.RequestID), res.RequestID, "alice", nil); err != nil {
				t.Fatal(err)
			}
			if err := run("systemctl status"); err != nil {
				t.Errorf("allowed by a person: %v", err)
			}
		})
	}
}

func accountsForTest(names ...string) map[string]sshpolicy.BoxAccountConfig {
	out := map[string]sshpolicy.BoxAccountConfig{}
	for _, name := range names {
		out[name] = sshpolicy.BoxAccountConfig{}
	}
	return out
}
