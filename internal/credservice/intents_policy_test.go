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

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/secret"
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
		policy := "# @goal: Docs\n# @quote user: " + text + "\nallow() :- request(\"read\", \"acme/widgets\").\n" +
			"# @quote user: " + text + "\nallow() :- request(\"git.push\", \"other/repo\", \"main\")."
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
	if judged.Load() != 0 || written.Load() != 2 {
		t.Errorf("%d judged, %d policies, want 0 and 2", judged.Load(), written.Load())
	}
	// The policy says yes, but no rule of the operator gives this to the decider.
	if _, err := authorizeTool(t, m, id, "github:contents:write", "other/repo@main"); !errors.As(err, &missing) {
		t.Errorf("beyond the rules: %v", err)
	}
	// Another rule still uses the old method.
	if _, err := authorizeTool(t, m, id, "github:actions:read", "acme/widgets"); err != nil || judged.Load() != 1 {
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
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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
