//go:build e2e

package e2e_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/secret"
)

// Under an intent, a policy decides about each request to an API by its method and path. A bearer
// is there before anything is decided, and gives nothing itself.
func TestIntegrationPolicyDecidesRequests(t *testing.T) {
	const text = "Look at the fixture servers and the zone example.com, change nothing. Call /echo of the fixture API."
	policy := "# @quote user: " + text + "\n" + strings.Join([]string{
		`allow() :- request("hcloud", "fixture", "GET", "/v1/servers").`,
		`allow() :- request("cloudflare", "example.com", "GET").`,
		`allow() :- request("secret.use", "fixture", _, "GET", "/echo").`,
		`allow() :- request("secret.use", "fixture", _, "POST", "/upload").`,
	}, "\n")
	var policies atomic.Int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/responses" {
			_, _ = io.WriteString(w, `{"model":"gpt-6-luna","answers":[{"type":"predicate","name":"injection","probability":0.01}]}`)
			return
		}
		policies.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []any{
			map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": policy}}}}})
	}))
	defer model.Close()
	f := newBearerFixtureWithOptions(t, time.Hour, func(cfg *config.Config) {
		cfg.Decider = &config.DeciderConfig{APIKey: secret.New("k"), FastCheck: &config.DeciderFastCheck{Endpoint: model.URL + "/v1/decisions"},
			Policy: &config.DeciderPolicy{Endpoint: model.URL + "/v1/responses"}}
		for _, group := range []string{"forwarding", "cloudflare", "hetzner"} {
			cfg.Access[group].Auto, cfg.Access[group].AutoMethod = true, config.AutoMethodAuto
		}
	}, []credservice.ManagerOption{credservice.WithDeciderHTTPClient(model.Client())})
	var intent struct {
		RequestID string `json:"request_id"`
	}
	f.gateway.expect(t, f.owner, "/gw/v1/intents", "", map[string]any{"text": text}, http.StatusOK, &intent)
	f.approve(t, intent.RequestID)

	records := forwardRoute(f.cf.Server.URL) + "/client/v4/zones/" + f.cf.ZoneID("example.com") + "/dns_records"
	api, forwarded := forwardRoute(f.upstream.URL), "token/fixture@"+f.upstream.URL
	hcloud := f.issue(t, "hetzner/fixture", "")
	cf := f.issue(t, "cloudflare/dns@example.com", "")
	token := f.issue(t, forwarded, "")
	if policies.Load() != 0 {
		t.Errorf("%d policies before any request", policies.Load())
	}

	f.request(t, f.owner, "GET", "/hcloud/fixture/v1/servers", hcloud.Token, http.StatusOK)
	calls := f.calls.Load()
	for _, r := range [][3]string{{"GET", "networks"}, {"GET", "zones"}, {"POST", "networks", `{"name":"n","ip_range":"10.0.0.0/16"}`}} {
		if _, body := f.requestBody(t, f.owner, r[0], "/hcloud/fixture/v1/"+r[1], hcloud.Token, strings.NewReader(r[2]), http.StatusForbidden); !strings.Contains(body, "bx add") {
			t.Errorf("%s %s: %s", r[0], r[1], body)
		}
	}
	f.request(t, f.owner, "GET", api+"/echo", token.Token, http.StatusOK)
	for _, r := range [][2]string{{"DELETE", "/echo"}, {"GET", "/stream"}, {"GET", "/%65cho"}, {"GET", "/echo/../stream"}, {"POST", "/echo"}} {
		resp, err := sendRaw(t, f, r[0], api+r[1], token.Token, nil)
		if err == nil && resp.StatusCode < 400 {
			t.Errorf("%s %s: HTTP %d", r[0], r[1], resp.StatusCode)
		}
	}
	// A header must not turn the request into another one.
	if resp, err := sendRaw(t, f, "POST", api+"/upload", token.Token, map[string]string{"X-HTTP-Method-Override": "DELETE"}); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("another method in a header: %v, %v", resp, err)
	}
	if got := f.calls.Load(); got != calls+1 {
		t.Errorf("%d requests reached the APIs, want 1", got-calls)
	}
	f.request(t, f.owner, "GET", records, cf.Token, http.StatusOK)
	seen, minted := len(f.cf.SeenProtectedAuth()), len(f.cf.Snapshot())
	f.request(t, f.owner, "GET", records+"/rec1", cf.Token, http.StatusNotFound) // allowed, and there is none
	for _, method := range []string{"POST", "DELETE", "PUT"} {
		f.request(t, f.owner, method, records, cf.Token, http.StatusForbidden)
	}
	if len(f.cf.SeenProtectedAuth()) > seen+1 || len(f.cf.Snapshot()) != minted {
		t.Error("a refused request reached Cloudflare, or each request has its own Cloudflare token")
	}

	// What a person allows needs no policy.
	before := policies.Load()
	f.grant(t, "token:use", "fixture@"+f.upstream.URL)
	allowed := f.issue(t, forwarded, "")
	if _, body := f.requestBody(t, f.owner, "POST", api+"/upload", allowed.Token, strings.NewReader("x"), http.StatusOK); body != "x" {
		t.Errorf("allowed by a person: %q", body)
	}
	if policies.Load() != before {
		t.Error("asked about what a person allowed")
	}
	// The bearers end with the intent.
	snapshot, err := f.service.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.service.RevokeIntent(t.Context(), snapshot.Sessions[0].ID, snapshot.Sessions[0].Intents[0].ID, "approver", nil); err != nil {
		t.Fatal(err)
	}
	f.request(t, f.owner, "GET", "/hcloud/fixture/v1/servers", hcloud.Token, http.StatusUnauthorized)
	f.request(t, f.owner, "GET", api+"/echo", token.Token, http.StatusUnauthorized)
}

func sendRaw(t *testing.T, f *bearerFixture, method, path, token string, header map[string]string) (*http.Response, error) {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, f.gateway.agentOrigin+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	for name, value := range header {
		r.Header.Set(name, value)
	}
	resp, err := f.owner.Do(r)
	if err == nil {
		_ = resp.Body.Close()
	}
	return resp, err
}

// A policy that a person approved decides about the same requests, without any model.
func TestIntegrationApprovedPolicyForRequests(t *testing.T) {
	f := newConfiguredBearerFixture(t, time.Hour, nil)
	forwarded := "token/fixture@" + f.upstream.URL
	f.gateway.expect(t, f.owner, bearerRoute, "", map[string]string{"audience": "hetzner/fixture"}, http.StatusForbidden, nil)
	var asked struct {
		RequestID string `json:"request_id"`
	}
	f.gateway.expect(t, f.owner, "/gw/v1/intents", "", map[string]any{"policy": strings.Join([]string{
		`allow() :- request("hcloud", "fixture", "GET", "/v1/servers").`,
		`allow() :- request("cloudflare", "example.com", "GET").`,
		`allow() :- request("secret.use", "fixture", _, "GET", "/echo").`,
	}, "\n")}, http.StatusOK, &asked)
	f.approve(t, asked.RequestID)
	hcloud, cf, token := f.issue(t, "hetzner/fixture", ""), f.issue(t, "cloudflare/dns@example.com", ""), f.issue(t, forwarded, "")
	records := forwardRoute(f.cf.Server.URL) + "/client/v4/zones/" + f.cf.ZoneID("example.com") + "/dns_records"
	api := forwardRoute(f.upstream.URL)
	f.request(t, f.owner, "GET", "/hcloud/fixture/v1/servers", hcloud.Token, http.StatusOK)
	f.request(t, f.owner, "GET", "/hcloud/fixture/v1/networks", hcloud.Token, http.StatusForbidden)
	f.request(t, f.owner, "GET", records, cf.Token, http.StatusOK)
	f.request(t, f.owner, "POST", records, cf.Token, http.StatusForbidden)
	f.request(t, f.owner, "GET", api+"/echo", token.Token, http.StatusOK)
	f.request(t, f.owner, "GET", api+"/stream", token.Token, http.StatusForbidden)
}

// The policy of a client gives bearers without any request, and decides about each request. The access
// rules, which would allow all of this, do not count.
func TestIntegrationClientPolicyForRequests(t *testing.T) {
	policy := strings.Join([]string{
		`allow() :- request("hcloud", "fixture", "GET", "/v1/servers").`,
		`allow() :- request("cloudflare", "example.com", "GET").`,
		`allow() :- request("secret.use", "fixture", _, "GET", "/echo").`,
		`approval() :- request("hcloud", "fixture", "GET").`,
	}, "\n")
	f := newConfiguredBearerFixture(t, time.Hour, func(cfg *config.Config) {
		cfg.Owner = "approver"
		for name, client := range cfg.Clients {
			client.Policy = policy
			cfg.Clients[name] = client
		}
	})
	hcloud, cf, token := f.issue(t, "hetzner/fixture", ""), f.issue(t, "cloudflare/dns@example.com", ""), f.issue(t, "token/fixture@"+f.upstream.URL, "")
	records := forwardRoute(f.cf.Server.URL) + "/client/v4/zones/" + f.cf.ZoneID("example.com") + "/dns_records"
	api := forwardRoute(f.upstream.URL)
	f.request(t, f.owner, "GET", "/hcloud/fixture/v1/servers", hcloud.Token, http.StatusOK)
	f.request(t, f.owner, "GET", "/hcloud/fixture/v1/networks", hcloud.Token, http.StatusForbidden)
	f.request(t, f.owner, "GET", records, cf.Token, http.StatusOK)
	f.request(t, f.owner, "POST", records, cf.Token, http.StatusForbidden)
	f.request(t, f.owner, "GET", api+"/echo", token.Token, http.StatusOK)
	f.request(t, f.owner, "GET", api+"/stream", token.Token, http.StatusForbidden)

	var asked struct {
		RequestID string `json:"request_id"`
	}
	f.gateway.expect(t, f.owner, "/gw/v1/intents", "", map[string]any{"policy": `allow() :- request("hcloud", "fixture").`}, http.StatusOK, &asked)
	f.approve(t, asked.RequestID)
	f.request(t, f.owner, "GET", "/hcloud/fixture/v1/networks", hcloud.Token, http.StatusCreated)                                                                    // the answer of the fixture
	f.requestBody(t, f.owner, "POST", "/hcloud/fixture/v1/networks", hcloud.Token, strings.NewReader(`{"name":"n","ip_range":"10.0.0.0/16"}`), http.StatusForbidden) // no one can approve this
}
