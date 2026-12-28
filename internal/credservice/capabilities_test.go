package credservice

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

const (
	alphaToken = "gwc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ"
	sigmaToken = "gwc_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBQ"
	otherToken = "gwc_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCQ"
)

func multiClientCapConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := enrolled.Config(t, testConfig(), time.Now())
	cfg.Clients = map[string]config.ClientConfig{
		"alpha": {TokenHash: config.HashClientToken(alphaToken)},
		"sigma": {TokenHash: config.HashClientToken(sigmaToken)},
		"other": {TokenHash: config.HashClientToken(otherToken)},
	}
	return cfg
}
func enrollClientIdentity(t *testing.T, mgr *Manager, token string) (*http.Request, Identity) {
	t.Helper()
	time.Sleep(time.Nanosecond)
	req, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, token)
	return req, admitTestPeer(t, mgr, req)
}

func TestCapabilitiesAndCatalogPerClient(t *testing.T) {
	cfg := multiClientCapConfig(t)
	programs := map[string]string{
		"alpha": `allow() :- request("baxter.catalog"). allow() :- request("gh.read","example/test-repo").`,
		"sigma": `approval() :- request("gh.read").`,
		"other": "",
	}
	for name, client := range cfg.Clients {
		client.Policy = programs[name]
		cfg.Clients[name] = client
	}
	m, err := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for _, token := range []string{alphaToken, sigmaToken, otherToken} {
		peer, id := enrollClientIdentity(t, m, token)
		caps, err := m.Capabilities(t.Context(), id)
		if err != nil || caps.Policy != programs[id.Client()] {
			t.Fatalf("policy for %q: %+v %v", id.Client(), caps, err)
		}
		catalog := id.Client() == "alpha"
		if (len(caps.Secrets) > 0) != catalog || (len(caps.Boxes) > 0) != catalog {
			t.Errorf("catalog visibility for %s", id.Client())
		}
		wire := control(m, t.Context(), peer, http.MethodGet, routeCapabilities, "").Body.String()
		if strings.Contains(wire, "sk-test") || !catalog && (strings.Contains(wire, "openai") || strings.Contains(wire, "box1")) {
			t.Errorf("catalog leaked to %s", id.Client())
		}
		if _, err := m.Authorize(t.Context(), id, timingPair(t)); (err == nil) != catalog {
			t.Errorf("%s read: %v", id.Client(), err)
		}
		r, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Policy: readPolicy})
		if (err == nil) != (id.Client() == "sigma") {
			t.Errorf("%s review: %v", id.Client(), err)
		}
		if r != nil {
			approveRequest(t, m, r.RequestID)
			if _, err := m.Authorize(t.Context(), id, timingPair(t)); err != nil {
				t.Fatal(err)
			}
			if _, err := m.Authorize(t.Context(), id, concPair(t, "github:contents:read", "example/other")); err == nil {
				t.Error("wrong repository")
			}
		}
	}
}
