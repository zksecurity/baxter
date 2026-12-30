//go:build e2e

package e2e_test

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/agenthttp"
	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/gwclient"
	"github.com/zksecurity/baxter/internal/testfixture/agekey"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/quictest"
	"github.com/zksecurity/baxter/internal/testfixture/slacktest"
	"github.com/zksecurity/baxter/internal/tlsutil"
)

// The operator can bind a thread after enrollment. Exercise both Slack
// features through the same gateway with a real config reload and agent TLS.
func TestIntegrationSlack(t *testing.T) {
	const instruction = "List my stored references."
	const botText = "BOT_ONLY_TEXT"
	root := slacktest.Bot(slacktest.Root, botText)
	slack := slacktest.New(t, root)
	posted := make(chan string, 1)
	slack.Answer = func(_ http.ResponseWriter, method string, form url.Values) bool {
		if method == "chat.postMessage" {
			posted <- form.Get("text")
		}
		return false
	}
	var calls atomic.Int32
	model := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Contains(body, []byte(instruction)) || bytes.Contains(body, []byte(botText)) ||
			bytes.Contains(body, []byte(slacktest.Token.Reveal())) {
			t.Error("unexpected Slack policy input")
			http.Error(w, "bad input", http.StatusBadRequest)
			return
		}
		writePolicyResponse(t, w, r, "# @quote user: "+instruction+"\n"+`allow() :- request("secret.list").`)
	}))
	t.Cleanup(model.Close)

	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	plain := f.yaml(integrationIssuer(t, pki), "gateway-enrollment", "groups", "approver",
		`auto() :- request("secret.list").
approval() :- request("secret.raw","raw-fixture").`, enrolled.Namespace(t, time.Now()), enrolled.Token, "")
	plain += fmt.Sprintf(`
notifications:
  slack: {token: %q, workspace: %q, channel: %q}
policy-agent:
  endpoint: %q
  api-key: fixture-model-key
  slack:
    token: %q
    workspace: %q
    owner: %q
`, slacktest.Token.Reveal(), slacktest.Workspace, slacktest.Channel, model.URL+"/v1/responses",
		slacktest.Token.Reveal(), slacktest.Workspace, slacktest.Owner)
	key := agekey.NewX25519(t)
	recipients := []string{key.Recipient().String()}
	encrypted := func(yaml string) []byte {
		t.Helper()
		return encryptSOPSConfig(t, []byte(yaml), recipients, nil)
	}
	log := auditlog.New(io.Discard, 100)
	service, err := credservice.NewManager(encrypted(plain), config.LoadOptions{
		Policy:        config.LoadPolicy{AllowedKeyTypes: []string{"age"}, AllowedRecipients: recipients},
		AgeIdentities: []string{key.String()},
	}, log, credservice.WithSlackHTTPClient(slack.Client()), credservice.WithDeciderHTTPClient(model.Client()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
	handler := agenthttp.New(service, log)
	t.Cleanup(handler.CloseIdleConnections)
	serverTLS, err := tlsutil.AgentServerConfig(pki.leafCert, service.AgentTLSOptions())
	if err != nil {
		t.Fatal(err)
	}
	quictest.Serve(t, f.listeners.agent, serverTLS, handler, nil)
	issued, cert := f.enroll(t, f.agent(t, nil), enrolled.Token)
	agent := f.agent(t, cert)
	list := func(want int) {
		t.Helper()
		resp, err := agent.Get(f.agentOrigin + gwclient.RouteTokenize)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("list: got %d, want %d", resp.StatusCode, want)
		}
	}
	list(http.StatusForbidden)
	if slack.Count("conversations.replies") != 0 {
		t.Fatal("looked up a thread before the operator bound it")
	}
	bound := plain + fmt.Sprintf("    threads:\n      - {agent: %q, channel: %q, thread: %q}\n",
		issued.Name, slacktest.Channel, slacktest.Root)
	if err := service.Reload(encrypted(bound)); err != nil {
		t.Fatal(err)
	}
	list(http.StatusForbidden)
	if calls.Load() != 0 || slack.Count("conversations.replies") == 0 {
		t.Fatal("a bot started a decision or the bound thread was not read")
	}
	slack.Set(root, slacktest.Typed(slacktest.Owner, "1767225601.000100", instruction))
	list(http.StatusOK)
	slack.Set(root)
	list(http.StatusForbidden)
	if calls.Load() != 1 {
		t.Fatalf("got %d model calls, want one", calls.Load())
	}

	var pending struct {
		RequestID string `json:"request_id"`
	}
	f.expect(t, agent, "/gw/v1/intents", "", map[string]string{"policy": rawPolicy}, http.StatusOK, &pending)
	select {
	case text := <-posted:
		link := f.uiOrigin + "/approve/" + pending.RequestID
		if pending.RequestID == "" || !strings.Contains(text, "<"+link+"|") || !strings.Contains(text, issued.Name) ||
			strings.Contains(text, "raw-fixture") {
			t.Fatal("alert did not identify the right review or included the proposed policy")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("missing review alert")
	}
	// Posting doesn't approve the request. The owner can still review it.
	if _, err := service.ApprovePageView(t.Context(), pending.RequestID); err != nil {
		t.Fatal(err)
	}
}
