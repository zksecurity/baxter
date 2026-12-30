package credservice

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/mcpproxy"
	"github.com/zksecurity/baxter/internal/mcpproxy/mcppolicy"
	"github.com/zksecurity/baxter/internal/mcpproxy/mcpwire"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/mcpserver"
)

func mcpServers(t *testing.T, s *mcpserver.Server) map[string]mcppolicy.ServerConfig {
	t.Helper()
	servers := map[string]mcppolicy.ServerConfig{"tracker": {URL: s.URL, CA: s.CA, Token: secret.New(mcpserver.Token), Tools: []string{"search_issues", "create_issue"}}}
	if err := mcppolicy.Validate(servers); err != nil {
		t.Fatal(err)
	}
	return servers
}

func mcpHandler(t *testing.T, m *Manager) http.Handler {
	t.Helper()
	client := mcpproxy.New(func(ca string) (*http.Transport, error) {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM([]byte(ca))
		return &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, nil
	})
	t.Cleanup(client.CloseIdleConnections)
	return m.AgentHandler(m.MCPOperations(client))
}

// post sends a request as the enrolled agent of peer.
func post(h http.Handler, peer *http.Request, route, body string) (int, string) {
	r := httptest.NewRequest(http.MethodPost, enrolled.Origin+route, strings.NewReader(body))
	r.TLS = peer.TLS
	out := httptest.NewRecorder()
	h.ServeHTTP(out, r)
	return out.Code, out.Body.String()
}

const searchCall = `{"server":"tracker","tool":"search_issues","arguments":{"query":"x"}}`

func TestMCPPolicyDecidesEachCall(t *testing.T) {
	s := mcpserver.New(t)
	cfg := concConfig(t)
	cfg.MCP = mcpServers(t, s)
	testPolicy(cfg, `allow() :- request("mcp.list", "tracker").
allow() :- request("mcp.call", "tracker", "create_issue"), mcp_string("/project", "web").
allow() :- request("mcp.call", "tracker", "delete_project").
allow() :- request("mcp.call", "unknown").
approval() :- request("mcp.call", "tracker").`)
	m := newConcManager(t, cfg)
	h := mcpHandler(t, m)
	peer, id := enrollTestPeer(t, m)

	for _, tc := range []struct {
		route, body string
		status      int
		want        string
	}{
		{mcpwire.RouteCall, searchCall, 403, "access denied for mcp:call tracker/search_issues"},
		{mcpwire.RouteCall, `{"server":"tracker","tool":"create_issue","arguments":{"project":"ops"}}`, 403, "permission_denied"},
		{mcpwire.RouteCall, `{"server":"tracker","tool":"create_issue"}`, 403, "permission_denied"},
		{mcpwire.RouteList, `{"server":"other"}`, 403, "permission_denied"},
		{mcpwire.RouteCall, `{"server":"other","tool":"a"}`, 403, "permission_denied"},
		// The policy allows these, and the configuration does not.
		{mcpwire.RouteCall, `{"server":"tracker","tool":"delete_project"}`, 400, "has not configured"},
		{mcpwire.RouteCall, `{"server":"unknown","tool":"a"}`, 400, "has not configured"},
		// Malformed requests, and everything that would choose more than a tool.
		{mcpwire.RouteCall, `{"server":"tracker","tool":"create_issue","arguments":{"project":"web","project":"ops"}}`, 400, "invalid_json"},
		{mcpwire.RouteCall, `{"server":"tracker","tool":"create_issue","arguments":{"project":"web","Project":"ops"}}`, 400, "differ in case"},
		{mcpwire.RouteCall, `{"server":"tracker","tool":"create_issue","arguments":[]}`, 400, "invalid_tool_call"},
		{mcpwire.RouteCall, `{"server":"tracker","tool":"../x"}`, 400, "invalid_tool_call"},
		{mcpwire.RouteCall, `{"server":"https://evil.example/mcp","tool":"a"}`, 400, "invalid_tool_call"},
		{mcpwire.RouteCall, `{"server":"tracker","tool":"create_issue","url":"https://evil.example/mcp"}`, 400, "invalid_json"},
		{mcpwire.RouteCall, `{"server":"tracker","tool":"create_issue","headers":{"Authorization":"x"}}`, 400, "invalid_json"},
		{mcpwire.RouteCall, `{"server":"tracker","tool":"create_issue","_meta":{}}`, 400, "invalid_json"},
		{mcpwire.RouteCall, `{"server":"tracker","tool":"create_issue","session":"x"}`, 400, "invalid_json"},
		{mcpwire.RouteCall, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`, 400, "invalid_json"},
		{mcpwire.RouteCall + "?server=x", searchCall, 400, "invalid_query"},
		{"/gw/v1/mcp/other", searchCall, 404, "not_found"},
	} {
		status, body := post(h, peer, tc.route, tc.body)
		if status != tc.status || !strings.Contains(body, tc.want) {
			t.Errorf("%s: %d %s", tc.body, status, body)
		}
	}
	if n := len(s.Calls("")); n != 0 {
		t.Fatalf("%d requests reached the server", n)
	}

	if status, body := post(h, peer, mcpwire.RouteList, `{"server":"tracker"}`); status != 200 || strings.Contains(body, "delete_project") || !strings.Contains(body, "search_issues") {
		t.Errorf("list: %d %s", status, body)
	}
	if status, body := post(h, peer, mcpwire.RouteCall, `{"server":"tracker","tool":"create_issue","arguments":{"title":"t","project":"web"}}`); status != 200 || strings.Contains(body, "_meta") || strings.Contains(body, "private") {
		t.Errorf("call: %d %s", status, body)
	}
	// What the policy saw is what the server gets.
	if calls := s.Calls("tools/call"); len(calls) != 1 || !strings.Contains(calls[0].Body, `"arguments":{"project":"web","title":"t"}`) {
		t.Errorf("%+v", calls)
	}

	// An approval is for the calls that it names, of this agent.
	other, _ := enrollTestPeer(t, m)
	approveRules(t, m, id, `allow() :- request("mcp.call", "tracker", "search_issues"), mcp_int("/limit", N), N <= 10.`)
	for body, want := range map[string]int{
		`{"server":"tracker","tool":"search_issues","arguments":{"query":"x","limit":10}}`:   200,
		`{"server":"tracker","tool":"search_issues","arguments":{"query":"x","limit":10.0}}`: 200,
		`{"server":"tracker","tool":"search_issues","arguments":{"query":"x","limit":11}}`:   403,
		`{"server":"tracker","tool":"search_issues","arguments":{"query":"x","limit":"1"}}`:  403,
		searchCall: 403,
	} {
		if status, got := post(h, peer, mcpwire.RouteCall, body); status != want {
			t.Errorf("%s: %d %s", body, status, got)
		}
		if status, _ := post(h, other, mcpwire.RouteCall, body); status != 403 {
			t.Errorf("another agent: %s: %d", body, status)
		}
	}
}

func TestMCPDefaultDeny(t *testing.T) {
	s := mcpserver.New(t)
	for _, policy := range []string{"", `allow() :- request("gh.read").`, `allow(). deny() :- request("mcp.call"). deny() :- request("mcp.list").`} {
		cfg := concConfig(t)
		cfg.MCP = mcpServers(t, s)
		testPolicy(cfg, policy)
		m := newConcManager(t, cfg)
		h := mcpHandler(t, m)
		peer, id := enrollTestPeer(t, m)
		for route, body := range map[string]string{mcpwire.RouteList: `{"server":"tracker"}`, mcpwire.RouteCall: searchCall} {
			if status, got := post(h, peer, route, body); status != 403 || strings.Contains(got, s.URL) {
				t.Errorf("%q: %d %s", policy, status, got)
			}
			// Without a client certificate there is no agent.
			if status, _ := post(h, httptest.NewRequest("POST", "/", nil), route, body); status != 401 {
				t.Errorf("without a certificate: %d", status)
			}
		}
		// The names are part of the catalog, which needs its own rule.
		caps, err := m.Capabilities(t.Context(), id)
		if err != nil || (len(caps.MCPServers) > 0) != strings.HasPrefix(policy, "allow().") {
			t.Errorf("%q: %+v %v", policy, caps.MCPServers, err)
		}
		if raw, _ := json.Marshal(caps); strings.Contains(string(raw), s.URL) || strings.Contains(string(raw), mcpserver.Token) {
			t.Error("the capabilities have the URL or the credential")
		}
	}
	if n := len(s.Calls("")); n != 0 {
		t.Errorf("%d requests reached the server", n)
	}
}

// The policy agent sees the arguments, and its answer holds for this call only.
func TestMCPAuto(t *testing.T) {
	s := mcpserver.New(t)
	const words = "search the tracker for relay bugs"
	srv, state := newFakeDeciderServer(t, func(_ *http.Request, body []byte) (int, string) {
		if strings.Contains(string(body), mcpserver.Token) || strings.Contains(string(body), s.URL) {
			t.Error("the model got the credential or the URL")
		}
		if !strings.Contains(string(body), `mcp_string(\\\"/query\\\", \\\"relay\\\")`) && !strings.Contains(string(body), `mcp_string(\"/query\", \"relay\")`) {
			return 200, policyResponse("", "refuse")
		}
		return 200, policyResponse(words, `allow() :- request("mcp.call","tracker","search_issues"), mcp_string("/query","relay").`)
	})
	cfg := intentTestConfig(t, srv.URL)
	cfg.MCP = mcpServers(t, s)
	testPolicy(cfg, `auto() :- request("mcp.call","tracker","search_issues").`)
	m, log, id := newIntentTestManager(t, cfg, srv.Client(), nil)
	h := mcpHandler(t, m)
	peer, id2 := enrollTestPeer(t, m)
	_ = id
	if status, body := post(h, peer, mcpwire.RouteCall, searchCall); status != 403 || state.callCount() != 0 {
		t.Fatalf("without a message: %d %s", status, body)
	}
	created, err := m.CreateIntent(t.Context(), id2, CreateIntentInput{Text: "Please " + words})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, created.RequestID, "alice")
	relay := strings.Replace(searchCall, `"x"`, `"relay"`, 1)
	if status, body := post(h, peer, mcpwire.RouteCall, relay); status != 200 {
		t.Fatalf("%d %s", status, body)
	}
	if status, _ := post(h, peer, mcpwire.RouteCall, searchCall); status != 403 {
		t.Errorf("a grant for one call covered another: %d", status)
	}
	if n := len(s.Calls("tools/call")); n != 1 {
		t.Errorf("%d calls", n)
	}
	if text := log.String(); strings.Contains(text, mcpserver.Token) || strings.Contains(text, s.URL) || !strings.Contains(text, `"mcp_request"`) {
		t.Error("the log has the credential or the URL, or lacks the call")
	}
}

func TestMCPRevokeInFlight(t *testing.T) {
	s := mcpserver.New(t)
	started, stopped := make(chan struct{}), make(chan struct{})
	s.Handle = func(w http.ResponseWriter, r *http.Request, c mcpserver.Call, _ json.RawMessage) bool {
		if c.Method != "tools/call" {
			return false
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, ": wait\n\n")
		_ = http.NewResponseController(w).Flush()
		close(started)
		<-r.Context().Done()
		close(stopped)
		return true
	}
	cfg := concConfig(t)
	cfg.MCP = mcpServers(t, s)
	testPolicy(cfg, `approval() :- request("mcp.call","tracker").`)
	m := newConcManager(t, cfg)
	h := mcpHandler(t, m)
	peer, id := enrollTestPeer(t, m)
	pending := propose(t, m, id, `allow() :- request("mcp.call","tracker","search_issues").`)
	view, err := m.ApprovePageView(t.Context(), pending.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	grant := approveRequest(t, m, pending.RequestID)
	type answer struct {
		status int
		body   string
	}
	done := make(chan answer, 1)
	go func() {
		status, body := post(h, peer, mcpwire.RouteCall, searchCall)
		done <- answer{status, body}
	}()
	<-started
	if err := m.RevokeIntent(t.Context(), view.SessionID, grant.IntentID, concApprover, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("the request to the server is still running")
	}
	if got := <-done; got.status != 403 || !strings.Contains(got.body, "may have run") || strings.Contains(got.body, "content") {
		t.Errorf("%+v", got)
	}
	if status, _ := post(h, peer, mcpwire.RouteCall, searchCall); status != 403 || len(s.Calls("tools/call")) != 1 {
		t.Errorf("after the end: %d", status)
	}
}

func TestMCPReload(t *testing.T) {
	first, second := mcpserver.New(t), mcpserver.New(t)
	second.Token = "rotated-token-0123456789"
	for name, tc := range map[string]struct {
		change func(*mcppolicy.ServerConfig)
		client int // status with the policy of the client
		asked  int // status with an earlier approval
	}{
		"description": {func(c *mcppolicy.ServerConfig) { c.Description = "new" }, 200, 200},
		"other_token": {func(c *mcppolicy.ServerConfig) { c.Token = secret.New("revoked-token-0123") }, 502, 502},
		"other_url": {func(c *mcppolicy.ServerConfig) {
			c.URL, c.CA, c.Token = second.URL, second.CA, secret.New(second.Token)
		}, 200, 403},
		"other_tools": {func(c *mcppolicy.ServerConfig) { c.Tools = []string{"search_issues"} }, 200, 403},
		"no_tool":     {func(c *mcppolicy.ServerConfig) { c.Tools = []string{"create_issue"} }, 400, 403},
	} {
		for kind, policy := range map[string]string{"client": `allow() :- request("mcp.call","tracker").`, "asked": `approval() :- request("mcp.call","tracker").`} {
			t.Run(name+"_"+kind, func(t *testing.T) {
				cfg := testConfig()
				cfg.MCP = mcpServers(t, first)
				testPolicy(cfg, policy)
				m, core := reloadTestCore(t, cfg)
				h := mcpHandler(t, m)
				peer, id := enrollTestPeer(t, m)
				want := tc.client
				if kind == "asked" {
					want = tc.asked
					approveRules(t, m, id, `allow() :- request("mcp.call","tracker").`)
				}
				if status, body := post(h, peer, mcpwire.RouteCall, searchCall); status != 200 {
					t.Fatalf("%d %s", status, body)
				}
				next := *cfg
				next.MCP = maps.Clone(cfg.MCP)
				server := next.MCP["tracker"]
				tc.change(&server)
				next.MCP["tracker"] = server
				if err := m.applyConfig(core, &next, nil); err != nil {
					t.Fatal(err)
				}
				if status, body := post(h, peer, mcpwire.RouteCall, searchCall); status != want {
					t.Errorf("%d %s, want %d", status, body, want)
				}
			})
		}
	}
	for _, s := range []*mcpserver.Server{second} {
		for _, call := range s.Calls("") {
			if strings.Contains(fmt.Sprint(call.Header), mcpserver.Token) {
				t.Error("the new server got the old token")
			}
		}
	}
}

func TestMCPTooManyAtOnce(t *testing.T) {
	s := mcpserver.New(t)
	started, finish := make(chan struct{}, 20), make(chan struct{})
	s.Handle = func(_ http.ResponseWriter, _ *http.Request, c mcpserver.Call, _ json.RawMessage) bool {
		if c.Method == "tools/call" {
			started <- struct{}{}
			<-finish
		}
		return false
	}
	cfg := concConfig(t)
	cfg.MCP = mcpServers(t, s)
	testPolicy(cfg, `allow() :- request("mcp.call","tracker").`)
	m := newConcManager(t, cfg)
	h := mcpHandler(t, m)
	peer, _ := enrollTestPeer(t, m)
	done := make(chan int, maxAgentMCPUses)
	for range maxAgentMCPUses {
		go func() { status, _ := post(h, peer, mcpwire.RouteCall, searchCall); done <- status }()
	}
	for range maxAgentMCPUses {
		<-started
	}
	if status, body := post(h, peer, mcpwire.RouteCall, searchCall); status != 429 {
		t.Errorf("%d %s", status, body)
	}
	close(finish)
	for range maxAgentMCPUses {
		if status := <-done; status != 200 {
			t.Errorf("%d", status)
		}
	}
	if status, _ := post(h, peer, mcpwire.RouteCall, searchCall); status != 200 {
		t.Errorf("after the others: %d", status)
	}
}

// No grant for a call can be one for all calls, whatever gave it.
func TestMCPCallIsNeverForAll(t *testing.T) {
	op := operationFrom(WithMCPCall(context.Background(), "{}"))
	if op.call == callOfAll {
		t.Fatal("a call without arguments looks like a grant for every call")
	}
	g := &grantState{autoIntentID: "x", operation: op, pairs: []grants.Pair{{Permission: mcppolicy.PermCall}}}
	for _, arguments := range []string{`{"a":1}`, ""} {
		if g.allowsCall(operationFrom(WithMCPCall(context.Background(), arguments))) {
			t.Errorf("a grant for {} covers %q", arguments)
		}
	}
}
