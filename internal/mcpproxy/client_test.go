package mcpproxy

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/mcpproxy/mcppolicy"
	"github.com/zksecurity/baxter/internal/mcpproxy/mcpwire"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/mcpserver"
)

func testTransport(ca string) (*http.Transport, error) {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(ca))
	return &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DisableCompression: true}, nil
}

func config(t *testing.T, s *mcpserver.Server) mcppolicy.ServerConfig {
	t.Helper()
	servers := map[string]mcppolicy.ServerConfig{"tracker": {URL: s.URL, CA: s.CA, Tools: []string{"search_issues", "create_issue"}}}
	if s.Token != "" {
		c := servers["tracker"]
		c.Token = secret.New(mcpserver.Token)
		servers["tracker"] = c
	}
	if err := mcppolicy.Validate(servers); err != nil {
		t.Fatal(err)
	}
	return servers["tracker"]
}

func testClient(t *testing.T) *Client {
	c := New(testTransport)
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func text(r *mcpwire.Result) string {
	if r == nil || len(r.Content) == 0 {
		return ""
	}
	var block struct{ Text string }
	_ = json.Unmarshal(r.Content[0], &block)
	return block.Text
}

func TestVersions(t *testing.T) {
	for _, tc := range []struct {
		name     string
		set      func(*mcpserver.Server)
		methods  string // of a list and two calls
		sessions int
	}{
		{"modern", func(*mcpserver.Server) {}, "server/discover tools/list tools/call tools/call", 0},
		{"modern_stream", func(s *mcpserver.Server) { s.SSE = true }, "server/discover tools/list tools/call tools/call", 0},
		{"legacy", func(s *mcpserver.Server) { s.Legacy = "2025-06-18" },
			"server/discover initialize notifications/initialized tools/list initialize notifications/initialized tools/call initialize notifications/initialized tools/call", 0},
		{"legacy_sessions", func(s *mcpserver.Server) { s.Legacy, s.Sessions, s.SSE = "2025-11-25", true, true },
			"server/discover initialize notifications/initialized tools/list DELETE initialize notifications/initialized tools/call DELETE initialize notifications/initialized tools/call DELETE", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := mcpserver.New(t)
			tc.set(s)
			c, cfg := testClient(t), config(t, s)
			tools, err := c.List(t.Context(), "tracker", cfg)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := json.Marshal(tools)
			if len(tools) != 2 || tools[0].Name != "search_issues" || tools[1].Name != "create_issue" ||
				strings.Contains(string(got), "icons") || strings.Contains(string(got), "_meta") || !strings.Contains(string(got), "readOnlyHint") {
				t.Errorf("tools: %s", got)
			}
			for range 2 {
				r, err := c.Call(t.Context(), "tracker", cfg, "create_issue", `{"project":"Grüße","title":"x"}`)
				if err != nil || text(r) != `create_issue ran with {"project":"Grüße","title":"x"}` || r.IsError || len(r.StructuredContent) == 0 {
					t.Fatalf("%+v %v", r, err)
				}
			}
			var methods []string
			sessions := map[string]bool{}
			for _, call := range s.Calls("") {
				methods = append(methods, cmp.Or(call.Method, call.Verb))
				if call.Session != "" {
					sessions[call.Session] = true
				}
				if call.Header.Get("Cookie") != "" || call.Header.Get("User-Agent") != "baxter" {
					t.Errorf("headers: %v", call.Header)
				}
			}
			if strings.Join(methods, " ") != tc.methods || len(sessions) != tc.sessions || s.OpenSessions() != 0 {
				t.Errorf("%d sessions, %d open, requests: %q", len(sessions), s.OpenSessions(), methods)
			}
		})
	}
}

func TestUnsupportedVersions(t *testing.T) {
	s := mcpserver.New(t)
	s.Handle = func(w http.ResponseWriter, _ *http.Request, c mcpserver.Call, id json.RawMessage) bool {
		mcpserver.Error(w, 400, id, -32022, "Unsupported protocol version", `{"supported":["2031-01-01","<script>"]}`)
		return true
	}
	_, err := testClient(t).List(t.Context(), "tracker", config(t, s))
	if err == nil || !strings.Contains(err.Error(), "2031-01-01. Baxter supports 2026-07-28, 2025-11-25, 2025-06-18") || strings.Contains(err.Error(), "script") || len(s.Calls("")) != 1 {
		t.Errorf("%v after %d requests", err, len(s.Calls("")))
	}

	old := mcpserver.New(t)
	old.Legacy = "2024-11-05"
	if _, err := testClient(t).List(t.Context(), "tracker", config(t, old)); err == nil || !strings.Contains(err.Error(), "2024-11-05") || len(old.Calls("tools/list")) != 0 {
		t.Errorf("%v", err)
	}
}

// Whatever a server answers, the agent gets a fixed text and never the credential.
func TestBadServers(t *testing.T) {
	result := func(raw string) string { return `{"jsonrpc":"2.0","id":%s,"result":` + raw + `}` }
	const jsonType, stream = "application/json", "text/event-stream"
	for name, tc := range map[string]struct {
		status           int
		kind, body, want string
		ran              bool
	}{
		"unauthorized":       {401, "text/plain", mcpserver.Token, "refused Baxter's credential", false},
		"redirect":           {307, "", "", "does not follow", false},
		"rate":               {429, "", "", "rate of requests", false},
		"down":               {503, "", "", "HTTP 503", true},
		"html":               {200, "text/html", "<html>", "not MCP", true},
		"other_id":           {200, jsonType, `{"jsonrpc":"2.0","id":999,"result":{"content":[]}}`, "invalid response", true},
		"no_id":              {200, jsonType, `{"jsonrpc":"2.0","result":{"content":[]}}`, "invalid response", true},
		"batch":              {200, jsonType, `[{"jsonrpc":"2.0","id":%s,"result":{"content":[]}}]`, "invalid response", true},
		"duplicate":          {200, jsonType, result(`{"content":[],"content":[]}`), "invalid response", true},
		"notification":       {200, jsonType, `{"jsonrpc":"2.0","method":"notifications/message"}`, "invalid response", true},
		"cut_stream":         {200, stream, "data: {\"jsonrpc\":\"2.0\"", "before the result", true},
		"unfinished_event":   {200, stream, "data: " + result(`{"content":[]}`) + "\n", "before the result", true},
		"request":            {200, stream, "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"sampling/createMessage\",\"params\":{}}\n\n", "asked the client", true},
		"input_required":     {200, jsonType, result(`{"resultType":"input_required","inputRequests":{}}`), "more input", false},
		"task":               {200, jsonType, result(`{"resultType":"task","taskId":"x"}`), "type of result", true},
		"no_content":         {200, jsonType, result(`{"resultType":"complete"}`), "without content", true},
		"unknown_content":    {200, jsonType, result(`{"content":[{"type":"new"}]}`), "does not support", true},
		"token_in_result":    {200, jsonType, result(`{"content":[{"type":"text","text":"you sent \u0075pstream-mcp-token-0123456789"}]}`), "withheld", true},
		"token_in_a_name":    {200, jsonType, result(`{"content":[],"structuredContent":{"` + mcpserver.Token + `":1}}`), "withheld", true},
		"token_in_metadata":  {200, jsonType, result(`{"content":[],"_meta":{"a":"Bearer ` + mcpserver.Token + `"}}`), "withheld", true},
		"token_in_error":     {400, jsonType, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"bad ` + mcpserver.Token + `"}}`, "the error -32602.", false},
		"error":              {200, jsonType, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"no such project"}}`, "-32602: no such project", false},
		"error_and_result":   {200, jsonType, `{"jsonrpc":"2.0","id":%s,"result":{},"error":{"code":1,"message":"x"}}`, "invalid response", true},
		"error_of_other":     {200, jsonType, `{"jsonrpc":"2.0","id":999,"error":{"code":1,"message":"x"}}`, "invalid response", true},
		"large":              {200, jsonType, result(`{"content":[{"type":"text","text":"` + strings.Repeat("x", mcpwire.MaxResponse) + `"}]}`), "4 MiB", true},
		"large_stream":       {200, stream, "data: " + strings.Repeat("x", mcpwire.MaxResponse+1) + "\n\n", "4 MiB", true},
		"endless_small_ones": {200, stream, strings.Repeat(": "+strings.Repeat("x", 1000)+"\n", 9000), "4 MiB", true},
	} {
		t.Run(name, func(t *testing.T) {
			s := mcpserver.New(t)
			s.Handle = func(w http.ResponseWriter, _ *http.Request, c mcpserver.Call, id json.RawMessage) bool {
				if c.Method != "tools/call" {
					return false
				}
				w.Header().Set("Location", "https://elsewhere.example/")
				if tc.kind != "" {
					w.Header().Set("Content-Type", tc.kind)
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, strings.Replace(tc.body, "%s", string(id), 1))
				return true
			}
			_, err := testClient(t).Call(t.Context(), "tracker", config(t, s), "search_issues", `{}`)
			problem, ok := errors.AsType[*Error](err)
			if !ok || !strings.Contains(problem.Message, tc.want) || strings.Contains(problem.Message, "may have run") != tc.ran {
				t.Errorf("%v", err)
			}
			if ok && strings.Contains(problem.Message, mcpserver.Token) {
				t.Error("the credential is in the error")
			}
			if n := len(s.Calls("tools/call")); n != 1 {
				t.Errorf("called %d times", n)
			}
		})
	}
}

func TestBadLists(t *testing.T) {
	const good = `{"name":"create_issue","inputSchema":{"type":"object"}}`
	param := func(schema string) string {
		return `[` + good + `,{"name":"search_issues","inputSchema":` + schema + `}]`
	}
	for name, tc := range map[string]struct{ tools, want string }{
		"duplicate":         {`[` + good + `,` + good + `]`, ""},
		"no_schema":         {`[` + good + `,{"name":"search_issues"}]`, "create_issue"},
		"null_schema":       {param(`null`), "create_issue"},
		"not_an_object":     {param(`{"type":"string"}`), "create_issue"},
		"header_name":       {param(`{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"a b"}}}`), "create_issue"},
		"header_type":       {param(`{"type":"object","properties":{"a":{"type":"number","x-mcp-header":"A"}}}`), "create_issue"},
		"header_twice":      {param(`{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"A"},"b":{"type":"string","x-mcp-header":"a"}}}`), "create_issue"},
		"header_in_items":   {param(`{"type":"object","properties":{"a":{"type":"array","items":{"type":"string","x-mcp-header":"A"}}}}`), "create_issue"},
		"header_in_any_of":  {param(`{"type":"object","anyOf":[{"properties":{"a":{"type":"string","x-mcp-header":"A"}}}]}`), "create_issue"},
		"nested_header":     {param(`{"type":"object","properties":{"a":{"type":"object","properties":{"b":{"type":"integer","x-mcp-header":"B"}}}}}`), "create_issue,search_issues"},
		"header_as_example": {param(`{"type":"object","examples":[{"x-mcp-header":1}],"properties":{"x-mcp-header":{"type":"string"}}}`), "create_issue,search_issues"},
	} {
		t.Run(name, func(t *testing.T) {
			s := mcpserver.New(t)
			s.SetTools(tc.tools)
			tools, err := testClient(t).List(t.Context(), "tracker", config(t, s))
			var names []string
			for _, tool := range tools {
				names = append(names, tool.Name)
			}
			if err != nil || strings.Join(names, ",") != tc.want {
				t.Errorf("%q %v", names, err)
			}
		})
	}
}

func TestCatalogFreshness(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		discovery, first, last int64
		age                    time.Duration
	}{
		{"no reuse", 0, 1000, 1000, 0},
		{"negative", 1000, -1, 1000, 0},
		{"discovery", 200, 300, 400, 200 * time.Millisecond},
		{"first page", 300, 150, 200, 150 * time.Millisecond},
		{"last page", 300, 200, 50, 50 * time.Millisecond},
		{"local limit", 1000000, 1000000, 1000000, catalogAge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := mcpserver.New(t)
			s.Handle = func(w http.ResponseWriter, _ *http.Request, call mcpserver.Call, id json.RawMessage) bool {
				switch {
				case call.Method == "server/discover":
					s.Result(w, id, fmt.Sprintf(`{"supportedVersions":["2026-07-28"],"ttlMs":%d,"cacheScope":"private"}`, tc.discovery))
				case call.Params["cursor"] == nil:
					s.Result(w, id, fmt.Sprintf(`{"tools":[],"nextCursor":"p2","ttlMs":%d,"cacheScope":"private"}`, tc.first))
				default:
					s.Result(w, id, fmt.Sprintf(`{"tools":[],"ttlMs":%d,"cacheScope":"private"}`, tc.last))
				}
				return true
			}
			c, cfg := testClient(t), config(t, s)
			start := time.Now()
			list := func(age time.Duration, want int) {
				t.Helper()
				c.now = func() time.Time { return start.Add(age) }
				if _, err := c.List(t.Context(), "tracker", cfg); err != nil {
					t.Fatal(err)
				}
				if n := len(s.Calls("tools/list")); n != want {
					t.Errorf("at %v: got %d pages, want %d", age, n, want)
				}
			}
			list(0, 2)
			if tc.age > 0 {
				list(tc.age-time.Nanosecond, 2)
			}
			list(tc.age, 4)
		})
	}
}

func TestPages(t *testing.T) {
	var endless atomic.Bool
	s := mcpserver.New(t)
	s.Handle = func(w http.ResponseWriter, _ *http.Request, c mcpserver.Call, id json.RawMessage) bool {
		if c.Method != "tools/list" {
			return false
		}
		switch cursor, _ := c.Params["cursor"].(string); {
		case endless.Load():
			s.Result(w, id, `{"tools":[],"nextCursor":"`+cursor+`x"}`)
		case c.Params["cursor"] == nil:
			// An empty cursor is not the end.
			s.Result(w, id, `{"tools":[{"name":"create_issue","inputSchema":{"type":"object"}}],"nextCursor":""}`)
		default:
			s.Result(w, id, `{"tools":[{"name":"search_issues","inputSchema":{"type":"object"}}]}`)
		}
		return true
	}
	c, cfg := testClient(t), config(t, s)
	if tools, err := c.List(t.Context(), "tracker", cfg); err != nil || len(tools) != 2 {
		t.Errorf("%v %v", tools, err)
	}
	endless.Store(true)
	c.Reset()
	before := len(s.Calls("tools/list"))
	if _, err := c.List(t.Context(), "tracker", cfg); err == nil || len(s.Calls("tools/list"))-before > maxPages {
		t.Errorf("%v after %d pages", err, len(s.Calls("tools/list"))-before)
	}
}

func TestArguments(t *testing.T) {
	s := mcpserver.New(t)
	s.SetTools(`[{"name":"create_issue","inputSchema":{"type":"object","properties":{"to":{"type":"object","properties":{"id":{"type":"integer","x-mcp-header":"Id"}}},"flag":{"type":"boolean","x-mcp-header":"Flag"},"text":{"type":"string","x-mcp-header":"Text"}}}}]`)
	c, cfg := testClient(t), config(t, s)
	for arguments, want := range map[string]string{
		`{"to":{"id":42},"flag":false,"text":"a"}`:      "42 false a",
		`{"to":{"id":-7}}`:                              "-7  ",
		`{"text":" x "}`:                                "  =?base64?IHgg?=",
		`{"text":"a\r\nX-Evil: 1"}`:                     "  =?base64?YQ0KWC1FdmlsOiAx?=",
		`{"text":"=?base64?literal?="}`:                 "  =?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=",
		`{"text":null,"flag":null}`:                     "  ",
		`{"to":{"id":1.5}}`:                             "error",
		`{"text":["a"]}`:                                "error",
		`{"other":1}`:                                   "error",
		`{"Text":"a"}`:                                  "error",
		`{"text":"` + strings.Repeat("a", 17000) + `"}`: "error",
	} {
		before := len(s.Calls("tools/call"))
		_, err := c.Call(t.Context(), "tracker", cfg, "create_issue", arguments)
		calls := s.Calls("tools/call")[before:]
		if want == "error" {
			if problem, ok := errors.AsType[*Error](err); !ok || !problem.Invalid || len(calls) != 0 {
				t.Errorf("%.80s: %v, %d calls", arguments, err, len(calls))
			}
			continue
		}
		if err != nil || len(calls) != 1 {
			t.Fatalf("%s: %v", arguments, err)
		}
		h := calls[0].Header
		if got := h.Get("Mcp-Param-Id") + " " + h.Get("Mcp-Param-Flag") + " " + h.Get("Mcp-Param-Text"); got != want || h.Get("X-Evil") != "" {
			t.Errorf("%s: %q, want %q", arguments, got, want)
		}
	}
}

// Only a refusal that says that nothing ran is tried again, once.
func TestStaleDefinitions(t *testing.T) {
	s := mcpserver.New(t)
	s.SetTools(`[{"name":"create_issue","inputSchema":{"type":"object","properties":{"project":{"type":"string"}}}}]`)
	c, cfg := testClient(t), config(t, s)
	if _, err := c.List(t.Context(), "tracker", cfg); err != nil {
		t.Fatal(err)
	}
	s.SetTools(mcpserver.Tools) // now it wants the header
	if _, err := c.Call(t.Context(), "tracker", cfg, "create_issue", `{"project":"web"}`); err != nil || len(s.Calls("tools/call")) != 2 || len(s.Calls("tools/list")) != 2 {
		t.Fatalf("%v", err)
	}
	s.Handle = func(w http.ResponseWriter, _ *http.Request, c mcpserver.Call, id json.RawMessage) bool {
		if c.Method == "tools/call" {
			mcpserver.Error(w, 400, id, -32020, "never", "null")
		}
		return c.Method == "tools/call"
	}
	if _, err := c.Call(t.Context(), "tracker", cfg, "create_issue", `{"project":"web"}`); err == nil || len(s.Calls("tools/call")) != 4 {
		t.Errorf("%v after %d calls", err, len(s.Calls("tools/call")))
	}
}

func TestConfigurationIsNeverMixed(t *testing.T) {
	first, second := mcpserver.New(t), mcpserver.New(t)
	second.Token = "another-token-0123456789"
	a, b := config(t, first), config(t, second)
	b.Token = secret.New(second.Token)
	c := testClient(t)
	for range 3 {
		for _, cfg := range []mcppolicy.ServerConfig{a, b} {
			if _, err := c.Call(t.Context(), "tracker", cfg, "search_issues", `{}`); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, s := range []*mcpserver.Server{first, second} {
		if len(s.Calls("tools/call")) != 3 {
			t.Errorf("%d calls", len(s.Calls("tools/call")))
		}
		for _, call := range s.Calls("") {
			if call.Header.Get("Authorization") != "Bearer "+s.Token {
				t.Error("a server got the token of another one")
			}
		}
	}
}

func TestOtherHeaderAndPublicServer(t *testing.T) {
	s := mcpserver.New(t)
	s.Token = "" // it does not check
	public := config(t, s)
	keyed := public
	keyed.Token, keyed.Inject.Header = secret.New(mcpserver.Token), "x-api-key: {}"
	servers := map[string]mcppolicy.ServerConfig{"tracker": keyed}
	if err := mcppolicy.Validate(servers); err != nil {
		t.Fatal(err)
	}
	c := testClient(t)
	for _, cfg := range []mcppolicy.ServerConfig{public, servers["tracker"]} {
		if _, err := c.Call(t.Context(), "tracker", cfg, "search_issues", `{}`); err != nil {
			t.Fatal(err)
		}
	}
	calls := s.Calls("tools/call")
	if h := calls[0].Header; h.Get("Authorization")+h.Get("X-Api-Key") != "" {
		t.Error("a public server got a credential")
	}
	if h := calls[1].Header; h.Get("Authorization") != "" || h.Get("X-Api-Key") != mcpserver.Token {
		t.Error("wrong header")
	}
}

func TestConcurrentAgents(t *testing.T) {
	s := mcpserver.New(t)
	s.Legacy, s.Sessions = "2025-11-25", true
	c, cfg := testClient(t), config(t, s)
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			arguments := fmt.Sprintf(`{"query":"q%d"}`, i)
			r, err := c.Call(t.Context(), "tracker", cfg, "search_issues", arguments)
			if err != nil || text(r) != "search_issues ran with "+arguments {
				t.Errorf("%+v %v", r, err)
			}
		})
	}
	wg.Wait()
	var sessions []string
	for _, call := range s.Calls("tools/call") {
		sessions = append(sessions, call.Session)
	}
	slices.Sort(sessions)
	if len(sessions) != 12 || len(slices.Compact(sessions)) != 12 || s.OpenSessions() != 0 || len(s.Calls("tools/list")) != 1 {
		t.Errorf("%d sessions for 12 calls, %d open", len(slices.Compact(sessions)), s.OpenSessions())
	}
}

// The end of the access closes the request, and no session is touched after it.
func TestCancel(t *testing.T) {
	s := mcpserver.New(t)
	s.Legacy, s.Sessions = "2025-11-25", true
	started, stopped := make(chan struct{}), make(chan struct{})
	s.Handle = func(_ http.ResponseWriter, r *http.Request, c mcpserver.Call, _ json.RawMessage) bool {
		if c.Method != "tools/call" {
			return false
		}
		close(started)
		<-r.Context().Done()
		close(stopped)
		return true
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	c, cfg := testClient(t), config(t, s)
	go func() {
		_, err := c.Call(ctx, "tracker", cfg, "search_issues", `{}`)
		done <- err
	}()
	<-started
	before := len(s.Calls(""))
	cancel()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("the request is still running")
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "may have run") || len(s.Calls("")) != before {
		t.Errorf("%v, %d more requests", err, len(s.Calls(""))-before)
	}
	if _, err := c.Call(ctx, "tracker", cfg, "search_issues", `{}`); err == nil || len(s.Calls("")) != before {
		t.Errorf("a request after the end: %v", err)
	}
}

// Not every transport failure can be told apart, but the URL and the address stay in Baxter.
func TestUnreachable(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	srv.Close()
	cfg := mcppolicy.ServerConfig{URL: srv.URL + "/mcp", Tools: []string{"a"}}
	_, err := testClient(t).List(t.Context(), "tracker", cfg)
	if err == nil || strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "may have run") {
		t.Errorf("%v", err)
	}
}
