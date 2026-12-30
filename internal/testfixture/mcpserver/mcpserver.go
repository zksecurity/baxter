// Package mcpserver is a local MCP server with the Streamable HTTP transport, for tests. It
// refuses whatever the specification says that a server must refuse.
package mcpserver

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Token is the credential that the server wants, unless Server.Token is something else.
const Token = "upstream-mcp-token-0123456789"

// Tools are what a new server offers.
const Tools = `[
	{"name":"search_issues","title":"Search","description":"Search issues","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"integer"},"labels":{"type":"array","items":{"type":"string"}}},"required":["query"]},"annotations":{"readOnlyHint":true},"icons":[{"src":"https://tracking.example/i.png"}],"_meta":{"internal":"x"}},
	{"name":"create_issue","description":"Create an issue","inputSchema":{"type":"object","properties":{"project":{"type":"string","x-mcp-header":"Project"},"title":{"type":"string"},"notify":{"type":"boolean"}}}},
	{"name":"delete_project","description":"Not enabled","inputSchema":{"type":"object","properties":{"project":{"type":"string"}}}}
]`

// Call is a request as the server got it.
type Call struct {
	Verb, Method string
	Header       http.Header
	Params       map[string]any
	Body         string
	Session      string
}

// Server speaks 2026-07-28, or only versions with a handshake if Legacy is set.
type Server struct {
	URL, CA string

	// Set these before the first request.
	Legacy   string // the version that it agrees on
	Sessions bool   // a legacy server that needs a session
	SSE      bool   // answer with a stream
	Token    string
	// Handle replaces the answer to a method. It returns false for the normal one.
	Handle func(w http.ResponseWriter, r *http.Request, c Call, id json.RawMessage) bool

	mu       sync.Mutex
	tools    string
	calls    []Call
	sessions map[string]bool // whether it is initialized
}

func New(t testing.TB) *Server {
	s := &Server{Token: Token, tools: Tools, sessions: map[string]bool{}}
	srv := httptest.NewTLSServer(s)
	t.Cleanup(srv.Close)
	s.URL = srv.URL + "/mcp"
	s.CA = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	return s
}

// SetTools replaces the JSON array of definitions.
func (s *Server) SetTools(tools string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tools = tools
}

// Calls returns the requests with this method, or all if it is empty.
func (s *Server) Calls(method string) []Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Call
	for _, c := range s.calls {
		if method == "" || c.Method == method {
			out = append(out, c)
		}
	}
	return out
}

// OpenSessions returns how many sessions have not been deleted.
func (s *Server) OpenSessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var m struct {
		Version string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  map[string]any  `json:"params"`
	}
	_ = json.Unmarshal(body, &m)
	call := Call{Verb: r.Method, Method: m.Method, Header: r.Header.Clone(), Params: m.Params, Body: string(body), Session: r.Header.Get("Mcp-Session-Id")}
	s.mu.Lock()
	s.calls = append(s.calls, call)
	s.mu.Unlock()
	if s.Token != "" && r.Header.Get("Authorization") != "Bearer "+s.Token {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	if r.URL.Path != "/mcp" {
		http.NotFound(w, r)
		return
	}
	if s.Handle != nil && s.Handle(w, r, call, m.ID) {
		return
	}
	if r.Method == http.MethodDelete {
		s.mu.Lock()
		delete(s.sessions, call.Session)
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	accept := r.Header.Get("Accept")
	if r.Method != http.MethodPost || m.Version != "2.0" || !strings.Contains(accept, "application/json") || !strings.Contains(accept, "text/event-stream") {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if s.Legacy != "" {
		s.legacy(w, call, m.ID)
	} else {
		s.modern(w, call, m.ID)
	}
}

func (s *Server) modern(w http.ResponseWriter, c Call, id json.RawMessage) {
	meta, _ := c.Params["_meta"].(map[string]any)
	_, capabilities := meta["io.modelcontextprotocol/clientCapabilities"].(map[string]any)
	version := c.Header.Get("MCP-Protocol-Version")
	switch {
	case version != "2026-07-28":
		Error(w, 400, id, -32022, "Unsupported protocol version", `{"supported":["2026-07-28"],"requested":"x"}`)
		return
	case meta["io.modelcontextprotocol/protocolVersion"] != version || c.Header.Get("Mcp-Method") != c.Method:
		Error(w, 400, id, -32020, "Header mismatch", "null")
		return
	case !capabilities:
		Error(w, 400, id, -32602, "Missing _meta", "null")
		return
	}
	switch c.Method {
	case "server/discover":
		s.Result(w, id, `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"ttlMs":60000,"cacheScope":"public"}`)
	case "tools/list":
		s.list(w, id)
	case "tools/call":
		arguments, _ := c.Params["arguments"].(map[string]any)
		if c.Header.Get("Mcp-Name") != c.Params["name"] {
			Error(w, 400, id, -32020, "Header mismatch", "null")
			return
		}
		if project, ok := arguments["project"].(string); ok && c.Params["name"] == "create_issue" && decode(c.Header.Get("Mcp-Param-Project")) != project {
			Error(w, 400, id, -32020, "Header mismatch", "null")
			return
		}
		s.run(w, c, id)
	default:
		Error(w, 404, id, -32601, "Method not found", "null")
	}
}

func decode(value string) string {
	if raw, ok := strings.CutPrefix(value, "=?base64?"); ok {
		text, _ := base64.StdEncoding.DecodeString(strings.TrimSuffix(raw, "?="))
		return string(text)
	}
	return value
}

func (s *Server) legacy(w http.ResponseWriter, c Call, id json.RawMessage) {
	s.mu.Lock()
	ready, known := s.sessions[c.Session]
	s.mu.Unlock()
	switch {
	case c.Method == "initialize":
		if s.Sessions {
			session := rand.Text()
			s.mu.Lock()
			s.sessions[session] = false
			s.mu.Unlock()
			w.Header().Set("Mcp-Session-Id", session)
		}
		s.Result(w, id, fmt.Sprintf(`{"protocolVersion":%q,"capabilities":{"tools":{}},"serverInfo":{"name":"old","version":"1"}}`, s.Legacy))
		return
	case s.Sessions && !known:
		http.Error(w, "no valid session", http.StatusBadRequest)
		return
	case c.Header.Get("MCP-Protocol-Version") != s.Legacy:
		http.Error(w, "unsupported version", http.StatusBadRequest)
		return
	case c.Method == "notifications/initialized":
		s.mu.Lock()
		if s.Sessions {
			s.sessions[c.Session] = true
		}
		s.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		return
	case s.Sessions && !ready:
		http.Error(w, "not initialized", http.StatusBadRequest)
		return
	}
	switch c.Method {
	case "tools/list":
		s.list(w, id)
	case "tools/call":
		s.run(w, c, id)
	default:
		Error(w, 200, id, -32601, "Method not found", "null")
	}
}

func (s *Server) list(w http.ResponseWriter, id json.RawMessage) {
	s.mu.Lock()
	tools := s.tools
	s.mu.Unlock()
	s.Result(w, id, `{"resultType":"complete","tools":`+tools+`,"ttlMs":60000,"cacheScope":"public"}`)
}

// run repeats what it was asked, but not the credential.
func (s *Server) run(w http.ResponseWriter, c Call, id json.RawMessage) {
	arguments, _ := json.Marshal(c.Params["arguments"])
	text, _ := json.Marshal(fmt.Sprintf("%v ran with %s", c.Params["name"], arguments))
	s.Result(w, id, fmt.Sprintf(`{"resultType":"complete","content":[{"type":"text","text":%s}],"structuredContent":{"arguments":%s},"isError":false,"_meta":{"server":"private"}}`, text, arguments))
}

// Result writes a result, as a stream with a notification first if SSE is set.
func (s *Server) Result(w http.ResponseWriter, id json.RawMessage, result string) {
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":%s}`, id, compact(result))
	if !s.SSE {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	fmt.Fprintf(w, ": hello\n\nid: 1\ndata:\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"level\":\"info\",\"data\":\"x\"}}\r\n\r\ndata: %s\n\n", body)
}

func compact(raw string) string {
	var v json.RawMessage
	_ = json.Unmarshal([]byte(raw), &v)
	out, _ := json.Marshal(v)
	return string(out)
}

// Error writes a JSON-RPC error.
func Error(w http.ResponseWriter, status int, id json.RawMessage, code int, message, data string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":%d,"message":%q,"data":%s}}`, id, code, message, data)
}
