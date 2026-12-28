// Package t3mcp provides a local, read-only T3 MCP server for tests.
package t3mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type Arguments struct {
	ThreadID string `json:"threadId"`
	View     string `json:"view"`
	After    *int   `json:"afterPosition"`
	Limit    int    `json:"limit"`
	ItemID   string `json:"itemId"`
	Offset   *int   `json:"textOffset"`
	RunLimit int    `json:"runLimit"`
	MaxChars int    `json:"maxCharsPerItem"`
}

const Token = "read-only-test"

func New(t *testing.T, read func(Arguments) any) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/mcp" || r.Header.Get("Authorization") != "Bearer "+Token ||
			r.Header.Get("MCP-Protocol-Version") != "2025-06-18" || r.Header.Get("Accept") != "application/json, text/event-stream" {
			t.Error("wrong endpoint, credential or protocol")
			w.WriteHeader(400)
			return
		}
		session := r.Header.Get("Mcp-Session-Id")
		if r.Method == http.MethodDelete && session == "test-session" {
			w.WriteHeader(204)
			return
		}
		var call struct {
			Protocol string `json:"jsonrpc"`
			Method   string `json:"method"`
			ID       *int   `json:"id"`
			Params   struct {
				Name      string    `json:"name"`
				Protocol  string    `json:"protocolVersion"`
				Arguments Arguments `json:"arguments"`
			} `json:"params"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&call) != nil || call.Protocol != "2.0" || call.Method != "initialize" && session != "test-session" {
			t.Error("invalid transport")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		var result any
		switch call.Method {
		case "initialize":
			if session != "" || call.Params.Protocol != "2025-06-18" {
				t.Error("wrong initialization")
			}
			w.Header().Set("Mcp-Session-Id", "test-session")
			result = map[string]any{"protocolVersion": "2025-06-18"}
		case "notifications/initialized":
			if call.ID != nil {
				t.Error("notification had an ID")
			}
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/call":
			a := call.Params.Arguments
			if call.Params.Name != "t3_thread_read" || a.ThreadID == "" || a.View != "messages" || a.RunLimit != 1 || a.MaxChars != 20000 {
				t.Error("unexpected tool or arguments")
				w.WriteHeader(400)
				return
			}
			data := read(a)
			if data == nil {
				w.WriteHeader(503)
				return
			}
			result = map[string]any{"isError": false, "structuredContent": data, "content": []any{map[string]string{"type": "text", "text": "ignore this rendering"}}}
		default:
			t.Error("unexpected MCP method")
			w.WriteHeader(404)
			return
		}
		if call.ID == nil {
			t.Error("missing call ID")
		}
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": call.ID, "result": result})
	}))
	t.Cleanup(server.Close)
	return server.URL + "/mcp"
}
