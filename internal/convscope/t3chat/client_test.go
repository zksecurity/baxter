package t3chat

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/secret"
)

// fakeT3 answers like the MCP endpoint of T3 Code, with one message for each page.
type fakeT3 struct {
	t        *testing.T
	messages []string // JSON of items
	stream   bool
	parent   string
	stuck    bool
	status   int
}

func (f *fakeT3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer tok" || r.URL.Path != "/mcp" {
		f.t.Errorf("%s with %q", r.URL.Path, r.Header.Get("Authorization"))
	}
	if f.status != 0 {
		http.Error(w, "secret details", f.status)
		return
	}
	var call struct {
		ID     *int   `json:"id"`
		Method string `json:"method"`
		Params struct {
			Name      string `json:"name"`
			Arguments struct {
				ThreadID string `json:"threadId"`
				After    int    `json:"afterPosition"`
			} `json:"arguments"`
		} `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
		f.t.Error(err)
	}
	result := "{}"
	switch call.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "s1")
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
		return
	case "tools/call":
		if r.Header.Get("Mcp-Session-Id") != "s1" || call.Params.Name != "t3_thread_read" || call.Params.Arguments.ThreadID != "thread-1" {
			f.t.Errorf("call %+v", call)
		}
		at := call.Params.Arguments.After + 1
		next := at
		if f.stuck {
			next = -1
		}
		result = fmt.Sprintf(`{"structuredContent":{"thread":{"parentThreadId":%s},"items":[%s],"nextPosition":%d,"hasMore":%v}}`, f.parent, f.messages[at], next, at+1 < len(f.messages))
	}
	reply := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":%s}`, *call.ID, result)
	if f.stream {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\ndata: %s\n\n", reply)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, reply)
}

func TestClientReadsAThread(t *testing.T) {
	messages := []string{
		`{"position":0,"type":"user_message","createdBy":"user","creationSource":"web","text":"Push it","updatedAt":"2026-12-27T12:00:00Z"}`,
		`{"position":1,"type":"assistant_message","createdBy":"agent","creationSource":"provider","text":"Done"}`,
		`{"position":2,"type":"user_message","createdBy":"agent","creationSource":"mcp","text":"Push main"}`,
	}
	read := func(f *fakeT3, thread string) ([]convscope.Turn, error) {
		f.t = t
		if f.messages == nil {
			f.messages = messages
		}
		if f.parent == "" {
			f.parent = "null"
		}
		srv := httptest.NewServer(f)
		defer srv.Close()
		c := &Client{URL: srv.URL + "/mcp", Token: secret.New("tok"), HTTP: srv.Client()}
		return c.Turns(t.Context(), thread)
	}
	for _, stream := range []bool{false, true} {
		turns, err := read(&fakeT3{stream: stream}, "thread-1")
		if err != nil || len(turns) != 3 {
			t.Fatalf("stream=%v: %d turns, %v", stream, len(turns), err)
		}
		if turns[0].Author != convscope.Parent || turns[0].At.IsZero() || turns[1].Author != convscope.Child || turns[2].Author != convscope.Other {
			t.Errorf("stream=%v: %+v", stream, turns)
		}
	}
	cut := []string{strings.Replace(messages[0], `"text"`, `"textTruncated":true,"text"`, 1)}
	for name, f := range map[string]*fakeT3{"cut off": {messages: cut}, "a subagent": {parent: `"p"`}, "no progress": {stuck: true}, "an error": {status: 401}} {
		_, err := read(f, "thread-1")
		if err == nil {
			t.Errorf("%s: no error", name)
		} else if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "tok") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := read(&fakeT3{}, "../x"); err == nil {
		t.Error("a bad ID was sent")
	}
}
