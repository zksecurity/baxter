// Package slacktest is a local stand-in for the Slack API. Nothing in it can
// reach Slack: its client sends every request to a loopback server.
package slacktest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/zksecurity/baxter/internal/secret"
)

// IDs that the server knows.
const (
	Workspace = "T0EXAMPLE"
	Owner     = "U0ALICE00"
	Agent     = "U0AGENT00"
	Channel   = "C0EXAMPLE"
	Root      = "1767225600.000100"
)

// Token is accepted by the server.
var Token = secret.New("xoxb-example")

// Message is a message as Slack returns it.
type Message = map[string]any

// Typed is what a Slack client posts for the person who typed the text.
func Typed(user, ts, text string) Message {
	return Message{"type": "message", "user": user, "team": Workspace, "ts": ts, "thread_ts": Root,
		"client_msg_id": "id-" + ts, "text": text, "blocks": Blocks(Part("rich_text_section", text))}
}

// Part is one part of a rich text block.
func Part(kind, text string) map[string]any {
	return map[string]any{"type": kind, "elements": []any{map[string]any{"type": "text", "text": text}}}
}

// Blocks wraps parts as a message has them.
func Blocks(parts ...any) []any {
	return []any{map[string]any{"type": "rich_text", "block_id": "b", "elements": parts}}
}

// Bot is a post of an app.
func Bot(ts, text string) Message {
	return Message{"type": "message", "user": Agent, "bot_id": "B0AGENT00", "app_id": "A0AGENT00",
		"bot_profile": map[string]any{"id": "B0AGENT00"}, "team": Workspace, "ts": ts, "thread_ts": Root, "text": text}
}

// Server answers for Slack. Lock it to change a field during a test.
type Server struct {
	sync.Mutex
	Team, BotID string
	Thread      []Message
	PageSize    int
	// Answer replaces the answer to a method, if it returns true.
	Answer func(w http.ResponseWriter, method string, form url.Values) bool
	Calls  []string
	Posts  []url.Values

	url *url.URL
}

// New starts a server.
func New(t *testing.T, thread ...Message) *Server {
	t.Helper()
	s := &Server{Team: Workspace, BotID: "B0BAXTER0", Thread: thread, PageSize: 200}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serve(t, w, r) }))
	t.Cleanup(server.Close)
	s.url, _ = url.Parse(server.URL)
	return s
}

// Client sends what is meant for Slack to the server, and fails for the rest.
func (s *Server) Client() *http.Client { return &http.Client{Transport: s} }

// RoundTrip implements http.RoundTripper.
func (s *Server) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != "slack.com" {
		return nil, http.ErrNotSupported
	}
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host = "http", s.url.Host
	return http.DefaultTransport.RoundTrip(r)
}

// Set replaces the thread.
func (s *Server) Set(thread ...Message) {
	s.Lock()
	defer s.Unlock()
	s.Thread = thread
}

// Count returns how often a method was called.
func (s *Server) Count(method string) int {
	s.Lock()
	defer s.Unlock()
	n := 0
	for _, m := range s.Calls {
		if m == method {
			n++
		}
	}
	return n
}

// Posted returns what was posted so far.
func (s *Server) Posted() []url.Values {
	s.Lock()
	defer s.Unlock()
	return slices.Clone(s.Posts)
}

func (s *Server) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	s.Lock()
	defer s.Unlock()
	method := r.URL.Path[len("/api/"):]
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer "+Token.Reveal() {
		t.Errorf("bad call of %s", method)
	}
	if err := r.ParseForm(); err != nil {
		t.Error(err)
	}
	s.Calls = append(s.Calls, method)
	if s.Answer != nil && s.Answer(w, method, r.PostForm) {
		return
	}
	reply := map[string]any{"ok": true}
	switch method {
	case "auth.test":
		reply["team_id"], reply["user_id"], reply["bot_id"] = s.Team, "U0BAXTER0", s.BotID
	case "chat.postMessage":
		s.Posts = append(s.Posts, r.PostForm)
	case "conversations.replies":
		if r.PostForm.Get("channel") != Channel || r.PostForm.Get("ts") != Root {
			t.Errorf("read %v", r.PostForm)
		}
		start, _ := strconv.Atoi(r.PostForm.Get("cursor"))
		end := min(start+s.PageSize, len(s.Thread))
		page := slices.Clone(s.Thread[start:end])
		if start > 0 { // Slack repeats the first message
			page = slices.Insert(page, 0, s.Thread[0])
		}
		reply["messages"], reply["has_more"] = page, end < len(s.Thread)
		if end < len(s.Thread) {
			reply["response_metadata"] = map[string]any{"next_cursor": strconv.Itoa(end)}
		}
	default:
		t.Errorf("unexpected method %s", method)
	}
	_ = json.NewEncoder(w).Encode(reply)
}
