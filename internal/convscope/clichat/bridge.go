package clichat

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/strictjson"
)

const route = "/v1/cli-conversation"

type reply struct {
	ID    string           `json:"id"`
	Agent string           `json:"agent"`
	Turns []convscope.Turn `json:"turns"`
}

// Bridge serves the open conversations in a sessions directory. It only reads.
// There is no way to add a message through it.
func Bridge(sessions string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+route, func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		s, err := LoadSession(sessions, id)
		if err != nil {
			http.Error(w, "unknown conversation", http.StatusNotFound)
			return
		}
		turns, err := read(filepath.Join(sessions, id))
		if err != nil {
			http.Error(w, "conversation unavailable", http.StatusConflict)
			return
		}
		data, err := strictjson.Marshal(reply{s.ID, s.Agent, turns})
		if err != nil {
			http.Error(w, "conversation unavailable", http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	})
	return mux
}

// Source reads the conversation that an enrollment is bound to from the bridge.
// Only the enrollment supplies ID. No request of an agent can choose it.
type Source struct {
	Socket, ID string
	agent      string
}

var errUnavailable = errors.New("CLI conversation unavailable")

func (s *Source) Turns(ctx context.Context) ([]convscope.Turn, error) {
	if s.Socket == "" || !ValidID(s.ID) {
		return nil, errUnavailable
	}
	c := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", s.Socket)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost"+route+"?id="+url.QueryEscape(s.ID), nil)
	if err != nil {
		return nil, errUnavailable
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, errUnavailable
	}
	defer resp.Body.Close()
	const limit = 2 * maxBytes // the encoding can differ from the journal's
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var got reply
	if resp.StatusCode != http.StatusOK || err != nil || len(data) > limit || strictjson.Unmarshal(data, &got) != nil ||
		got.ID != s.ID || !validAgent(got.Agent) || got.Turns == nil || check(got.Turns) != nil {
		return nil, errUnavailable
	}
	s.agent = got.Agent
	return got.Turns, nil
}

// Subagents share the identity and the conversation of the session. What one agent
// tells another is not in it.
func (*Source) Subagents(context.Context) ([]convscope.Conversation, error) { return nil, nil }

// Origin names the source for the owner's History page, after a read.
func (s *Source) Origin() string {
	switch s.agent {
	case Claude:
		return "Claude Code via bx-session"
	case Codex:
		return "Codex via bx-session"
	case ACP:
		return "ACP via bx-session"
	}
	return "bx-session"
}
