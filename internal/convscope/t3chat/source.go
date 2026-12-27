package t3chat

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
)

// Source reads a complete thread from an operator-controlled bridge. The
// bridge resolves the certificate identity on the server. No user request
// can pass a thread id, a URL, a file name or any of the messages here.
type Source struct {
	Socket      string
	PrincipalID string
}

const maxThreadBytes = 8 << 20

func (s Source) Turns(ctx context.Context) ([]convscope.Turn, error) {
	if s.Socket == "" || s.PrincipalID == "" {
		return nil, errors.New("missing conversation binding")
	}
	c := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", s.Socket)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/v1/conversation?principalId="+url.QueryEscape(s.PrincipalID), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("conversation unavailable")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxThreadBytes+1))
	if err != nil || len(b) > maxThreadBytes {
		return nil, errors.New("incomplete conversation")
	}
	var thread struct {
		PrincipalID string    `json:"principalId"`
		HasMore     *bool     `json:"hasMore"`
		Items       []Message `json:"items"`
	}
	if json.Unmarshal(b, &thread) != nil || thread.PrincipalID != s.PrincipalID || thread.HasMore == nil || *thread.HasMore || thread.Items == nil {
		return nil, errors.New("wrong or incomplete conversation")
	}
	turns, err := Turns(thread.Items)
	if err != nil {
		return nil, err
	}
	for i, t := range turns {
		if t.At.IsZero() || i > 0 && t.At.Before(turns[i-1].At) {
			return nil, errors.New("missing or out-of-order conversation timestamps")
		}
	}
	return turns, nil
}

// A principal is bound to one thread. Other threads cannot speak for its user.
func (s Source) Subagents(context.Context) ([]convscope.Conversation, error) { return nil, nil }
