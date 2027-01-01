package t3chat

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json/jsontext"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/strictjson"
)

// MCPSource connects to the operator's T3 endpoint. Only the authenticated
// enrollment supplies ThreadID.
type MCPSource struct {
	Endpoint string
	Token    secret.String
	SPKIPins []string
	ThreadID string
	// Cursor is private to one serialized policy decision stream. The
	// caller can persist it along with the agent's summary.
	Cursor   *Cursor
	OnPage   func(time.Duration)
	OnRewind func(string)
	Session  *MCPSession
}

// ValidEndpoint permits a local cleartext connection only on loopback.
func ValidEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.EscapedPath() != "/mcp" || strings.ContainsAny(raw, "?#") {
		return false
	}
	host, _ := netip.ParseAddr(u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && (host.IsLoopback() || u.Hostname() == "localhost")
}

const protocolVersion = "2025-06-18"

var errUnavailable = errors.New("T3 conversation unavailable")
var errSessionExpired = errors.New("T3 MCP session expired")

// ValidSPKIPins allows an optional current and replacement key for HTTPS.
// An explicitly empty list must never silently turn off pinning.
func ValidSPKIPins(endpoint string, pins []string) bool {
	if pins == nil {
		return true
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || len(pins) == 0 || len(pins) > 2 {
		return false
	}
	for i, pin := range pins {
		if _, err := agentpki.ValidateSPKIDigest(pin); err != nil || slices.Contains(pins[:i], pin) {
			return false
		}
	}
	return true
}

func (s MCPSource) transport() (*http.Transport, error) {
	if !ValidEndpoint(s.Endpoint) || !ValidSPKIPins(s.Endpoint, s.SPKIPins) {
		return nil, errUnavailable
	}
	tr := &http.Transport{MaxResponseHeaderBytes: 64 << 10, IdleConnTimeout: 90 * time.Second}
	if s.SPKIPins != nil {
		pins := slices.Clone(s.SPKIPins)
		// VerifyConnection runs after normal chain and hostname checks and
		// before the HTTP client sends the MCP bearer. Only pin the leaf.
		tr.TLSClientConfig = &tls.Config{VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !slices.Contains(pins, agentpki.SPKIDigest(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)) {
				return errUnavailable
			}
			return nil
		}}
	}
	return tr, nil
}

// MCPSession retains a private transport and MCP session for one enrollment.
// It holds no cursor, message text, callback or request context. The owner
// closes it on reload and when the authority slot ends. It is never persisted.
type MCPSession struct {
	mu     sync.Mutex
	reader *mcpReader
	closed bool
}

func (s *MCPSession) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.disconnect(context.Background())
}

func (s *MCPSession) disconnect(ctx context.Context) {
	if s.reader != nil {
		s.reader.close(ctx)
		s.reader.http.CloseIdleConnections()
		s.reader = nil
	}
}

func (s MCPSource) connect(ctx context.Context) (*mcpReader, error) {
	tr, err := s.transport()
	if err != nil || s.Token.IsEmpty() || s.ThreadID == "" {
		return nil, errUnavailable
	}
	s.Cursor, s.OnPage, s.OnRewind, s.Session = nil, nil, nil, nil
	s.SPKIPins = slices.Clone(s.SPKIPins)
	c := &mcpReader{source: s, http: &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	var init struct {
		Protocol string `json:"protocolVersion"`
	}
	err = c.rpc(ctx, "initialize", map[string]any{
		"protocolVersion": protocolVersion, "capabilities": struct{}{},
		"clientInfo": map[string]string{"name": "baxter", "version": "1"},
	}, &init)
	if err == nil && init.Protocol == protocolVersion {
		err = c.rpc(ctx, "notifications/initialized", struct{}{}, nil)
		if err == nil {
			return c, nil
		}
	}
	c.close(ctx)
	c.http.CloseIdleConnections()
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, context.DeadlineExceeded
	}
	return nil, errUnavailable
}

// A warm check makes one HTTP request for the changed tail. A cold read
// can require many pages, each still bounded by the individual RPC timeout.
func (s MCPSource) Turns(ctx context.Context) ([]convscope.Turn, error) {
	session := s.Session
	if session == nil {
		session = new(MCPSession)
		defer session.Close()
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if session.closed {
		return nil, errUnavailable
	}
	if c := session.reader; c != nil {
		old := c.source
		if old.Endpoint != s.Endpoint || old.ThreadID != s.ThreadID || !old.Token.Equal(s.Token) ||
			!slices.Equal(old.SPKIPins, s.SPKIPins) || (old.SPKIPins == nil) != (s.SPKIPins == nil) {
			return nil, errUnavailable
		}
	}
	// Even a warm read can discover it needs a full refresh. Give the
	// sequence the cold-read budget. Each RPC is still capped at 20s.
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	// Only an expired session can be reinitialized, once. Never continue a
	// partial snapshot in a different MCP session or reuse stale content.
	for retry := false; ; retry = true {
		reused := session.reader != nil
		if !reused {
			c, err := s.connect(ctx)
			if err != nil {
				return nil, err
			}
			session.reader = c
		}
		turns, err := readThread(ctx, s.ThreadID, func(ctx context.Context, args map[string]any) (threadPage, error) {
			start := time.Now()
			p, err := session.reader.page(ctx, args)
			if s.OnPage != nil {
				s.OnPage(time.Since(start))
			}
			return p, err
		}, s.Cursor, s.OnRewind)
		if err == nil {
			return turns, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !errors.Is(err, errSessionExpired) {
			return nil, err
		}
		session.reader.session = ""
		session.disconnect(ctx)
		if retry || !reused {
			return nil, errUnavailable
		}
	}
}

// Other threads cannot speak for this enrollment.
func (MCPSource) Subagents(context.Context) ([]convscope.Conversation, error) { return nil, nil }

type mcpReader struct {
	source  MCPSource
	http    *http.Client
	session string
	id      int
}

func (c *mcpReader) request(ctx context.Context, method string, data []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.source.Endpoint, bytes.NewReader(data))
	if err != nil {
		return nil, errUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+c.source.Token.Reveal())
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MCP-Protocol-Version", protocolVersion)
	if c.session != "" {
		req.Header.Set("Mcp-Session-Id", c.session)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errUnavailable
	}
	return resp, nil
}

func (c *mcpReader) close(ctx context.Context) {
	if c.session == "" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if resp, err := c.request(ctx, http.MethodDelete, nil); err == nil {
		resp.Body.Close()
	}
}

// T3 returns a single JSON-RPC response, with the tool's typed result in
// structuredContent. Ignore the parallel prose rendering entirely.
func (c *mcpReader) rpc(ctx context.Context, method string, params, dst any) (failure error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	defer func() {
		if failure != nil && ctx.Err() != nil {
			failure = ctx.Err()
		}
	}()
	req := map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
	if dst != nil {
		c.id++
		req["id"] = c.id
	}
	body, err := strictjson.Marshal(req)
	if err != nil {
		return errUnavailable
	}
	resp, err := c.request(ctx, http.MethodPost, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound && method == "tools/call" && c.session != "" {
		return errSessionExpired
	}
	if session := resp.Header.Get("Mcp-Session-Id"); session != "" {
		if len(session) > 1024 || method != "initialize" && session != c.session {
			return errUnavailable
		}
		c.session = session
	}
	if dst == nil {
		if resp.StatusCode != http.StatusAccepted {
			return errUnavailable
		}
		return nil
	}
	kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || kind != "application/json" {
		return errUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxThreadBytes+1))
	if err != nil || len(raw) > maxThreadBytes {
		return errUnavailable
	}
	var reply struct {
		Protocol string         `json:"jsonrpc"`
		ID       int            `json:"id"`
		Result   jsontext.Value `json:"result"`
		Error    jsontext.Value `json:"error"`
	}
	if strictjson.Unmarshal(raw, &reply) != nil || reply.Protocol != "2.0" || reply.ID != c.id || len(reply.Error) > 0 || strictjson.Unmarshal(reply.Result, dst) != nil {
		return errUnavailable
	}
	return nil
}

func (c *mcpReader) page(ctx context.Context, args map[string]any) (threadPage, error) {
	var result struct {
		Failed bool        `json:"isError"`
		Page   *threadPage `json:"structuredContent"`
	}
	err := c.rpc(ctx, "tools/call", map[string]any{"name": "t3_thread_read", "arguments": args}, &result)
	if err != nil {
		return threadPage{}, err
	}
	if result.Failed || result.Page == nil {
		return threadPage{}, errUnavailable
	}
	return *result.Page, nil
}
