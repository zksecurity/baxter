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
	tr := &http.Transport{MaxResponseHeaderBytes: 64 << 10}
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

// Each read has a private MCP session. Do not follow redirects, forward
// credentials to a proxy, or surface upstream bodies in denial messages.
func (s MCPSource) Turns(ctx context.Context) ([]convscope.Turn, error) {
	tr, err := s.transport()
	if err != nil || s.Token.IsEmpty() || s.ThreadID == "" {
		return nil, errUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c := &mcpReader{source: s, http: &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	defer c.http.CloseIdleConnections()
	defer c.close(ctx)
	var init struct {
		Protocol string `json:"protocolVersion"`
	}
	if err := c.rpc(ctx, "initialize", map[string]any{
		"protocolVersion": protocolVersion, "capabilities": struct{}{},
		"clientInfo": map[string]string{"name": "baxter", "version": "1"},
	}, &init); err != nil || init.Protocol != protocolVersion {
		return nil, errUnavailable
	}
	if err := c.rpc(ctx, "notifications/initialized", struct{}{}, nil); err != nil {
		return nil, err
	}
	return readThread(ctx, s.ThreadID, c.page)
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
func (c *mcpReader) rpc(ctx context.Context, method string, params, dst any) error {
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
	if err != nil || result.Failed || result.Page == nil {
		return threadPage{}, errUnavailable
	}
	return *result.Page, nil
}
