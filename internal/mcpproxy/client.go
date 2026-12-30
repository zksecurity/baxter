// Package mcpproxy calls the tools of configured MCP servers for agents. Baxter is the MCP
// client: it writes each message itself, and passes none of an agent on.
package mcpproxy

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zksecurity/baxter/internal/mcpproxy/mcppolicy"
	"github.com/zksecurity/baxter/internal/mcpproxy/mcpwire"
	"github.com/zksecurity/baxter/internal/strictjson"
)

const (
	// catalogAge caps the lifetime of a catalog for one server configuration
	// and credential. A server can request a shorter lifetime.
	catalogAge = time.Minute
	// catalogTime limits finding out about a server, apart from the call itself.
	catalogTime  = 30 * time.Second
	maxPages     = 20
	maxOffered   = 2000
	maxCursor    = 4 << 10
	maxSchemaRef = 64
)

// Error is why a request failed, in words that an agent can see. It never has a credential.
type Error struct {
	Message string
	// Invalid means that the agent has to change its request.
	Invalid bool
}

func (e *Error) Error() string { return e.Message }

func failed(format string, args ...any) *Error { return &Error{Message: fmt.Sprintf(format, args...)} }
func invalid(format string, args ...any) *Error {
	return &Error{Message: fmt.Sprintf(format, args...), Invalid: true}
}

// Client reaches all configured servers. It keeps the definitions of their tools for a short
// time, and no MCP session. See version.go.
type Client struct {
	transport func(ca string) (*http.Transport, error)
	now       func() time.Time

	mu      sync.Mutex
	servers map[string]*server
}

// server is a configured server as it was last used.
type server struct {
	name string
	cfg  mcppolicy.ServerConfig
	http *http.Transport
	// turn is held to load the catalog, so that others wait for it.
	turn    chan struct{}
	catalog *catalog
}

// catalog has the enabled tools of a server, and the revision of MCP that it speaks.
type catalog struct {
	version string
	tools   []mcpwire.Tool
	details map[string]toolDetails
	until   time.Time
}

// New uses transport to connect to a server with this CA, or the system roots if it is empty.
func New(transport func(ca string) (*http.Transport, error)) *Client {
	return &Client{transport: transport, now: time.Now, servers: map[string]*server{}}
}

// Reset forgets all servers, such as after a new configuration.
func (c *Client) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.servers {
		s.http.CloseIdleConnections()
	}
	clear(c.servers)
}

func (c *Client) CloseIdleConnections() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.servers {
		s.http.CloseIdleConnections()
	}
}

// server returns the state for exactly this configuration, never that of an earlier one.
func (c *Client) server(name string, cfg mcppolicy.ServerConfig) (*server, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.servers[name]; s != nil {
		if s.cfg.Same(cfg) {
			return s, nil
		}
		s.http.CloseIdleConnections()
	}
	tr, err := c.transport(cfg.CA)
	if err != nil {
		return nil, failed("Baxter could not connect to the MCP server.")
	}
	s := &server{name: name, cfg: cfg, http: tr, turn: make(chan struct{}, 1)}
	c.servers[name] = s
	return s, nil
}

// List returns the enabled tools that the server offers.
func (c *Client) List(ctx context.Context, name string, cfg mcppolicy.ServerConfig) ([]mcpwire.Tool, error) {
	s, err := c.server(name, cfg)
	if err != nil {
		return nil, err
	}
	cat, err := c.load(ctx, s, nil)
	if err != nil {
		return nil, err
	}
	return slices.Clone(cat.tools), nil
}

// Call runs one tool with canonical arguments, once.
func (c *Client) Call(ctx context.Context, name string, cfg mcppolicy.ServerConfig, tool, arguments string) (*mcpwire.Result, error) {
	s, err := c.server(name, cfg)
	if err != nil {
		return nil, err
	}
	var stale *catalog
	for {
		cat, err := c.load(ctx, s, stale)
		if err != nil {
			return nil, err
		}
		details, ok := cat.details[tool]
		if !ok {
			return nil, invalid("The MCP server %s does not offer the tool %s.", name, tool)
		}
		headers, err := details.check(arguments)
		if err != nil {
			return nil, err
		}
		result, err := s.call(ctx, cat.version, tool, arguments, headers)
		// The server says that it did not run the tool, because the definitions or the
		// version are out of date. Nothing else is tried again: the tool could run twice.
		if refused, ok := errors.AsType[*rpcError](err); ok && stale == nil && (refused.code == codeHeaderMismatch || refused.code == codeUnsupportedVersion) {
			stale = cat
			continue
		}
		if err != nil {
			return nil, s.final(err)
		}
		return result, nil
	}
}

func (s *server) call(ctx context.Context, version, tool, arguments string, headers http.Header) (*mcpwire.Result, error) {
	conn, err := s.open(ctx, version)
	if err != nil {
		return nil, err
	}
	defer conn.close(ctx)
	raw, err := conn.request(ctx, "tools/call", tool, map[string]any{"name": tool, "arguments": jsontext.Value(arguments)}, headers)
	if err != nil {
		return nil, err
	}
	// Other fields, such as _meta, end here.
	var result mcpwire.Result
	if strictjson.Unmarshal(raw, &result) != nil {
		return nil, errRan("The MCP server sent an invalid result.")
	}
	if result.Content == nil {
		if len(result.StructuredContent) == 0 {
			return nil, errRan("The MCP server sent a result without content.")
		}
		result.Content = []jsontext.Value{}
	}
	for _, item := range result.Content {
		var block struct {
			Type string `json:"type"`
		}
		if strictjson.Unmarshal(item, &block) != nil || !slices.Contains([]string{"text", "image", "audio", "resource_link", "resource"}, block.Type) {
			return nil, errRan("The MCP server sent a result with content that Baxter does not support.")
		}
	}
	if s.leaks(raw) {
		return nil, errRan("Baxter withheld the result, as it contains the credential for the MCP server.")
	}
	return &result, nil
}

// errRan is for failures after the request was sent. The agent must know that a second try
// can repeat what the tool does.
func errRan(message string) *Error {
	return &Error{Message: message + " The tool may have run, so check before you call it again."}
}

// load returns the catalog, from the server if it is old or is the one that was refused.
func (c *Client) load(ctx context.Context, s *server, refused *catalog) (*catalog, error) {
	select {
	case s.turn <- struct{}{}:
		defer func() { <-s.turn }()
	case <-ctx.Done():
		return nil, failed("The request ended before Baxter reached the MCP server.")
	}
	if cat := s.catalog; cat != nil && cat != refused && c.now().Before(cat.until) {
		return cat, nil
	}
	s.catalog = nil
	ctx, cancel := context.WithTimeout(ctx, catalogTime)
	defer cancel()
	cat, err := s.discover(ctx, c.now())
	if err != nil {
		return nil, withoutRan(s.final(err)) // no tool runs here
	}
	s.catalog = cat
	return cat, nil
}

// Clamp before converting to a duration so an oversized hint cannot overflow.
func freshness(ms int64) time.Duration {
	return time.Duration(min(max(ms, 0), catalogAge.Milliseconds())) * time.Millisecond
}

// discover finds the protocol version and the tools of a server. We reuse
// the whole catalog only while discovery and every page are still fresh.
func (s *server) discover(ctx context.Context, started time.Time) (*catalog, error) {
	version, age, err := s.version(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := s.open(ctx, version)
	if err != nil {
		return nil, err
	}
	defer conn.close(ctx)
	cat := &catalog{version: conn.version, details: map[string]toolDetails{}}
	offered := map[string]int{}
	params, cursors := map[string]any{}, map[string]bool{}
	for range maxPages {
		raw, err := conn.request(ctx, "tools/list", "", params, nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			Tools []jsontext.Value `json:"tools"`
			Next  *string          `json:"nextCursor"`
			TTL   int64            `json:"ttlMs"`
		}
		if strictjson.Unmarshal(raw, &page) != nil || page.Tools == nil {
			return nil, failed("The MCP server sent an invalid list of tools.")
		}
		if s.leaks(raw) {
			return nil, failed("Baxter withheld the list of tools, as it contains the credential for the MCP server.")
		}
		if cat.version == Modern {
			age = min(age, freshness(page.TTL))
		}
		for _, item := range page.Tools {
			var tool mcpwire.Tool
			if strictjson.Unmarshal(item, &tool) != nil || !s.cfg.Allows(tool.Name) {
				continue // no other tool depends on it
			}
			if offered[tool.Name]++; offered[tool.Name] > 1 {
				continue
			}
			details, ok := parseSchema(tool.InputSchema, cat.version == Modern)
			if !ok {
				continue
			}
			cat.tools, cat.details[tool.Name] = append(cat.tools, tool), details
		}
		if len(cursors) > maxPages || len(offered) > maxOffered {
			break
		}
		if page.Next == nil {
			// Two definitions with one name: nobody knows which one a call is for.
			cat.tools = slices.DeleteFunc(cat.tools, func(t mcpwire.Tool) bool { return offered[t.Name] > 1 })
			for name, n := range offered {
				if n > 1 {
					delete(cat.details, name)
				}
			}
			cat.until = started.Add(age)
			return cat, nil
		}
		if len(*page.Next) > maxCursor || cursors[*page.Next] {
			break
		}
		cursors[*page.Next] = true
		params = map[string]any{"cursor": *page.Next}
	}
	return nil, failed("The MCP server has too many tools or an endless list.")
}

// withoutRan removes the warning about a tool from a request that runs none.
func withoutRan(err error) error {
	if e, ok := errors.AsType[*Error](err); ok {
		message, _, _ := strings.Cut(e.Message, " The tool may have run")
		return &Error{Message: message, Invalid: e.Invalid}
	}
	return err
}
