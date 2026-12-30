package mcpproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/mcpproxy/mcpwire"
	"github.com/zksecurity/baxter/internal/strictjson"
	"github.com/zksecurity/baxter/internal/termtext"
)

// Error codes of MCP 2026-07-28. Baxter only needs those that say that nothing was done.
const (
	codeHeaderMismatch     = -32020
	codeMissingCapability  = -32021
	codeUnsupportedVersion = -32022
)

const (
	maxErrorBody    = 64 << 10
	maxErrorMessage = 400
)

// rpcError is an error response of the server.
type rpcError struct {
	code    int64
	message string
	// supported are the versions that the server names for codeUnsupportedVersion.
	supported []string
}

func (e *rpcError) Error() string { return "MCP error " + strconv.FormatInt(e.code, 10) }

// statusError is an HTTP failure without a JSON-RPC error.
type statusError struct{ status int }

func (e *statusError) Error() string { return "HTTP " + strconv.Itoa(e.status) }

// explain gives an agent what the server says about an error, unless that has the credential.
func (s *server) explain(e *rpcError) *Error {
	message := strings.TrimSpace(termtext.EscapeDisplayName(e.message))
	if len(message) > maxErrorMessage {
		message = strings.ToValidUTF8(message[:maxErrorMessage], "") + "..."
	}
	if message == "" || s.hasToken(e.message) {
		return failed("The MCP server refused the request with the error %d.", e.code)
	}
	return failed("The MCP server refused the request with the error %d: %s", e.code, message)
}

// final gives an error that an agent can see.
func (s *server) final(err error) error {
	if refused, ok := errors.AsType[*rpcError](err); ok {
		return s.explain(refused)
	}
	if status, ok := errors.AsType[*statusError](err); ok {
		return explainStatus(status.status)
	}
	return err
}

// conn is one exchange with a server. It belongs to one operation of one agent.
type conn struct {
	*server
	version string
	session string // only of a server with an older version
	id      int64
}

// send posts one message. The transport follows no redirect and keeps no cookie, so the
// credential only goes to the configured URL.
func (c *conn) send(ctx context.Context, method, name string, body []byte, extra http.Header) (*http.Response, error) {
	verb := http.MethodPost
	if body == nil {
		verb = http.MethodDelete
	}
	req, err := http.NewRequestWithContext(ctx, verb, c.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return nil, failed("Baxter could not write a request for the MCP server.")
	}
	for name, values := range extra {
		req.Header[name] = values
	}
	req.Header.Set("User-Agent", clientName)
	req.Header.Set("Accept", "application/json, text/event-stream")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != "initialize" { // it agrees on the version
		req.Header.Set("MCP-Protocol-Version", c.version)
	}
	if c.version == Modern {
		req.Header.Set("Mcp-Method", method)
		if name != "" {
			req.Header.Set("Mcp-Name", name)
		}
	}
	if c.session != "" {
		req.Header.Set("Mcp-Session-Id", c.session)
	}
	if name, value := c.cfg.Credential(); name != "" {
		req.Header.Set(name, value)
	}
	if ctx.Err() != nil { // look at it last, see credservice.BindContext
		return nil, failed("The request ended before Baxter reached the MCP server.")
	}
	resp, err := c.http.RoundTrip(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, errRan("The request to the MCP server was stopped or took too long.")
		}
		return nil, errRan("Baxter could not reach the MCP server or lost the connection.")
	}
	return resp, nil
}

// request sends a JSON-RPC request and returns its result. The error can be an *rpcError.
func (c *conn) request(ctx context.Context, method, name string, params map[string]any, extra http.Header) (jsontext.Value, error) {
	c.id++
	if c.version == Modern {
		params["_meta"] = map[string]any{
			"io.modelcontextprotocol/protocolVersion": c.version,
			"io.modelcontextprotocol/clientInfo":      clientInfo,
			// So a server cannot ask for anything on the way.
			"io.modelcontextprotocol/clientCapabilities": struct{}{},
		}
	}
	body, err := strictjson.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params})
	if err != nil {
		return nil, failed("Baxter could not write a request for the MCP server.")
	}
	resp, err := c.send(ctx, method, name, body, extra)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if method == "initialize" {
		if err := c.start(resp.Header.Values("Mcp-Session-Id")); err != nil {
			return nil, err
		}
	}
	kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" && encoding != "identity" {
		return nil, errRan("The MCP server sent a compressed response, which Baxter did not ask for.")
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && kind == "application/json" {
			raw, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody+1))
			if err == nil && len(raw) <= maxErrorBody {
				if _, err := c.response(raw); err != nil {
					if refused, ok := errors.AsType[*rpcError](err); ok {
						return nil, refused
					}
				}
			}
		}
		return nil, &statusError{resp.StatusCode}
	}
	switch kind {
	case "application/json":
		raw, err := io.ReadAll(io.LimitReader(resp.Body, mcpwire.MaxResponse+1))
		if err != nil {
			return nil, c.lost(ctx)
		}
		if len(raw) > mcpwire.MaxResponse {
			return nil, errTooLarge
		}
		result, err := c.response(raw)
		if err == nil && result == nil {
			return nil, errInvalid
		}
		return result, err
	case "text/event-stream":
		return c.events(ctx, resp.Body)
	}
	return nil, errRan("The MCP server sent a response that is not MCP.")
}

var (
	errTooLarge = errRan("The response of the MCP server exceeds 4 MiB.")
	errInvalid  = errRan("The MCP server sent an invalid response.")
)

func (c *conn) lost(ctx context.Context) error {
	if ctx.Err() != nil {
		return errRan("The request to the MCP server was stopped or took too long.")
	}
	return errRan("The MCP server ended the connection before the result.")
}

// events reads messages until the response. The end of the stream loses it: Baxter does not
// resume a stream.
func (c *conn) events(ctx context.Context, body io.Reader) (jsontext.Value, error) {
	limited := &io.LimitedReader{R: body, N: 2 * mcpwire.MaxResponse}
	in := bufio.NewReader(limited)
	var data []byte
	first := true
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			if limited.N <= 0 {
				return nil, errTooLarge
			}
			return nil, c.lost(ctx) // an event without its empty line is not complete
		}
		line = bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		if first {
			line, first = bytes.TrimPrefix(line, []byte("\ufeff")), false
		}
		if len(line) > 0 {
			if len(data)+len(line) > mcpwire.MaxResponse {
				return nil, errTooLarge
			}
			field, value, _ := bytes.Cut(line, []byte(":"))
			if string(field) == "data" {
				data = append(append(data, bytes.TrimPrefix(value, []byte(" "))...), '\n')
			}
			continue
		}
		if data = bytes.TrimSuffix(data, []byte("\n")); len(data) == 0 {
			continue // such as the first event of 2025-11-25, for a client that resumes
		}
		result, err := c.response(data)
		if err != nil || result != nil {
			return result, err
		}
		data = data[:0]
	}
}

// response reads one message. The result is nil for a notification.
func (c *conn) response(raw []byte) (jsontext.Value, error) {
	var m struct {
		Version string         `json:"jsonrpc"`
		ID      jsontext.Value `json:"id"`
		Method  *string        `json:"method"`
		Result  jsontext.Value `json:"result"`
		Error   *struct {
			Code    int64  `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if strictjson.Unmarshal(raw, &m) != nil || m.Version != "2.0" {
		return nil, errInvalid
	}
	if m.Method != nil {
		if m.ID != nil && (*m.Method != "ping" || c.version == Modern) {
			return nil, errRan("The MCP server asked the client for something while it ran the tool. Baxter does not support that.")
		}
		return nil, nil
	}
	if m.Error != nil {
		// Without an ID it is about a request that the server could not read.
		if m.ID != nil && string(m.ID) != "null" && string(m.ID) != strconv.FormatInt(c.id, 10) || m.Result != nil {
			return nil, errInvalid
		}
		refused := &rpcError{code: m.Error.Code, message: m.Error.Message}
		if refused.code == codeUnsupportedVersion {
			var data struct {
				Error struct {
					Data struct {
						Supported []string `json:"supported"`
					} `json:"data"`
				} `json:"error"`
			}
			if strictjson.Unmarshal(raw, &data) == nil {
				refused.supported = data.Error.Data.Supported
			}
		}
		return nil, refused
	}
	if string(m.ID) != strconv.FormatInt(c.id, 10) || m.Result.Kind() != jsontext.KindBeginObject {
		return nil, errInvalid
	}
	var result struct {
		Type *string `json:"resultType"`
	}
	if strictjson.Unmarshal(m.Result, &result) != nil {
		return nil, errInvalid
	}
	switch {
	case result.Type == nil || *result.Type == "complete":
		return m.Result, nil
	case *result.Type == "input_required":
		return nil, failed("The MCP server needs more input from the user to run this tool. Baxter does not support that.")
	}
	return nil, errRan("The MCP server sent a type of result that Baxter does not support.")
}

// explainStatus is for a request that no other protocol version can help.
func explainStatus(status int) *Error {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return failed("The MCP server refused Baxter's credential (HTTP %d). Ask the operator to check it.", status)
	case status == http.StatusTooManyRequests:
		return failed("The MCP server limits the rate of requests. Try again later.")
	case status >= 300 && status < 400:
		return failed("The MCP server redirected the request. Baxter does not follow it. Ask the operator to check the URL.")
	case status >= 500:
		return errRan("The MCP server failed (HTTP " + strconv.Itoa(status) + ").")
	}
	return failed("The MCP server refused the request (HTTP %d).", status)
}

func (s *server) hasToken(text string) bool {
	return !s.cfg.Token.IsEmpty() && strings.Contains(text, s.cfg.Token.Reveal())
}

// leaks reports whether a string in raw has the credential, however it is escaped. It is for
// servers that repeat a request in an answer. A server that hides it on purpose already has it.
func (s *server) leaks(raw jsontext.Value) bool {
	if s.cfg.Token.IsEmpty() {
		return false
	}
	d := jsontext.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := d.ReadToken()
		if err != nil {
			return !errors.Is(err, io.EOF)
		}
		if token.Kind() == jsontext.KindString && s.hasToken(token.String()) {
			return true
		}
	}
}

func isVersion(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}

func versionsText(versions []string) string {
	known := slices.DeleteFunc(slices.Clone(versions), func(v string) bool { return !isVersion(v) })
	if len(known) == 0 || len(known) > 10 {
		return "none that Baxter knows"
	}
	return strings.Join(known, ", ")
}
