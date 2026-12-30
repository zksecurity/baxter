package mcpproxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/strictjson"
)

// Modern is the revision in which each request stands alone.
const Modern = "2026-07-28"

// legacyVersions start with a handshake and can have a session. The first is offered.
var legacyVersions = []string{"2025-11-25", "2025-06-18"}

const clientName = "baxter"

var clientInfo = map[string]string{"name": clientName, "version": "1"}

// version finds out what the server speaks. The operator configured the server, and nothing
// that an agent sends has a part in this.
func (s *server) version(ctx context.Context) (string, time.Duration, error) {
	probe := &conn{server: s, version: Modern}
	raw, err := probe.request(ctx, "server/discover", "", map[string]any{}, nil)
	var supported []string
	age := catalogAge // servers before server/discover have no freshness hints
	refused, isRPC := errors.AsType[*rpcError](err)
	status, isStatus := errors.AsType[*statusError](err)
	switch {
	case err == nil:
		var found struct {
			Versions []string `json:"supportedVersions"`
			TTL      int64    `json:"ttlMs"`
		}
		if strictjson.Unmarshal(raw, &found) == nil {
			supported = found.Versions
			age = freshness(found.TTL)
		}
	case isRPC && refused.code == codeUnsupportedVersion:
		supported = refused.supported
	case isRPC && (refused.code == codeHeaderMismatch || refused.code == codeMissingCapability):
		return "", 0, refused // it knows this revision, so it is no older server
	case isStatus:
		// An older server can answer an unknown request with nearly anything, but these are
		// about the credential, the URL or a server that is down.
		if code := status.status; code == http.StatusUnauthorized || code == http.StatusForbidden || code == http.StatusTooManyRequests ||
			code >= 300 && code < 400 || code > http.StatusNotImplemented {
			return "", 0, status
		}
	case !isRPC && ctx.Err() == nil && err == error(errInvalid):
	case !isRPC:
		return "", 0, err
	}
	if supported == nil {
		return legacyVersions[0], age, nil
	}
	for _, version := range append([]string{Modern}, legacyVersions...) {
		if slices.Contains(supported, version) {
			return version, age, nil
		}
	}
	return "", 0, failed("The MCP server supports the protocol versions %s. Baxter supports %s, %s.",
		versionsText(supported), Modern, strings.Join(legacyVersions, ", "))
}

// open starts an exchange. With an older version that is a new session, which ends with the
// operation. So agents never share one, and none outlives the access that it was made for.
func (s *server) open(ctx context.Context, version string) (*conn, error) {
	c := &conn{server: s, version: version}
	if version == Modern {
		return c, nil
	}
	raw, err := c.request(ctx, "initialize", "", map[string]any{
		"protocolVersion": version, "capabilities": struct{}{}, "clientInfo": clientInfo,
	}, nil)
	if err != nil {
		return nil, c.notStarted(err)
	}
	var init struct {
		Version string `json:"protocolVersion"`
	}
	if strictjson.Unmarshal(raw, &init) != nil || !slices.Contains(legacyVersions, init.Version) {
		c.close(ctx)
		return nil, failed("The MCP server supports the protocol versions %s. Baxter supports %s, %s.",
			versionsText([]string{init.Version}), Modern, strings.Join(legacyVersions, ", "))
	}
	c.version = init.Version
	body, _ := strictjson.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	resp, err := c.send(ctx, "notifications/initialized", "", body, nil)
	if err != nil {
		return nil, c.notStarted(err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		c.close(ctx)
		return nil, c.notStarted(&statusError{resp.StatusCode})
	}
	return c, nil
}

// notStarted is why there is no session. No tool ran.
func (c *conn) notStarted(err error) error {
	return withoutRan(c.final(err)) // no *rpcError, which could be for a retry
}

// start notes the session that initialize made.
func (c *conn) start(ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	id := ids[0]
	if len(ids) > 1 || id == "" || len(id) > 1024 || strings.ContainsFunc(id, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return failed("The MCP server sent an invalid session ID.")
	}
	c.session = id
	return nil
}

// close ends the session, unless the access has ended: then nothing more is sent.
func (c *conn) close(ctx context.Context) {
	if c.session == "" || ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if resp, err := c.send(ctx, "", "", nil, nil); err == nil {
		resp.Body.Close()
	}
}
