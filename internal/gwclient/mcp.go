package gwclient

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"net/http"

	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/mcpproxy/mcpwire"
)

// MCPServer asks Baxter for the tools of one configured MCP server. Each request opens the
// enrollment of the workspace again, as each bx command does. So a process that runs for days
// uses the current certificate, and nothing of one identity is left for another.
type MCPServer struct {
	Options SessionOptions
	Name    string
}

func (s MCPServer) List(ctx context.Context) ([]mcpwire.Tool, error) {
	var out mcpwire.ListResponse
	err := s.post(ctx, mcpwire.RouteList, mcpwire.ListRequest{Server: s.Name}, &out)
	return out.Tools, err
}

func (s MCPServer) Call(ctx context.Context, tool string, arguments jsontext.Value) (*mcpwire.Result, error) {
	var out mcpwire.Result
	if err := s.post(ctx, mcpwire.RouteCall, mcpwire.CallRequest{Server: s.Name, Tool: tool, Arguments: arguments}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s MCPServer) post(ctx context.Context, route string, in, out any) error {
	opts := s.Options
	opts.Mode = CallModeWrapper
	session, err := OpenGatewaySession(ctx, opts)
	if err != nil {
		return errors.New(FormatClientError(err))
	}
	defer session.Close()
	client := *session.HTTPClient
	client.Timeout = enrollproto.PolicyResponseTimeout + mcpwire.CallTimeout
	err = session.doJSONRequest(ctx, &client, http.MethodPost, session.Endpoint.Origin.Canonical+route, in, mcpwire.MaxResponse+64<<10, out)
	if err == nil {
		return nil
	}
	text := FormatClientError(err)
	if api, ok := errors.AsType[*RemoteAPIError](err); ok {
		text = withGrantHint(text, api)
	} else if route == mcpwire.RouteCall && !IsAuthenticationError(err) {
		// Baxter did not answer, so nobody knows how far it got.
		text += ". The tool may have run, so check before you call it again"
	}
	return errors.New(text)
}
