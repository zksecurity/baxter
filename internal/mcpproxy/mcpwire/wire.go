// Package mcpwire is what bx and Baxter say to each other about MCP. It is not MCP: an agent
// names a server, a tool and its arguments, and nothing else reaches Baxter.
package mcpwire

import (
	"encoding/json/jsontext"
	"time"
)

const (
	RouteList = "/gw/v1/mcp/list"
	RouteCall = "/gw/v1/mcp/call"

	// CallTimeout is how long Baxter waits for a server, after the access was decided.
	CallTimeout = 5 * time.Minute
	// MaxRequest leaves room for how a client writes the arguments.
	MaxRequest = 1 << 20
	// MaxResponse limits a result or a list of tools.
	MaxResponse = 4 << 20
)

type ListRequest struct {
	Server string `json:"server"`
}

type ListResponse struct {
	Tools []Tool `json:"tools"`
}

// Tool is a definition as the server wrote it, without its icons and metadata.
type Tool struct {
	Name         string         `json:"name"`
	Title        string         `json:"title,omitzero"`
	Description  string         `json:"description,omitzero"`
	InputSchema  jsontext.Value `json:"inputSchema"`
	OutputSchema jsontext.Value `json:"outputSchema,omitzero"`
	Annotations  jsontext.Value `json:"annotations,omitzero"`
}

type CallRequest struct {
	Server    string         `json:"server"`
	Tool      string         `json:"tool"`
	Arguments jsontext.Value `json:"arguments,omitzero"`
}

// Result is that of a tool, without metadata of the server.
type Result struct {
	Content           []jsontext.Value `json:"content"`
	StructuredContent jsontext.Value   `json:"structuredContent,omitzero"`
	IsError           bool             `json:"isError,omitzero"`
}
