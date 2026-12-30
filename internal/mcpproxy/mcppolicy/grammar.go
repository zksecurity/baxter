package mcppolicy

import (
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/zksecurity/baxter/internal/grants/grantval"
)

const (
	PermList = "mcp:list"
	PermCall = "mcp:call"
)

func IsPermission(permission string) bool { return permission == PermList || permission == PermCall }

var errTarget = errors.New("mcp:list takes a server, and mcp:call takes server/tool")

// ParsePair reads tracker for mcp:list and tracker/create_issue for mcp:call.
func ParsePair(permission, target string) (grantval.Pair, error) {
	server, tool, named := strings.Cut(target, "/")
	if !IsPermission(permission) || !ValidServerName(server) || named != (permission == PermCall) || named && !ValidToolName(tool) {
		return grantval.Pair{}, errTarget
	}
	return grantval.Pair{Permission: permission, Target: grantval.Target{Kind: grantval.TargetMCP, MCPServer: server, MCPTool: tool}}, nil
}

func PermissionCapabilities() []grantval.PermissionCapability {
	return []grantval.PermissionCapability{{
		Permission:   PermList,
		Description:  "List the tools of a configured MCP server that the operator enabled.",
		TargetFormat: "SERVER",
		TargetKind:   grantval.CapabilityTargetKindRequired,
		TargetSyntax: "<server>",
	}, {
		Permission:   PermCall,
		Description:  "Call one tool of a configured MCP server with these arguments. Baxter's credential is used, and the tool can change data there.",
		TargetFormat: "SERVER/TOOL",
		TargetKind:   grantval.CapabilityTargetKindRequired,
		TargetSyntax: "<server>/<tool>",
	}}
}

// Capability is what an agent can see of a configured server.
type Capability struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Tools       []string `json:"tools"`
}

func Capabilities(servers map[string]ServerConfig) []Capability {
	var out []Capability
	for _, name := range slices.Sorted(maps.Keys(servers)) {
		out = append(out, Capability{Name: name, Description: servers[name].Description, Tools: slices.Clone(servers[name].Tools)})
	}
	return out
}

// UILogFields lets the operator see which tool an agent called. This event never has the arguments.
var UILogFields = map[string][]string{
	"mcp_request": {"agent_id", "grant", "permission", "target", "status"},
}
