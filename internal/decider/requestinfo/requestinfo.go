// Package requestinfo describes a request of an agent for whoever decides it.
package requestinfo

import "encoding/json"

// RequestInfo is the minimal structured permission request being evaluated.
// For a secret that an agent stored, Target is its reference and Description
// what that agent wrote about it.
type RequestInfo struct {
	Operation   string          `json:"operation,omitempty"`
	Authority   string          `json:"authority,omitempty"`
	GraphQL     json.RawMessage `json:"graphql,omitempty"`
	Workflow    json.RawMessage `json:"workflow,omitempty"`
	Permission  string          `json:"permission"`
	Target      string          `json:"target,omitempty"`
	Branch      string          `json:"branch,omitempty"`
	Tag         string          `json:"tag,omitempty"`
	AllowDelete bool            `json:"allow_delete,omitempty"`
	AllowUpdate bool            `json:"allow_update,omitempty"`
	// PublicRepo records provider confirmation for this particular read.
	// It is never taken from an agent or a repository URL.
	PublicRepo bool `json:"public_repo,omitempty"`
	GitHubTarget
	Description        string `json:"description,omitempty"`
	AgentID            string `json:"agent_id"`
	HetznerScope       string `json:"hetzner_scope,omitempty"`
	CloudflareResource string `json:"cloudflare_resource,omitempty"`
	AWSResource        string `json:"aws_resource,omitempty"`
	AWSFunctionARN     string `json:"aws_function_arn,omitempty"`
	AWSRegion          string `json:"aws_region,omitempty"`
	// AWSService and AWSAction are of a request under aws:api, see aws.APIRequest.
	AWSService string `json:"aws_service,omitempty"`
	AWSAction  string `json:"aws_action,omitempty"`
	// Method and Path are of the HTTP request that Baxter forwards to an API, and
	// Command is what an SSH client runs. Only internal/convscope uses them.
	Method  string `json:"method,omitempty"`
	Path    string `json:"path,omitempty"`
	Command string `json:"command,omitempty"`
	// MCPArguments are those of a tool under mcp:call, see mcppolicy.Canonical.
	MCPArguments json.RawMessage `json:"mcp_arguments,omitempty"`
}

// GitHubTarget qualifies a write with the validated branches of a new PR,
// the issue or PR receiving a comment or edit, or the Actions run being rerun.
type GitHubTarget struct {
	Head   string `json:"head,omitempty"`
	Base   string `json:"base,omitempty"`
	Number string `json:"number,omitempty"`
	Jobs   string `json:"jobs,omitempty"`
}

// Workflow describes an operator-validated dispatch.
type Workflow struct {
	ID     string            `json:"id"`
	Ref    string            `json:"ref"`
	Inputs map[string]string `json:"inputs"`
}
