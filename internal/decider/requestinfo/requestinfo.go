// Package requestinfo describes a request of an agent for whoever decides it.
package requestinfo

import (
	"encoding/json"
	"strings"
)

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
	// Kubernetes is of a request to the cluster in Target, see internal/kube.
	Kubernetes Kubernetes `json:"kubernetes,omitzero"`
	// Method and Path are of the HTTP request that Baxter forwards to an API, and
	// Command is what an SSH client runs. Only internal/convscope uses them.
	Method  string `json:"method,omitempty"`
	Path    string `json:"path,omitempty"`
	Command string `json:"command,omitempty"`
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

// Kubernetes describes one API request as Kubernetes itself authorizes it. It is
// comparable. Baxter derives it from the method, path and query it forwards.
type Kubernetes struct {
	// Discovery is set for a description of the API itself, without the other fields.
	Discovery bool `json:"discovery,omitempty"`
	// Namespace is empty for a cluster-wide request: an object outside of all
	// namespaces, or a list across them.
	Namespace string `json:"namespace,omitempty"`
	Verb      string `json:"verb,omitempty"`
	// Resource is written as in an RBAC rule, with its API group, such as pods,
	// pods/log, deployments.apps or deployments.apps/scale.
	Resource string `json:"resource,omitempty"`
	// Name is empty if the request is for all objects, or creates one.
	Name string `json:"name,omitempty"`
}

// String is for people.
func (k Kubernetes) String() string {
	if k.Discovery {
		return "discover the API"
	}
	parts := []string{k.Verb, k.Resource}
	if k.Name != "" {
		parts = append(parts, k.Name)
	}
	if k.Namespace == "" {
		return strings.Join(append(parts, "cluster-wide"), " ")
	}
	return strings.Join(append(parts, "in namespace", k.Namespace), " ")
}
