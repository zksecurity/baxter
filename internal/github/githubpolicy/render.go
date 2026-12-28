package githubpolicy

// UILogFields maps GitHub audit event names allowlisted on the status page's
// /log to their safe, non-target UI attributes.
var UILogFields = map[string][]string{
	"github_proxy_request":          {"agent_id", "grant", "status", "result"},
	"github_graphql_error":          {"agent_id", "grant", "tool"},
	"github_repo_check_failed":      {"agent_id", "reason"},
	"github_repo_identity_mismatch": {"agent_id"},
	"github_tool_call":              {"agent_id", "grant", "tool", "status", "code"},
	"github_tool_denied":            {"agent_id", "grant", "tool", "reason"},
}
