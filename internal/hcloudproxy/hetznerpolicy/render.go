package hetznerpolicy

// UILogFields maps Hetzner proxy audit event names allowlisted on the status
// page's /log to their safe, non-target UI attributes.
var UILogFields = map[string][]string{
	"hcloud_post_dispatch_scope_mismatch": {"agent_id", "grant", "alert"},
	"hcloud_project_mismatch":             {"agent_id", "grant", "status", "alert"},
	"hcloud_proxy_denied":                 {"agent_id", "grant", "status", "reason"},
	"hcloud_proxy_panic":                  {},
	"hcloud_proxy_request":                {"agent_id", "grant", "status"},
}
