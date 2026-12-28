package secretpolicy

// UILogFields maps secret delivery and forwarding proxy audit event names
// allowlisted on the status page's /log to their safe, non-secret UI
// attributes; low-level upgrade/stream lifecycle events are not shown.
var UILogFields = map[string][]string{
	"raw_redeemed":               {"agent_id", "grant"},
	"token_destination_mismatch": {"agent_id", "grant", "status", "alert"},
	"token_proxy_denied":         {"agent_id", "grant", "status", "reason"},
	"token_proxy_panic":          {},
	"token_proxy_request":        {"agent_id", "grant", "status"},
}
