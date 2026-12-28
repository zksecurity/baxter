package cloudflare

// UILogFields maps Cloudflare token lifecycle and mismatch audit event names
// allowlisted on the status page's /log to their safe, non-target UI
// attributes; background retry and orphan-sweep diagnostics are omitted.
var UILogFields = map[string][]string{
	"cloudflare_disabled":                    {},
	"cloudflare_egress_unrestricted":         {},
	"cloudflare_resource_mismatch":           {"agent_id", "grant", "bearer_id", "alert"},
	"cloudflare_token_condition_unconfirmed": {"agent_id", "grant"},
	"cloudflare_token_delete_abandoned":      {"agent_id", "grant", "reason"},
	"cloudflare_token_deleted":               {"agent_id", "grant", "reason"},
	"cloudflare_token_extended":              {"agent_id", "grant", "expires_on"},
	"cloudflare_token_mint_failed":           {"agent_id", "grant"},
	"cloudflare_token_minted":                {"agent_id", "grant", "expires_on"},
}
