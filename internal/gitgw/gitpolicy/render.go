package gitpolicy

// UILogFields maps git Baxter audit event names allowlisted on the status
// page's /log to their safe, non-target UI attributes. The SSH refusal events
// the git transport shares with Baxter stay in the core list.
var UILogFields = map[string][]string{
	"gitlab_repo_check_failed": {"agent_id"},
	"git_op":                   {"agent_id", "grant", "direction", "result", "exit_status", "reason"},
	"git_relay_failed":         {"agent_id", "grant", "direction", "exit_status", "reason"},
}
