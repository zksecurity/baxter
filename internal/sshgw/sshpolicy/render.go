package sshpolicy

// UILogFields lists safe fields for Git signing and the SSH relay.
var UILogFields = map[string][]string{
	"commit_signed":                 {"agent_id", "grant"},
	"tag_signed":                    {"agent_id", "grant"},
	"ssh_auth_rejected":             {"agent_id", "reason"},
	"ssh_box_channel":               {"agent_id", "grant", "operation", "exit_status", "reason"},
	"ssh_channel_denied":            {"agent_id", "operation"},
	"ssh_upstream_failed":           {"agent_id", "grant", "operation", "stage"},
	"ssh_upstream_request_rejected": {"agent_id", "grant", "operation"},
}
