// Package logpolicy defines the gateway:logs permission, which lets an agent
// read Baxter's log.
package logpolicy

import (
	"fmt"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/grants/grantval"
)

// PermLogs names the permission for reading gateway or agent logs.
const PermLogs = "gateway:logs"

// Pair requests the entire gateway log.
func Pair() grantval.Pair {
	return grantval.Pair{Permission: PermLogs, Target: grantval.Target{Kind: grantval.TargetNone}}
}

// PermissionCapabilities describes gateway:logs for the capabilities
// permission list. Each call returns a new slice.
func PermissionCapabilities() []grantval.PermissionCapability {
	return []grantval.PermissionCapability{
		{
			Permission:   PermLogs,
			Description:  "Read one agent's log with bx logs --agent ID or the entire gateway log with bx logs",
			TargetFormat: "agent ID or empty for all agents",
			TargetKind:   grantval.CapabilityTargetKindOptional,
			TargetSyntax: "agent-id",
			TargetNote:   "Use the enrollment ID, independent of any display name.",
		},
	}
}

// ParsePair validates an enrollment name without looking it up. Logs can
// outlive the enrollment and requesting them must not reveal who exists.
func ParsePair(permission, rawTarget string) (grantval.Pair, error) {
	if rawTarget == "" {
		return Pair(), nil
	}
	if _, _, err := agentpki.ValidateName(rawTarget); err != nil {
		return grantval.Pair{}, fmt.Errorf("permission %q requires a valid agent ID", permission)
	}
	return grantval.Pair{Permission: PermLogs, Target: grantval.Target{Kind: grantval.TargetAgent, AgentID: rawTarget}}, nil
}
