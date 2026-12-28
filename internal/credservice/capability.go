package credservice

import (
	"time"

	"github.com/zksecurity/baxter/internal/config"
)

// through, and the target the request gave it.
type CapabilityRefView struct {
	Name   string `json:"name"`
	Target string `json:"target,omitempty"`
}

func capabilityRefView(ref config.CapabilityRef) *CapabilityRefView {
	if ref.IsZero() {
		return nil
	}
	return &CapabilityRefView{Name: ref.Name, Target: ref.Target}
}

// CapabilityDescription describes a capability an agent can request: its
// name, description, the target a request names (OWNER/REPO, or none) and
// the pairs it expands to, with {repo} and {agent} as configured.
type CapabilityDescription struct {
	Name                   string   `json:"name"`
	Description            string   `json:"description"`
	TargetFormat           string   `json:"target_format,omitempty"`
	Pairs                  []string `json:"pairs"`
	AvailabilityUnverified bool     `json:"availability_unverified,omitzero"`
}

// CapabilityAccess is an agent's access from one capability on one target:
// the grants requested through it, or standing access that covers every
// pair it expands to. Partial is set when some of its pairs are no longer
// covered, for example after one grant was revoked or released. ExpiresAt
// and Deadline are the earliest among its live grants.
type CapabilityAccess struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description,omitempty"`
	Target      string                 `json:"target,omitempty"`
	Standing    bool                   `json:"standing,omitempty"`
	Partial     bool                   `json:"partial,omitempty"`
	ExpiresAt   *time.Time             `json:"expires_at,omitzero"`
	Deadline    *time.Time             `json:"deadline,omitzero"`
	Pairs       []CapabilityAccessPair `json:"pairs"`
	// GrantIDs are the grants requested through the capability.
	GrantIDs []string `json:"-"`
	// DefID identifies the issued capability definition for internal UI grouping.
	DefID string `json:"-"`
}

// CapabilityAccessPair is one pair of a capability and whether it is live:
// covered by a grant, or by standing access.
type CapabilityAccessPair struct {
	Permission string `json:"permission"`
	Target     string `json:"target,omitempty"`
	Live       bool   `json:"live"`
	Standing   bool   `json:"standing,omitempty"`
	GrantID    string `json:"grant_id,omitempty"`
}
