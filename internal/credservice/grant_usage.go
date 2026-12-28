package credservice

import (
	"errors"
	"time"
)

func (g *grantState) lastActivity() time.Time {
	if last := g.lastUsedAt.at(); last.After(g.approvedAt) {
		return last
	}
	return g.approvedAt
}

// A grant with a live operation, stream, signature delivery or bearer
// cannot be reclaimed while making room for the next operation.
func (c *memoryCore) grantInUseLocked(s *sessionState, g *grantState) bool {
	if g.holds > 0 || hasBoundRequests(g.ctx) || len(g.signDeliveries) > 0 || g.cfUse != nil {
		return true
	}
	for _, b := range s.bearers {
		if b.grant == g || (b.grant == nil && b.audience.project != "" && matchesHetznerProject(g, b.audience.project)) {
			return true
		}
	}
	return false
}

func (s *sessionState) grantCount() int { return len(s.grants) }

var errCloudflareResolve = errors.New("cloudflare target needs resolving")
