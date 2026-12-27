package credservice

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"time"

	"github.com/zksecurity/baxter/internal/enroll"
)

// memberState is what Baxter knows about a sub-identity while its certificate
// is valid. Everything it does runs with the session and grants of the agent at
// the top of its tree, so its use of a grant counts for that agent. This only
// ends its own work when it is removed or no longer renews its certificate.
type memberState struct {
	peer     enroll.Peer
	until    time.Time // the latest certificate ends
	lastSeen time.Time
	ctx      context.Context
	cancel   context.CancelFunc
	timer    *time.Timer
}

func (c *memoryCore) memberLocked(peer enroll.Peer, now time.Time) *memberState {
	name := peer.Member()
	if name == "" {
		return nil
	}
	m := c.members[name]
	if m == nil || !now.Before(m.until) {
		c.endMemberLocked(name)
		m = &memberState{}
		m.ctx, m.cancel = newGrantContext(c.baseCtx)
		if c.members == nil {
			c.members = make(map[string]*memberState)
		}
		c.members[name] = m
	}
	m.peer, m.lastSeen = peer, now
	if until := peer.Principal().NotAfter(); until.After(m.until) {
		m.until = until
		c.scheduleMemberEndLocked(name, m, now)
	}
	return m
}

func (c *memoryCore) scheduleMemberEndLocked(name string, m *memberState, now time.Time) {
	if m.timer != nil {
		m.timer.Stop()
	}
	m.timer = time.AfterFunc(max(0, m.until.Sub(now)), func() {
		c.mu.Lock()
		defer c.unlock()
		if c.closed || c.members[name] != m {
			return
		}
		if now := c.now().UTC(); now.Before(m.until) {
			c.scheduleMemberEndLocked(name, m, now)
			return
		}
		c.endMemberLocked(name)
		c.queueInfoLocked("sub_identity_expired", "sub_identity", name)
	})
}

func (s *sessionState) keepOwnLeafLocked(peer enroll.Peer) {
	if peer.Member() != "" {
		return
	}
	if leaf := peer.Principal().LeafDER(); !bytes.Equal(leaf, s.ownLeaf) {
		s.ownLeaf = leaf
		s.approvalsDirty.Store(true)
	}
}

// endMemberLocked cancels what a sub-identity is doing before it returns.
func (c *memoryCore) endMemberLocked(name string) {
	m := c.members[name]
	if m == nil {
		return
	}
	delete(c.members, name)
	m.timer.Stop()
	m.cancel()
	if s := c.active[m.peer.Principal().ID()]; s != nil {
		for _, b := range s.bearers {
			if b.member == name {
				c.removeBearerLocked(b)
			}
		}
	}
}

func (c *memoryCore) endMembersLocked(names map[string]bool) {
	for name := range names {
		c.endMemberLocked(name)
	}
}

func (c *memoryCore) pruneMembersLocked(now time.Time) {
	for name, m := range c.members {
		if !now.Before(m.until) || !m.peer.CurrentEnrollment() {
			c.endMemberLocked(name)
		}
	}
}

// bindMember ends ctx together with the sub-identity behind i, if any.
func (i Identity) bindMember(ctx context.Context) (context.Context, context.CancelFunc) {
	if i.member == nil {
		return ctx, func() {}
	}
	return BindContext(ctx, i.member.ctx)
}

// workUntil is how long work may go on that i starts now. That is until its
// certificate ends. A lease makes certificates so short that work goes on for
// as long as the identity renews them, which bindMember sees to.
func (i Identity) workUntil() time.Time {
	if i.peer.Leased() {
		return i.enrollmentExpiresAt
	}
	return i.principal().NotAfter()
}

// memberTimes returns until when a sub-identity has a valid certificate and
// when it was last seen, or zero times if it has none that Baxter has seen.
func (c *memoryCore) memberTimes(name string) (until, lastSeen time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if m := c.members[name]; m != nil && c.now().Before(m.until) {
		return m.until, m.lastSeen
	}
	return time.Time{}, time.Time{}
}

// workingMembers returns the agents that sub-identities with a valid
// certificate act for.
func (c *memoryCore) workingMembers() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	tops := make(map[string]bool)
	for _, m := range c.members {
		if c.now().Before(m.until) {
			tops[m.peer.Principal().Name()] = true
		}
	}
	return slices.Sorted(maps.Keys(tops))
}
