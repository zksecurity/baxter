package credservice

import (
	"context"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/hcloudproxy/hetznerpolicy"
)

// opens reports whether g is an opened grant. Under an intent, an agent can have a bearer for an
// API before anything is decided. The grant behind it allows nothing: no lookup finds it, as it
// is for no call (see allowsCall), and whoever serves the bearer has to call decideCallLocked.
func (g *grantState) opens() bool { return g.operation.call.opens }

// openGrantLocked returns an opened grant for pair, if a policy under an intent of s decides about
// such requests. Otherwise it returns nil.
func (c *memoryCore) openGrantLocked(s *sessionState, pair grants.Pair, cloudflareResource string, now time.Time) (*grantState, error) {
	byPolicy := s != nil && c.cfg.ClientPolicy(s.client) != ""
	if s == nil || len(s.intentOrder) == 0 && !byPolicy {
		return nil, nil
	}
	terms := termsFor(s, pair)
	spec, err := parseGrantSpec("default", nil, c.cfg.GrantLifetime(terms))
	if err != nil {
		return nil, nil
	}
	ps := pairWithSpec{
		operation: toolOperation{call: call{opens: true}}, pair: pair, spec: spec, branchPrefix: s.principal.BranchPrefix(),
		agentName: s.principal.Name(), client: s.client, cloudflareResource: cloudflareResource,
	}
	if byPolicy {
		return c.grantByPolicyLocked(s, nil, ps, repoBinding{}, now)
	}
	it, pol, _, clamped, _ := c.findEligibleIntentLocked(s, terms, ps, now)
	if it == nil || pol.Method != config.AutoMethodAuto {
		if it := c.policyForLocked(s, pair); it != nil {
			return c.grantByPolicyLocked(s, it, ps, repoBinding{}, now)
		}
		return nil, nil
	}
	ps.spec = clamped
	c.makeRoomForPolicyGrantLocked(s)
	if s.grantCount()+1 > maxLiveGrantsPerIdentity {
		return nil, errLiveGrantLimit
	}
	id, err := generateRandomID("gr_")
	if err != nil {
		return nil, err
	}
	return c.installAutoIntentGrantLocked(s, ps, repoBinding{}, id, autoDecisionGrantMeta{
		intentID: it.id, intentApprover: it.approvedBy, approverGroups: it.approverGroups,
		approverIssuer: it.approverIssuer, approverSub: it.approverSub,
	}, now), nil
}

// decideCallLocked returns the grant that allows the request in ctx (see WithRequest), or an error.
// It may release and take c.mu.
func (c *memoryCore) decideCallLocked(ctx context.Context, s *sessionState, pair grants.Pair, cloudflareResource string) (*grantState, error) {
	op := operationFrom(ctx)
	if op.call.method == "" || op.call.path == "" {
		return nil, ErrAccessDenied
	}
	now := c.now().UTC()
	g := c.findImplicitLiveGrantLocked(op, s, pair, 0, cloudflareResource, now)
	if g == nil || g.fromChat {
		var err error
		if g, err = c.tryAutoDecideImplicitLocked(ctx, s, pair, repoBinding{}, cloudflareResource); err != nil {
			return nil, err
		}
	}
	if g == nil || g.opens() {
		return nil, c.missingGrantLocked(s, []grants.Pair{pair})
	}
	g.use(s, c.now().UTC())
	return g, nil
}

// openHetznerLocked opens the permissions on project that s has no other grant for.
func (c *memoryCore) openHetznerLocked(s *sessionState, project string, now time.Time) error {
	if s == nil || len(s.intentOrder) == 0 && c.cfg.ClientPolicy(s.client) == "" {
		return nil
	}
	for _, permission := range []string{
		hetznerpolicy.PermHCloudRead, hetznerpolicy.PermHCloudWrite, hetznerpolicy.PermHCloudDangerous,
		hetznerpolicy.PermHetznerStorageRead, hetznerpolicy.PermHetznerStorageWrite, hetznerpolicy.PermHetznerStorageDangerous,
	} {
		if c.holdsHetznerLocked(s, project, permission, true, now) {
			continue
		}
		pair, err := grants.ParsePair(permission, project, nil)
		if err != nil {
			return err
		}
		if _, err := c.openGrantLocked(s, pair, "", now); err != nil {
			return err
		}
	}
	return nil
}

// holdsHetznerLocked reports whether s has a grant of permission on project, for all of it or for
// a label. opened says whether an opened one counts.
func (c *memoryCore) holdsHetznerLocked(s *sessionState, project, permission string, opened bool, now time.Time) bool {
	for _, g := range s.grants {
		if p := g.pairs[0]; p.Permission == permission && p.Target.Project == project && g.operation.call.method == "" &&
			(opened || !g.opens()) && c.isGrantLiveLocked(g, now) {
			return true
		}
	}
	return false
}
