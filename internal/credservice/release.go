package credservice

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/gwcompat"
)

var (
	errSelector     = errors.New("exactly one release selector kind is required")
	errReleaseID    = errors.New("invalid grant ID")
	errReleaseLimit = errors.New("too many release selectors")
)

type releaseInput struct {
	All      bool          `json:"all"`
	GrantIDs []string      `json:"grant_ids"`
	Pairs    []releasePair `json:"pairs"`
}

type releasePair struct {
	Permission string `json:"permission"`
	Target     string `json:"target"`
}

type releaseResult struct {
	ReleasedGrantIDs []string            `json:"released_grant_ids"`
	Remaining        []RequestPairResult `json:"remaining"`
}

type releaseSelection struct {
	pairSelectors []grants.Pair
}

func (c *memoryCore) releaseSelectorsLocked(in releaseInput, s *sessionState, client string, now time.Time) (releaseSelection, error) {
	n := 0
	if in.All {
		n++
	}
	if len(in.GrantIDs) > 0 {
		n++
	}
	if len(in.Pairs) > 0 {
		n++
	}
	if n != 1 {
		return releaseSelection{}, errSelector
	}
	if len(in.Pairs) > maxPairsPerRequest || len(in.GrantIDs) > maxPairsPerRequest {
		return releaseSelection{}, errReleaseLimit
	}
	for _, id := range in.GrantIDs {
		raw, found := strings.CutPrefix(id, "gr_")
		if !found || !validHandle(raw) {
			return releaseSelection{}, errReleaseID
		}
	}
	bad := &batchError{}
	var sel releaseSelection
	addPairSel := func(ps grants.Pair) {
		if !slices.Contains(sel.pairSelectors, ps) {
			sel.pairSelectors = append(sel.pairSelectors, ps)
		}
	}
	for i, raw := range in.Pairs {
		pair, err := grants.ParsePair(raw.Permission, raw.Target, nil)
		if err != nil {
			bad.add(i, raw.Permission, errcode.InvalidPair, "This is not a valid permission and target pair.", "Use an exact permission and target from live_grants.")
			continue
		}
		if pair.Target.Kind == grants.TargetDestination && pair.Target.Secret == "" {
			pair, err = grants.ParsePair(raw.Permission, raw.Target, c.catalog)
			if err != nil {
				bad.add(i, raw.Permission, errcode.UnresolvedDestination, "The origin does not select exactly one configured secret.", "Use the full NAME@https://HOST target from live_grants.")
				continue
			}
		}
		addPairSel(pair)
	}
	if len(bad.issues) > 0 {
		return releaseSelection{}, bad
	}
	return sel, nil
}

func (c *memoryCore) release(ctx context.Context, identity Identity, in releaseInput) (releaseResult, error) {
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return releaseResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return releaseResult{}, err
	}
	owner := identity.ID()
	s := c.active[owner]
	sel, err := c.releaseSelectorsLocked(in, s, identity.Client(), now)
	if err != nil {
		return releaseResult{}, err
	}
	res := releaseResult{
		ReleasedGrantIDs: []string{}, Remaining: []RequestPairResult{},
	}
	if s == nil || !c.pruneSessionLocked(s, now) {
		if len(in.GrantIDs) != 0 {
			return releaseResult{}, ErrGrantNotFound
		}
		if err := gwcompat.Check(ctx); err != nil {
			return releaseResult{}, err
		}
		return res, nil
	}

	for _, gid := range in.GrantIDs {
		if g := s.grants[gid]; g == nil {
			return releaseResult{}, ErrGrantNotFound
		}
	}
	if err := gwcompat.Check(ctx); err != nil {
		return releaseResult{}, err
	}
	releasedRepoIDs := make(map[grants.Pair]int64)
	for _, gid := range slices.Clone(s.grantOrder) {
		g := s.grants[gid]
		if in.All || slices.Contains(in.GrantIDs, gid) || slices.ContainsFunc(sel.pairSelectors, func(ps grants.Pair) bool {
			return slices.Contains(g.pairs, ps)
		}) {
			for _, ps := range sel.pairSelectors {
				if slices.Contains(g.pairs, ps) {
					if id := g.repoBindings[repoSlug(ps)].id; id > 0 {
						if previous, ok := releasedRepoIDs[ps]; !ok {
							releasedRepoIDs[ps] = id
						} else if previous != id {
							releasedRepoIDs[ps] = 0 // several historical repositories
						}
					}
				}
			}
			c.revokeGrantLocked(g)
			res.ReleasedGrantIDs = append(res.ReleasedGrantIDs, gid)
			c.queueInfoLocked("grant_released", "agent_id", s.principal.Name(), "principal_id", owner, "grant", gid, "client", s.client)
		}
	}
	if c.pruneSessionLocked(s, now) && !in.All {
		for _, gid := range s.grantOrder {
			g := s.grants[gid]
			if !g.allowsCall(toolOperation{}) {
				continue
			}
			if len(sel.pairSelectors) == 0 || slices.ContainsFunc(sel.pairSelectors, func(ps grants.Pair) bool {
				if ps.Target.Owner != "" {
					id := releasedRepoIDs[ps]
					if id == 0 || !matchesRepoBinding(g, ps, id) {
						return false
					}
				}
				return slices.ContainsFunc(g.projectPairs(), func(p grants.Pair) bool {
					return grants.Covers(p, ps)
				})
			}) {
				res.Remaining = append(res.Remaining, c.liveGrantResultLocked(s, g, g.pairs[0]))
			}
		}
	}
	return res, nil
}
