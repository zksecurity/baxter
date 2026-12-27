package credservice

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/termtext"
)

// An agent can ask for a policy in Datalog, which a person approves (bx request --policy). It is
// kept like an intent, and has the same lifetime and end. Baxter runs it on each request that no
// grant covers, before a model is asked, and gives no more than its approver could give.

// maxPoliciesPerIdentity limits the policies that an agent can have next to its intent.
const maxPoliciesPerIdentity = 16

// checkPolicy returns why a policy that an agent asks for does not work.
func checkPolicy(policy string) error {
	// The person who approves it has to see all of it, as with an intent.
	if _, err := termtext.NormalizeIntentText(policy); err != nil {
		return &intentValidationError{code: errcode.InvalidPolicy, status: http.StatusBadRequest,
			message: "The policy must not have hidden characters, more than 2 blank lines in a row or more than 64 spaces in a row."}
	}
	if err := (convscope.Policies{Manual: policy}).Check(); err != nil {
		return &intentValidationError{code: errcode.InvalidPolicy, status: http.StatusBadRequest, message: fmt.Sprintf("The policy does not work: %v.", err)}
	}
	return nil
}

// ceilingOf returns the rules of cfg within which an intent with this text and policy gives
// access, or nil if the user cannot approve it. An empty username is for any approver.
func ceilingOf(cfg *config.Config, text, policy, client, username string, groups []string) []config.RuleSummary {
	if cfg == nil {
		return nil
	}
	var out []config.RuleSummary
	if text != "" {
		rules := cfg.AutoCeiling(client)
		if username != "" {
			rules = cfg.AutoCeilingForApprover(client, username, groups)
		}
		if len(rules) == 0 {
			return nil
		}
		out = append(out, rules...)
	}
	if policy != "" {
		rules := cfg.PolicyCeiling(client, username, groups)
		if len(rules) == 0 {
			return nil
		}
		for _, r := range rules {
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

// hasApproverFor reports whether somebody could approve pairs together with it, which can be nil.
func hasApproverFor(cfg *config.Config, it *pendingIntent, client string, pairs []config.ApprovalPair) bool {
	switch {
	case it == nil:
		return cfg.HasApprover(pairs)
	case it.text != "" && !cfg.HasApproverForIntentAndPairs(client, pairs):
		return false
	default:
		return it.policy == "" || len(cfg.PolicyCeiling(client, "", nil)) != 0 && (len(pairs) == 0 || cfg.HasApprover(pairs))
	}
}

// policyCountLocked returns how many policies s has next to its intent.
func (c *memoryCore) policyCountLocked(s *sessionState, now time.Time) int {
	n := 0
	for _, it := range s.intents {
		if it.text == "" && it.isLive(now) {
			n++
		}
	}
	return n
}

func canApproveIntent(cfg *config.Config, it *pendingIntent, client, username string, groups []string) bool {
	return username != "" && len(ceilingOf(cfg, it.text, it.policy, client, username, groups)) != 0
}

// policyReachesLocked reports whether the approver of the policy could approve terms, then and now.
func (c *memoryCore) policyReachesLocked(it *intentState, terms config.ApprovalPair) bool {
	// Whether a reference to a stored secret exists must not show.
	return it.policy != "" && it.approvedCfg != nil && terms.Pair.Target.Kind != grants.TargetStoredSecret &&
		!pairReachChanged(terms.Pair, it.approvedCfg, c.cfg) &&
		it.approvedCfg.CanApprove(it.approvedBy, it.approverGroups, terms) && c.cfg.CanApprove(it.approvedBy, it.approverGroups, terms)
}

func termsFor(s *sessionState, pair grants.Pair) config.ApprovalPair {
	return config.ApprovalPair{Pair: pair, BranchPrefix: s.principal.BranchPrefix(), AgentName: s.principal.Name(), Client: s.client}
}

// policyForLocked returns the newest approved policy that could give pair, or nil.
func (c *memoryCore) policyForLocked(s *sessionState, pair grants.Pair) *intentState {
	if s == nil {
		return nil
	}
	now := c.now().UTC()
	for _, id := range slices.Backward(s.intentOrder) {
		if it := s.intents[id]; it.isLive(now) && c.policyReachesLocked(it, termsFor(s, pair)) {
			return it
		}
	}
	return nil
}

// decideByPoliciesLocked asks the policies about a request, and returns a grant if one allows
// it. denied says that nothing else can allow it. Otherwise an intent still can.
// It may release and take c.mu.
func (c *memoryCore) decideByPoliciesLocked(ctx context.Context, s *sessionState, pair grants.Pair, binding repoBinding, cloudflareResource string) (g *grantState, denied bool, err error) {
	v, err := c.judgeLocked(ctx, s, pair, cloudflareResource)
	if err != nil || v.denied {
		return nil, v.denied, err
	}
	if !v.allowed && v.by == nil {
		return nil, false, nil
	}
	now, op := c.now().UTC(), operationFrom(ctx)
	if existing := c.findImplicitLiveGrantLocked(op.grantScope(), s, pair, binding.id, cloudflareResource, now); existing != nil {
		return existing, false, nil
	}
	if v.allowed {
		v.by = nil
	}
	ps := pairWithSpec{operation: op, pair: pair, cloudflareResource: cloudflareResource,
		branchPrefix: s.principal.BranchPrefix(), agentName: s.principal.Name(), client: s.client}
	g, err = c.grantByPolicyLocked(s, v.by, ps, binding, now)
	if g != nil {
		c.auditAutoDecisionLocked(s.id, s.client, g.autoIntentID, pair.Permission, pair.Target.String(), DecidedByPolicy, AutoDecisionApprove, decisionDetails{}, "")
	}
	return g, false, err
}

// grantByPolicyLocked gives what an approved policy allows, or that of the client if it is nil.
func (c *memoryCore) grantByPolicyLocked(s *sessionState, it *intentState, ps pairWithSpec, binding repoBinding, now time.Time) (*grantState, error) {
	spec, err := parseGrantSpec("default", nil, c.cfg.GrantLifetime(termsFor(s, ps.pair)))
	if err != nil {
		return nil, nil
	}
	ps.spec = spec
	meta := autoDecisionGrantMeta{manual: true, intentID: "policy:" + s.client}
	if it != nil {
		it.use(s, now)
		var ok bool
		if ps.spec, ok = clampAutoGrantSpec(spec, it.expiry(), now); !ok {
			return nil, nil
		}
		meta = autoDecisionGrantMeta{manual: true, intentID: it.id, intentApprover: it.approvedBy,
			approverGroups: it.approverGroups, approverIssuer: it.approverIssuer, approverSub: it.approverSub}
	}
	meta.byPolicy = !ps.operation.call.opens
	c.makeRoomForPolicyGrantLocked(s)
	if s.grantCount()+1 > maxLiveGrantsPerIdentity {
		return nil, errLiveGrantLimit
	}
	id, err := generateRandomID("gr_")
	if err != nil {
		return nil, err
	}
	return c.installAutoIntentGrantLocked(s, ps, binding, id, meta, now), nil
}

// dropPolicyGrantsLocked ends what policies gave before it, if the policy of it can deny. What is
// still allowed is given again when it is used.
func (c *memoryCore) dropPolicyGrantsLocked(s *sessionState, it *intentState) {
	if it.policy == "" || !convscope.Denies(it.policy) {
		return
	}
	for _, g := range s.grants {
		if g.autoIntentID != "" && !g.opens() {
			c.revokeGrantLocked(g)
		}
	}
}
