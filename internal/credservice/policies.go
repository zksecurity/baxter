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

// decideByPoliciesLocked runs the approved policies on a request, and returns a grant if one allows
// it. One that denies is enough to refuse. If there is neither, an intent can still allow it.
// It may release and take c.mu.
func (c *memoryCore) decideByPoliciesLocked(ctx context.Context, s *sessionState, pair grants.Pair, binding repoBinding, cloudflareResource string) (g *grantState, denied bool, err error) {
	now := c.now().UTC()
	var policies []*intentState
	for _, id := range s.intentOrder {
		if it := s.intents[id]; it.isLive(now) && it.policy != "" {
			policies = append(policies, it)
		}
	}
	if len(policies) == 0 {
		return nil, false, nil
	}
	op := operationFrom(ctx)
	ps := pairWithSpec{operation: op, pair: pair, cloudflareResource: cloudflareResource,
		branchPrefix: s.principal.BranchPrefix(), agentName: s.principal.Name(), client: s.client}
	request := c.buildDeciderInputLocked(policies[0], ps, s.principal.Name()).Request
	facts := convscope.Facts{Agent: s.principal.Name()}
	cfg := c.cfg
	c.unlock()

	var allowing []*intentState
	var denying *intentState
	for _, it := range policies {
		if _, _, _, err := convscope.NameRequest(request); err != nil {
			break // no policy can say anything about it
		}
		switch d := (convscope.Policies{Manual: it.policy}).Decide(ctx, facts, request); {
		case d.Deny:
			denying = it
		case d.Allow:
			allowing = append(allowing, it)
		}
	}

	c.mu.Lock()
	now = c.now().UTC()
	switch {
	case ctx.Err() != nil:
		return nil, false, ctx.Err()
	case c.isClosedLocked():
		return nil, false, ErrClosed
	case cfg != c.cfg:
		return nil, false, ErrConfigChanged
	case c.sessionsByID[s.id] != s || !c.pruneSessionLocked(s, now):
		return nil, false, ErrInvalidSession
	}
	if err := c.checkStreamStartLocked(ctx, now); err != nil {
		return nil, false, err
	}
	if denying != nil && denying.isLive(now) {
		c.auditAutoDecisionLocked(s.id, s.client, denying.id, pair.Permission, pair.Target.String(), DecidedByPolicy, AutoDecisionDeny, decisionDetails{}, "")
		return nil, true, nil
	}
	if existing := c.findImplicitLiveGrantLocked(op.grantScope(), s, pair, binding.id, cloudflareResource, now); existing != nil {
		return existing, false, nil
	}
	for _, it := range allowing {
		if s.intents[it.id] != it || !it.isLive(now) || !c.policyReachesLocked(it, termsFor(s, pair)) {
			continue
		}
		g, err := c.grantByPolicyLocked(s, it, ps, binding, now)
		if g != nil {
			c.auditAutoDecisionLocked(s.id, s.client, it.id, pair.Permission, pair.Target.String(), DecidedByPolicy, AutoDecisionApprove, decisionDetails{}, "")
		}
		return g, false, err
	}
	return nil, false, nil
}

// grantByPolicyLocked gives what the policy of it allows.
func (c *memoryCore) grantByPolicyLocked(s *sessionState, it *intentState, ps pairWithSpec, binding repoBinding, now time.Time) (*grantState, error) {
	spec, err := parseGrantSpec("default", nil, c.cfg.GrantLifetime(termsFor(s, ps.pair)))
	if err != nil {
		return nil, nil
	}
	it.use(s, now)
	var ok bool
	if ps.spec, ok = clampAutoGrantSpec(spec, it.expiry(), now); !ok {
		return nil, nil
	}
	c.makeRoomForPolicyGrantLocked(s)
	if s.grantCount()+1 > maxLiveGrantsPerIdentity {
		return nil, errLiveGrantLimit
	}
	id, err := generateRandomID("gr_")
	if err != nil {
		return nil, err
	}
	return c.installAutoIntentGrantLocked(s, ps, binding, id, autoDecisionGrantMeta{
		manual: true, byPolicy: !ps.operation.call.opens, intentID: it.id, intentApprover: it.approvedBy,
		approverGroups: it.approverGroups, approverIssuer: it.approverIssuer, approverSub: it.approverSub,
	}, now), nil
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
