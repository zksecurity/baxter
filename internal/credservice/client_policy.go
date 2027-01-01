package credservice

import (
	"context"
	"slices"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/grants/grantval"
)

// Every request is checked against the client's Datalog policy.
//
//   - allow() gives a grant for the request.
//   - approval() lets a policy that the owner approved give one, see policies.go.
//   - auto() lets the policy agent decide from user messages.
//   - With none of these, or with deny(), the request is refused.

// verdict is what the policies say about a request of an agent.
type verdict struct {
	details decisionDetails
	// display collects every matching allow for the owner view. It is
	// deliberately separate from the policy picked to issue the grant.
	display *convscope.GrantDisplay
	denied  bool
	allowed bool         // by the policy of the client
	by      *intentState // the approved policy that allows it, or nil
	// intent lets the policy agent decide from approved messages or a trusted conversation.
	intent bool
}

// gives reports whether there is a way to a yes.
func (v verdict) gives() bool { return !v.denied && (v.allowed || v.by != nil || v.intent) }

// eligibleForLookup permits asking the provider for repository metadata.
// Passive checks cannot initiate a policy agent decision.
func (v verdict) eligibleForLookup(ctx context.Context) bool {
	return !v.denied && (v.allowed || v.by != nil || v.intent && countsAsUse(ctx) && allowsAutoDecide(ctx))
}

// judgeLocked asks the policy of the client and the approved ones about a request. It releases and
// takes c.mu, and fails if the agent or the configuration changed meanwhile.
func (c *memoryCore) judgeLocked(ctx context.Context, s *sessionState, pair grants.Pair, cloudflareResource string) (verdict, error) {
	v, err := c.judgeRequestLocked(ctx, s, pair, cloudflareResource, false)
	if err == nil && v.denied && pair.Permission != convscope.PermCatalog && countsAsUse(ctx) {
		c.auditAutoDecisionLocked(s.id, s.client, s.principal.Name(), pair.Permission, pair.Target.String(), DecidedByPolicy, AutoDecisionDeny, v.details, "")
	}
	return v, err
}

// A public probe considers only whether we may look up this repository.
// It must never give a grant, ask the model or record a decision.
func (c *memoryCore) judgeRequestLocked(ctx context.Context, s *sessionState, pair grants.Pair, cloudflareResource string, publicProbe bool) (verdict, error) {
	client := c.cfg.ClientPolicy(s.client)
	now := c.now().UTC()
	var policies []*intentState
	for _, id := range s.intentOrder {
		if it := s.intents[id]; it.isLive(now) && it.policy != "" {
			policies = append(policies, it)
		}
	}
	if client == "" {
		return verdict{denied: true, details: decisionDetails{source: "client", explanation: "no_matching_rule"}}, nil
	}
	ps := pairWithSpec{operation: operationFrom(ctx), pair: pair, cloudflareResource: cloudflareResource,
		branchPrefix: s.principal.BranchPrefix(), agentName: s.principal.Name(), client: s.client}
	request := c.buildDeciderInputLocked(&intentState{}, ps, s.principal.Name()).Request
	if publicProbe {
		request.PublicRepo = true
	}
	facts := convscope.Facts{Agent: s.principal.Name()}
	cfg, revision := c.cfg, s.revision
	s.judging++ // keeps an authority that has nothing yet
	c.unlock()

	var own convscope.Decision
	var field *GraphQLDecision
	if !publicProbe {
		field, _ = ctx.Value(graphQLDecisionKey{}).(*GraphQLDecision)
	}
	var allowing []*intentState
	var denying *intentState
	var manualError bool
	operation, _, _, nameErr := convscope.NameRequest(request)
	if nameErr != nil {
		own.Deny = true // no policy can say anything about it
	} else {
		own = convscope.Policies{Client: client}.Decide(ctx, facts, request)
		if field != nil && !own.Auto {
			field.RefusedField = own.RefusedField
		}
		for _, it := range policies {
			switch d := (convscope.Policies{Manual: it.policy}).Decide(ctx, facts, request); {
			case own.Deny:
			case d.Deny:
				denying = it
				manualError = d.Error != ""
				if field != nil {
					field.RefusedField = d.RefusedField
				}
			case d.Allow:
				allowing = append(allowing, it)
			}
		}
	}

	c.mu.Lock()
	s.judging--
	now = c.now().UTC()
	switch {
	case ctx.Err() != nil:
		return verdict{}, ctx.Err()
	case c.isClosedLocked():
		return verdict{}, ErrClosed
	case cfg != c.cfg || s.revision != revision:
		return verdict{}, ErrConfigChanged
	case c.sessionsByID[s.id] != s || !c.sessionValidLocked(s, now):
		return verdict{}, ErrInvalidSession
	}
	if err := c.checkStreamStartLocked(ctx, now); err != nil {
		return verdict{}, err
	}
	if !publicProbe {
		s.rememberAsk(pair, own, now, cfg.HasIntentApprover(s.client))
	}
	v := verdict{details: decisionDetails{operation: operation, source: "client"}}
	if own.Deny || denying != nil && denying.isLive(now) {
		v.denied = true
		if !own.Deny {
			v.details.source, v.details.revision = "manual", denying.policyVersion
		}
		switch {
		case nameErr != nil:
			v.details.explanation = "unknown_operation"
		case own.Error != "" || manualError:
			v.details.explanation = "policy_error"
		default:
			v.details.explanation = "policy_deny"
		}
		return v, nil
	}
	v.allowed = own.Allow
	var sources []string
	if own.Allow {
		sources = append(sources, client)
	}
	for _, it := range allowing {
		reaches := own.Approval && cfg.IsOwner(it.approvedBy) && it.approvedCfg != nil && !pairReachChanged(pair, it.approvedCfg, cfg)
		if s.intents[it.id] == it && it.isLive(now) && reaches {
			if v.by == nil {
				v.by = it
			}
			sources = append(sources, it.policy)
		}
	}
	if !publicProbe {
		v.display = convscope.NewGrantDisplay(request, sources)
	}
	v.intent = own.Auto && (cfg.HasConversation(s.client) || cfg.HasIntentApprover(s.client) && slices.ContainsFunc(s.intentOrder, func(id string) bool {
		it := s.intents[id]
		return it.isLive(now) && it.text != "" && cfg.IsOwner(it.approvedBy)
	}))
	v.denied = !v.gives()
	switch {
	case v.denied && own.Auto:
		v.details.explanation = "no_user_message"
	case v.denied && own.Approval:
		v.details.explanation = "approval_required"
	case v.denied:
		v.details.explanation = "no_matching_rule"
	case !v.allowed && v.by != nil:
		v.details.source, v.details.revision = "manual", v.by.policyVersion
	}
	return v, nil
}

// maxAsks limits what an authority remembers for its messages.
const maxAsks = 100

// rememberAsk notes what helps if the request is refused.
func (s *sessionState) rememberAsk(pair grants.Pair, own convscope.Decision, now time.Time, intents bool) {
	ask := grantval.AskNobody
	hasIntent := slices.ContainsFunc(s.intentOrder, func(id string) bool { return s.intents[id].isLive(now) && s.intents[id].text != "" })
	switch {
	case own.Deny:
	case own.Auto && intents && !hasIntent:
		ask = grantval.AskIntent
	case own.Approval:
		ask = grantval.AskPolicy
	case own.Auto && intents:
		ask = grantval.AskNewIntent
	}
	if s.asks == nil || len(s.asks) >= maxAsks {
		s.asks = map[grants.Pair]grantval.Ask{}
	}
	s.asks[pair] = ask
}

// admitsPushLocked reports whether the policy of the client can allow any push to a repository, before the
// branches are known. Each of them is decided later.
func (c *memoryCore) admitsPushLocked(ctx context.Context, s *sessionState, pair grants.Pair) (verdict, error) {
	policies := []string{c.cfg.ClientPolicy(s.client)}
	for _, it := range s.intents {
		policies = append(policies, it.policy)
	}
	refs := convscope.Refs(s.principal.Name(), policies...)
	// Ref names are unknown at admission. Use the repository for the
	// refusal and offer a review only if a candidate could be reviewed.
	ask := grantval.AskNobody
	ctx = WithGitHubOperation(ctx, "git.push", nil)
	for _, kind := range []struct {
		target         grants.TargetKind
		delete, update bool
	}{{target: grants.TargetRepoBranch}, {target: grants.TargetRepoTag}, {grants.TargetRepoBranch, true, false}, {grants.TargetRepoTag, true, false}, {grants.TargetRepoTag, false, true}} {
		for _, ref := range refs {
			try := pair
			try.Target.Kind, try.Target.AllowDelete, try.Target.AllowUpdate = kind.target, kind.delete, kind.update
			if kind.target == grants.TargetRepoTag {
				try.Target.Tag = ref
			} else {
				try.Target.Branch = ref
			}
			// These are hypothetical refs, not requests from the agent.
			if v, err := c.judgeRequestLocked(ctx, s, try, "", false); err != nil || v.gives() {
				return v, err
			}
			if next := s.asks[try]; next != "" && next != grantval.AskNobody {
				ask = next
			}
		}
	}
	if s.asks != nil {
		s.asks[pair] = ask
	}
	if countsAsUse(ctx) {
		details := decisionDetails{operation: "git.push", explanation: "no_eligible_ref"}
		c.auditAutoDecisionLocked(s.id, s.client, s.principal.Name(), pair.Permission, pair.Target.String(), DecidedByPolicy, AutoDecisionDeny, details, "")
	}
	return verdict{denied: true}, nil
}

// slotForPolicyLocked starts the authority of an agent whose client has a policy, as the policy can give
// access without a request. For others it returns s.
func (c *memoryCore) slotForPolicyLocked(s *sessionState, identity Identity, now time.Time) (*sessionState, error) {
	if s != nil || c.cfg.ClientPolicy(identity.Client()) == "" {
		return s, nil
	}
	return c.startSlotLocked(identity, now, slotForGrant)
}
