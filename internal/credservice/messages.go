package credservice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/convscope/t3chat"
	"github.com/zksecurity/baxter/internal/decider"
	"github.com/zksecurity/baxter/internal/grants"
)

// A message is a draft until the owner approves it. The model sees each
// approved message separately, in approval order. A later one may narrow or
// end earlier work, so even formerly allowed requests must be decided again.
func (c *memoryCore) messagesChangedLocked(s *sessionState, it *intentState, removed bool) {
	s.revision++
	if it.text == "" {
		return
	}
	// Never pass a withdrawn message back to the model through the old
	// policy, the goal, or a remembered refusal.
	if removed {
		s.policyEpoch++
	}
	c.clearAutoPolicyLocked(s)
}

func (c *memoryCore) clearAutoPolicyLocked(s *sessionState) {
	s.history.selectPolicy(0)
	s.autoPolicy = ""
	for _, g := range s.grants {
		if g.autoIntentID != "" && !g.byManualPolicy && !g.opens() {
			c.revokeGrantLocked(g)
		}
	}
}

// decideFromMessagesLocked runs after the client's policy derived auto().
// Serialize a session's policy amendments, never other agents or UI actions.
// c.mu is held on entry and return, never while talking to a model.
func (c *memoryCore) decideFromMessagesLocked(ctx context.Context, s *sessionState, pair grants.Pair, binding repoBinding, resource string) (*grantState, error) {
	cfg, revision := c.cfg, s.revision
	agent := c.intentPolicies
	chat := cfg.HasConversation(s.client)
	if agent == nil || !cfg.HasIntentApprover(s.client) && !chat {
		return nil, nil
	}
	// A chat-only request may not yet have any other live authority.
	s.judging++
	defer func() { s.judging-- }()
	op := operationFrom(ctx)
	current := func(now time.Time) error {
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case c.isClosedLocked():
			return ErrClosed
		case c.cfg != cfg:
			return ErrConfigChanged
		case c.sessionsByID[s.id] != s || !c.pruneSessionLocked(s, now):
			return ErrInvalidSession
		case s.revision != revision:
			return ErrConfigChanged
		}
		return c.checkStreamStartLocked(ctx, now)
	}
	for s.deciding != nil {
		wait := s.deciding
		c.unlock()
		select {
		case <-ctx.Done():
		case <-wait:
		}
		c.mu.Lock()
		now := c.now().UTC()
		if err := current(now); err != nil {
			return nil, err
		}
		if g := c.findImplicitLiveGrantLocked(op, s, pair, binding.id, resource, now); g != nil && !chat {
			return g, nil
		}
	}
	now := c.now().UTC()
	if err := current(now); err != nil {
		return nil, err
	}
	var history []*intentState
	var messages []convscope.Intent
	for _, id := range s.intentOrder {
		it := s.intents[id]
		if !cfg.HasIntentApprover(s.client) || !it.isLive(now) || it.text == "" {
			continue
		}
		if !cfg.IsOwner(it.approvedBy) || it.approvedCfg == nil || pairReachChanged(pair, it.approvedCfg, cfg) {
			return nil, nil
		}
		history = append(history, it)
		messages = append(messages, convscope.Intent{Text: it.text, At: it.approvedAt})
	}
	if len(history) == 0 && !chat {
		return nil, nil
	}
	it := &intentState{id: "conversation:" + s.id, approvedBy: cfg.Owner}
	if len(history) > 0 {
		it = history[len(history)-1]
	}
	ps := pairWithSpec{pair: pair, operation: op, client: s.client, agentName: s.principal.Name(), branchPrefix: s.principal.BranchPrefix(), cloudflareResource: resource}
	input := c.buildDeciderInputLocked(it, ps, s.principal.Name())
	input.Library = cfg.Library
	input.Scope = fmt.Sprintf("%s/%d", s.id, s.policyEpoch)
	input.Messages = messages
	if chat {
		t := cfg.PolicyAgent.T3
		var source convscope.Conversation = t3chat.Source{Socket: t.Socket, PrincipalID: s.principal.ID()}
		if t.Endpoint != "" {
			if s.principal.ExternalSource() != t.Source() || s.principal.ExternalID() == "" {
				return nil, ErrInvalidSession
			}
			source = t3chat.MCPSource{
				Endpoint: t.Endpoint, Token: t.Token, SPKIPins: t.SPKIPins,
				ThreadID: s.principal.ExternalID(),
			}
		}
		input.Conversation = observedConversation{
			Conversation: source,
			observe: func(turns []observedTurn, truncated bool) {
				c.mu.Lock()
				defer c.mu.Unlock()
				if c.cfg == cfg && c.sessionsByID[s.id] == s && s.revision == revision {
					s.history.observe(turns, truncated)
				}
			},
		}
	}
	stored := c.stored[pair.Target.Secret]
	decisionID, err := generateRandomID("dec_")
	if err != nil {
		return nil, err
	}
	operation, facts := convscope.RequestFacts(input.Request)
	s.deciding = make(chan struct{})
	defer func() {
		s.history.finish(c.now().UTC(), "Update Canceled")
		close(s.deciding)
		s.deciding = nil
	}()
	opts := decider.Options{MayCall: func() (time.Duration, bool) {
		c.mu.Lock()
		defer c.mu.Unlock()
		now := c.now().UTC()
		if c.cfg != cfg || s.revision != revision || len(history) > 0 && !it.isLive(now) || c.sessionsByID[s.id] != s {
			return 0, false
		}
		limit := config.DefaultDeciderMaxCallsPerMinute
		if cfg.PolicyAgent != nil {
			limit = cfg.PolicyAgent.EffectiveMaxCallsPerMinute()
		}
		for len(s.modelCalls) > 0 && !s.modelCalls[0].After(now.Add(-time.Minute)) {
			s.modelCalls = s.modelCalls[1:]
		}
		if len(s.modelCalls) >= limit {
			return max(time.Second, s.modelCalls[0].Add(time.Minute).Sub(now)), false
		}
		s.modelCalls = append(s.modelCalls, now)
		s.history.begin(now, operation, facts)

		c.usage.record(config.DeciderCredentialName, now)
		return 0, true
	}}
	// An amendment can also remove a rule. Check active calls against the
	// revised policy before publishing it, without holding the service lock.
	previous := s.autoPolicy
	held := map[*grantState]decider.RequestInfo{}
	for _, g := range s.grants {
		if g.autoIntentID != "" && !g.byManualPolicy && !g.opens() && c.isGrantLiveLocked(g, now) {
			prior := pairWithSpec{pair: g.pairs[0], operation: g.operation, cloudflareResource: g.cloudflareResource}
			held[g] = c.buildDeciderInputLocked(it, prior, s.principal.Name()).Request
		}
	}
	decideCtx, trace, start := ctx, &decider.Trace{}, time.Now()
	if c.audit.debugEnabled() {
		decideCtx = decider.WithTrace(ctx, trace)
	}
	c.unlock()
	res, callErr := agent.Decide(decideCtx, input, opts)
	took := time.Since(start)
	var withdraw []*grantState
	if previous != res.Policy {
		for g, req := range held {
			if !convscope.Evaluate(ctx, res.Policy, convscope.Facts{Agent: input.Request.AgentID}, req).Allow {
				withdraw = append(withdraw, g)
			}
		}
	}
	c.mu.Lock()
	now = c.now().UTC()
	if err := current(now); err != nil {
		return nil, err
	}
	for _, g := range withdraw {
		c.revokeGrantLocked(g)
	}
	switch {
	case callErr != nil:
		s.history.finish(now, "Policy Unavailable")
	case res.Written && res.Policy != "":
		s.history.finish(now, "")
		s.history.write(now, res.Policy, false)
	default:
		s.history.finish(now, "Request Declined")
	}
	if res.Policy == "" {
		s.history.selectPolicy(0)
	} else if s.history.Current == 0 {
		// A temporary source failure can suspend an unchanged policy.
		for _, e := range slices.Backward(s.history.Events) {
			if !e.Manual && e.Policy == res.Policy {
				s.history.selectPolicy(e.Revision)
				break
			}
		}
	}
	s.autoPolicy = res.Policy
	var limited *decider.RateLimitError
	if errors.As(callErr, &limited) {
		c.auditAutoDecisionLocked(s.id, s.client, it.id, pair.Permission, pair.Target.String(), DecidedByRateLimit, AutoDecisionRateLimited, decisionDetails{}, "")
		return nil, &AutoDecideRateLimitError{RetryAfter: limited.Wait}
	}
	label := classifyDecisionAuditLabel(res, callErr)
	details := decisionDetails{id: decisionID, model: res.Model, explanation: res.Reason, stage: res.Stage}
	c.auditAutoDecisionLocked(s.id, s.client, it.id, pair.Permission, pair.Target.String(), DecidedByDecider, label, details, "")
	c.auditDecisionDetailLocked(s.id, s.client, it.id, decisionID, label, input, config.AutoMethodAuto, res, trace.Calls(), took)
	if callErr != nil {
		return nil, nil
	}
	if !res.Approved || pair.Target.Kind == grants.TargetStoredSecret && (stored == nil || c.stored[pair.Target.Secret] != stored) {
		return nil, nil
	}
	if g := c.findImplicitLiveGrantLocked(op, s, pair, binding.id, resource, now); g != nil {
		return g, nil
	}
	end := s.deadline
	for _, msg := range history {
		if !msg.isLive(now) {
			return nil, nil
		}
		end = earliestDeadline(end, msg.expiryOnUse(now))
	}
	spec, err := parseGrantSpec("default", nil, cfg.GatewayLifetime())
	if err != nil {
		return nil, nil
	}
	var ok bool
	if ps.spec, ok = clampAutoGrantSpec(spec, end, now); !ok {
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
	for _, msg := range history {
		msg.use(s, now)
	}
	meta := autoDecisionGrantMeta{byPolicy: true, decisionID: decisionID, intentID: it.id, intentApprover: it.approvedBy, approverIssuer: it.approverIssuer, approverSub: it.approverSub, model: res.Model}
	return c.installAutoIntentGrantLocked(s, ps, binding, id, meta, now), nil
}
