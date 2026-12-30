package credservice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/convscope/slackchat"
	"github.com/zksecurity/baxter/internal/convscope/t3chat"
	"github.com/zksecurity/baxter/internal/decider"
	"github.com/zksecurity/baxter/internal/grants"
)

// A message is a draft until the owner approves it. The model sees each
// approved message separately, in approval order. A later one may narrow or
// end earlier work, so even formerly allowed requests must be decided again.
func (c *memoryCore) messagesChangedLocked(s *sessionState, it *intentState, removed bool) {
	s.revision++
	if s.cancelDecision != nil {
		s.cancelDecision()
	}
	if it.text == "" {
		return
	}
	// Never pass a withdrawn message back to the model through the old
	// policy, the goal, or a remembered refusal.
	if removed {
		s.policyEpoch++
		s.history.setSummary(convscope.SummaryCheckpoint{})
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

// Labels in the owner's history.
const (
	originT3    = "T3"
	originSlack = "Slack"
)

// conversationLocked returns the conversation of an agent. The configuration or
// the enrollment binds it. A request has no way to name another one.
func (c *memoryCore) conversationLocked(cfg *config.Config, s *sessionState, cursor *t3chat.Cursor, timing *decider.PolicyTiming) (convscope.Conversation, string, error) {
	onPage := func(elapsed time.Duration) { timing.Pages++; timing.PageTime += elapsed }
	if thread, ok := cfg.SlackThread(s.principal.Name()); ok {
		onRead := func(n slackchat.Counts, err error) {
			timing.ConversationProblem = ""
			if err != nil {
				timing.ConversationProblem = slackchat.Code(err)
				return
			}
			timing.UserMessages, timing.DirectMessages, timing.UnknownSources = n.Owner+n.Relayed, n.Owner, n.Relayed
		}
		// Reading only one of two could miss a restriction in the other.
		if cfg.HasConversation(s.client) {
			return slackchat.Unusable{Problem: slackchat.TwoSources, OnRead: onRead}, originSlack, nil
		}
		c.usage.record(config.SlackThreadsCredentialName, c.now().UTC())
		return slackchat.Source{
			Client: c.slackThreads, Workspace: cfg.PolicyAgent.Slack.Workspace, Owner: cfg.PolicyAgent.Slack.Owner,
			Channel: thread.Channel, Thread: thread.Thread, OnPage: onPage, OnRead: onRead,
		}, originSlack, nil
	}
	t := cfg.PolicyAgent.T3
	if t.Endpoint == "" {
		return t3chat.Source{Socket: t.Socket, PrincipalID: s.principal.ID()}, originT3, nil
	}
	if s.principal.ExternalSource() != t.Source() || s.principal.ExternalID() == "" {
		return nil, "", ErrInvalidSession
	}
	if s.t3 == nil {
		s.t3 = new(t3chat.MCPSession)
	}
	return t3chat.MCPSource{
		Endpoint: t.Endpoint, Token: t.Token, SPKIPins: t.SPKIPins,
		ThreadID: s.principal.ExternalID(),
		OnPage:   onPage,
		Session:  s.t3,
		Cursor:   cursor,
	}, originT3, nil
}

// decideFromMessagesLocked runs after the client's policy derived auto().
// Serialize a session's policy amendments, never other agents or UI actions.
// c.mu is held on entry and return, never while talking to a model.
func (c *memoryCore) decideFromMessagesLocked(ctx context.Context, s *sessionState, pair grants.Pair, binding repoBinding, resource string) (*grantState, error) {
	cfg, revision := c.cfg, s.revision
	agent := c.intentPolicies
	chat := cfg.AgentHasConversation(s.client, s.principal.Name())
	if agent == nil || !cfg.HasIntentApprover(s.client) && !chat {
		return nil, nil
	}
	// A chat-only request may not yet have any other live authority.
	s.judging++
	defer func() { s.judging-- }()
	op := operationFrom(ctx)
	valid := func(now time.Time) error {
		switch {
		case c.isClosedLocked():
			return ErrClosed
		case c.cfg != cfg:
			return ErrConfigChanged
		case c.sessionsByID[s.id] != s || !c.pruneSessionLocked(s, now):
			return ErrInvalidSession
		case s.revision != revision:
			return ErrConfigChanged
		}
		return nil
	}
	current := func(now time.Time) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := valid(now); err != nil {
			return err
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
	var timing decider.PolicyTiming
	if chat {
		cursor := s.history.cursor
		source, origin, err := c.conversationLocked(cfg, s, &cursor, &timing)
		if err != nil {
			return nil, err
		}
		input.Conversation = observedConversation{
			Conversation: source, origin: origin, timing: &timing,
			observe: func(turns []observedTurn, truncated bool) {
				// Replace counts on a recheck. Both reads include the same
				// conversation, often with an overlapping tail.
				if origin == originT3 && cfg.PolicyAgent.T3.Endpoint != "" {
					timing.UserMessages, timing.DirectMessages, timing.UnknownSources = cursor.UserMessageCounts()
				}
				c.mu.Lock()
				defer c.mu.Unlock()
				if c.cfg == cfg && c.sessionsByID[s.id] == s && s.revision == revision {
					s.history.setCursor(cursor)
					s.history.observe(turns, truncated)
				}
			},
		}
	}
	stored := c.availableStoredLocked(pair.Target.Secret)
	decisionID, err := generateRandomID("dec_")
	if err != nil {
		return nil, err
	}
	operation, facts := convscope.RequestFacts(input.Request)
	mayCall := func(start func() bool) (time.Duration, bool) {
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
		if !start() {
			return 0, false
		}
		s.modelCalls = append(s.modelCalls, now)
		s.history.begin(now, operation, facts)

		c.usage.record(config.DeciderCredentialName, now)
		return 0, true
	}
	summary := s.history.summary
	opts := decider.Options{Timing: &timing}
	if chat {
		opts.Summary = &summary
	}
	previous := s.autoPolicy
	trace := &decider.Trace{}
	work := func(workCtx context.Context, start func() bool) policyUpdate {
		if c.audit.debugEnabled() {
			workCtx = decider.WithTrace(workCtx, trace)
		}
		opts.MayCall = func() (time.Duration, bool) { return mayCall(start) }
		began := time.Now()
		res, err := agent.Decide(workCtx, input, opts)
		update := policyUpdate{result: res, err: err, elapsed: time.Since(began)}
		if res.Policy != "" && res.Policy != previous {
			update.withdraw = c.policyWithdrawals(workCtx, s, it, res.Policy)
		}
		return update
	}
	publish := func(update policyUpdate, detached bool) error {
		now := c.now().UTC()
		if err := valid(now); err != nil {
			return err
		}
		res, callErr := update.result, update.err
		if timing.ConversationFailed {
			res.Reason = decider.ReasonConversationUnavailable
			callErr = ErrPolicyUnavailable
		} else if res.Reason == decider.ReasonSuperseded {
			callErr = ErrPolicyUnavailable
		}
		if callErr != nil {
			res.Choice = ""
			if res.Reason == decider.ReasonDenied {
				res.Reason = ""
			}
		}
		timing.Elapsed = update.elapsed
		timing.Detached = detached
		s.history.setSummary(summary)
		for _, g := range update.withdraw {
			c.revokeGrantLocked(g)
		}
		switch {
		case errors.Is(callErr, context.DeadlineExceeded):
			s.history.finish(now, "Update Timed Out")
		case timing.ConversationFailed:
			s.history.begin(now, operation, facts)
			s.history.finish(now, "Conversation Unavailable")
		case res.Reason == decider.ReasonSuperseded:
			s.history.finish(now, "Instructions Changed")
		case callErr != nil:
			s.history.finish(now, "Policy Unavailable")
		case res.Written && res.Policy != "":
			s.history.finish(now, "")
			s.history.write(now, res.Policy, false)
		default:
			s.history.finish(now, "Request Declined")
		}
		if res.Policy == "" {
			if previous != "" {
				c.clearAutoPolicyLocked(s)
			}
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
			c.auditAutoDecisionLocked(s.id, s.client, s.principal.Name(), pair.Permission, pair.Target.String(), DecidedByRateLimit, AutoDecisionRateLimited, decisionDetails{timing: &timing}, "")
			return &AutoDecideRateLimitError{RetryAfter: limited.Wait}
		}
		label := classifyDecisionAuditLabel(res, callErr)
		details := decisionDetails{id: decisionID, model: res.Model, explanation: res.Reason, stage: res.Stage, timing: &timing}
		c.auditAutoDecisionLocked(s.id, s.client, s.principal.Name(), pair.Permission, pair.Target.String(), DecidedByDecider, label, details, "")
		c.auditDecisionDetailLocked(s.id, s.client, s.principal.Name(), decisionID, label, input, config.AutoMethodAuto, res, trace.Calls(), update.elapsed)
		if err := c.flushStateLocked(); err != nil {
			return err
		}
		if callErr != nil {
			return ErrPolicyUnavailable
		}
		return nil
	}
	res, err := c.runPolicyUpdateLocked(ctx, s, work, publish)
	if err != nil {
		return nil, err
	}
	now = c.now().UTC()
	if err := current(now); err != nil {
		return nil, err
	}
	if !res.Approved || pair.Target.Kind == grants.TargetStoredSecret && (stored == nil || c.availableStoredLocked(pair.Target.Secret) != stored) {
		return nil, nil
	}
	if g := c.findImplicitLiveGrantLocked(op, s, pair, binding.id, resource, now); g != nil {
		g.display = convscope.NewGrantDisplay(input.Request, []string{res.Policy})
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
	g := c.installAutoIntentGrantLocked(s, ps, binding, id, meta, now)
	g.display = convscope.NewGrantDisplay(input.Request, []string{res.Policy})
	return g, nil
}
