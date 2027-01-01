package credservice

import (
	"context"
	"errors"
	"time"

	"github.com/zksecurity/baxter/internal/decider"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/grants/grantval"
)

var errPolicyPaused = errors.New("policy paused until a new user message")

// All decisions by the policy agent share this clock. Save it with the
// saved conversation, independently of sessions and issued credentials.
// The original message timestamp prevents rereads from counting as new input.
type policyActivity struct {
	LastUser, LastActive, PauseAt time.Time
	Paused                        bool
}

func (a policyActivity) active(now time.Time) bool {
	return !a.Paused && now.Before(a.PauseAt)
}

func (s *sessionState) setPolicyIdle(idle time.Duration, now time.Time) {
	s.policyIdle = idle
	a := &s.history.activity
	// A longer configuration cannot wake a policy that has already paused.
	if a.active(now) {
		if next := a.LastActive.Add(idle); !next.Equal(a.PauseAt) {
			a.PauseAt = next
			s.history.changed()
		}
	}
}

// Only an authenticated user message can resume a paused policy. Use its
// source time, even when the first request arrives much later.
func (c *memoryCore) policyUserMessageLocked(s *sessionState, at, now time.Time) {
	a := &s.history.activity
	if !at.After(a.LastUser) {
		return
	}
	a.LastUser = at
	s.history.changed()
	if at.After(now) {
		at = now
	}
	if at.After(a.LastActive) {
		start := !a.active(now)
		a.Paused = false
		s.policyUsed(at)
		if start && a.active(now) {
			c.scheduleSlotExpiryLocked(s, now)
		}
	}
}

// Called with the authority lock held, only for user messages or an admitted
// operation under the automatic policy. Health checks never count as use.
func (s *sessionState) policyUsed(at time.Time) {
	a := &s.history.activity
	if at.After(a.LastActive) {
		a.LastActive = at
		a.PauseAt = at.Add(s.policyIdle)
		s.history.changed()
	}
}

func (c *memoryCore) pausePolicyLocked(s *sessionState, now time.Time) {
	a := &s.history.activity
	if a.Paused || a.PauseAt.IsZero() || a.active(now) {
		return
	}
	a.Paused = true
	s.policyEpoch++
	c.clearAutoPolicyLocked(s)
	// If a write was in progress, the pause explains why it had no result.
	s.history.finish(a.PauseAt, "")
	s.history.record(PolicyEvent{At: a.PauseAt, Source: "Policy Paused"})
}

func (c *memoryCore) reportPausedLocked(s *sessionState, pair grants.Pair, details decisionDetails) {
	if s.asks != nil {
		s.asks[pair] = grantval.AskPaused
	}
	details.explanation = decider.ReasonPolicyPaused
	details.source = "agent"
	details.revision = s.history.Current
	c.auditAutoDecisionLocked(s.id, s.client, s.principal.Name(), pair.Permission, pair.Target.String(), DecidedByPolicy, AutoDecisionDeny, details, "")
}

// Git needs a connection before it can name the refs to authorize. If the
// automatic policy is idle, check for a new user message before opening it.
// The actual ref checks, never this read, decide and record use of the policy.
func (c *memoryCore) checkPushActivityLocked(ctx context.Context, s *sessionState, pair grants.Pair) error {
	if c.cfg.HasConversation(s.client) && !s.history.activity.active(c.now().UTC()) {
		check := c.policyCheckLocked(s)
		if err := check.waitLocked(ctx); err != nil {
			return err
		}
		if !s.history.activity.active(c.now().UTC()) {
			source, err := check.conversationLocked(&decider.PolicyTiming{})
			if err != nil {
				return err
			}
			_, err = c.runPolicyUpdateLocked(ctx, s, func(ctx context.Context, _ func() bool) policyUpdate {
				_, err := source.Turns(ctx)
				return policyUpdate{err: err}
			}, func(update policyUpdate, _ bool) error {
				if err := check.currentLocked(ctx, c.now().UTC()); err != nil {
					return err
				}
				if update.err != nil && !errors.Is(update.err, errPolicyPaused) {
					return ErrPolicyUnavailable
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
	}
	if !s.history.activity.active(c.now().UTC()) {
		if s.history.activity.Paused {
			c.reportPausedLocked(s, pair, decisionDetails{})
		}
		return c.missingGrantLocked(s, []grants.Pair{pair})
	}
	return nil
}
