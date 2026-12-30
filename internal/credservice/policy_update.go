package credservice

import (
	"context"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/decider"
	"github.com/zksecurity/baxter/internal/enrollproto"
)

// policyUpdate can finish a policy, but cannot create or use a grant. Only
// a waiting, live request gets to do that, after all admission checks.
type policyUpdate struct {
	result   decider.Result
	err      error
	withdraw []*grantState
	elapsed  time.Duration
}

// A policy read, including a read for Git negotiation, must still belong to
// the same enrollment and instructions after every wait outside the lock.
type policyCheck struct {
	core     *memoryCore
	session  *sessionState
	cfg      *config.Config
	revision uint64
}

func (c *memoryCore) policyCheckLocked(s *sessionState) policyCheck {
	return policyCheck{c, s, c.cfg, s.revision}
}

func (p policyCheck) validLocked(now time.Time) error {
	c, s := p.core, p.session
	switch {
	case c.isClosedLocked():
		return ErrClosed
	case c.cfg != p.cfg:
		return ErrConfigChanged
	case c.sessionsByID[s.id] != s || !c.pruneSessionLocked(s, now):
		return ErrInvalidSession
	case s.revision != p.revision:
		return ErrConfigChanged
	}
	return nil
}

func (p policyCheck) currentLocked(ctx context.Context, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := p.validLocked(now); err != nil {
		return err
	}
	return p.core.checkStreamStartLocked(ctx, now)
}

func (p policyCheck) waitLocked(ctx context.Context) error {
	c, s := p.core, p.session
	for s.deciding != nil {
		wait := s.deciding
		c.unlock()
		select {
		case <-ctx.Done():
		case <-wait:
		}
		c.mu.Lock()
		if err := p.currentLocked(ctx, c.now().UTC()); err != nil {
			return err
		}
	}
	return nil
}

// runPolicyUpdateLocked keeps at most one update in flight for this
// enrollment. Until the first model call, stopping the request also stops
// T3 I/O. Once a model starts, its work belongs to the session. A slow
// model can finish after the client disconnects. Expiry, revocation,
// amended instructions, reload and shutdown can all cancel that work.
//
// Both the caller and publish hold c.mu. The unbuffered handoff gives
// exactly one of the two paths responsibility for completing the update.
func (c *memoryCore) runPolicyUpdateLocked(
	request context.Context, s *sessionState,
	work func(context.Context, func() bool) policyUpdate,
	publish func(policyUpdate, bool) error,
) (decider.Result, error) {
	ctx, cancel := context.WithTimeout(s.ctx, enrollproto.PolicyDecisionTimeout)
	stop := context.AfterFunc(request, cancel)
	started := false
	start := func() bool {
		if !started {
			if !stop() || request.Err() != nil {
				return false
			}
			started = true
		}
		return ctx.Err() == nil
	}
	s.cancelDecision = cancel
	s.deciding = make(chan struct{})
	finish := func(answer *policyUpdate, detached bool) error {
		defer func() {
			stop()
			cancel()
			s.cancelDecision = nil
			s.history.finish(c.now().UTC(), "Update Canceled")
			close(s.deciding)
			s.deciding = nil
		}()
		if detached && !started {
			return request.Err()
		}
		if ctx.Err() != nil {
			answer.err = ctx.Err()
			answer.result.Approved = false
			answer.result.Policy = ""
		}
		return publish(*answer, detached)
	}

	result := make(chan policyUpdate)
	c.wg.Go(func() {
		answer := work(ctx, start)
		select {
		case result <- answer:
		case <-request.Done():
			c.mu.Lock()
			defer c.unlockAsync()
			_ = finish(&answer, true)
		}
	})
	c.unlock()
	select {
	case <-request.Done():
		c.mu.Lock()
		return decider.Result{}, request.Err()
	case answer := <-result:
		c.mu.Lock()
		if err := finish(&answer, request.Err() != nil); err != nil {
			return decider.Result{}, err
		}
		if err := request.Err(); err != nil {
			return decider.Result{}, err
		}
		if answer.err != nil {
			return decider.Result{}, nil
		}
		return answer.result, nil
	}
}

// Collect the active operations only once an amendment exists. Ordinary
// requests can reuse the same policy for hundreds of different targets.
// Run Datalog outside the authority lock. Publication rechecks the session
// and its instruction revision before withdrawing any grants.
func (c *memoryCore) policyWithdrawals(ctx context.Context, s *sessionState, it *intentState, policy string) []*grantState {
	c.mu.Lock()
	if ctx.Err() != nil || c.sessionsByID[s.id] != s {
		c.mu.Unlock()
		return nil
	}
	agent, now := s.principal.Name(), c.now().UTC()
	held := make(map[*grantState]decider.RequestInfo)
	for _, g := range s.grants {
		if g.autoIntentID != "" && !g.byManualPolicy && !g.opens() && c.isGrantLiveLocked(g, now) {
			prior := pairWithSpec{pair: g.pairs[0], operation: g.operation, cloudflareResource: g.cloudflareResource}
			held[g] = c.buildDeciderInputLocked(it, prior, agent).Request
		}
	}
	c.mu.Unlock()
	var withdraw []*grantState
	for g, req := range held {
		if !convscope.Evaluate(ctx, policy, convscope.Facts{Agent: agent}, req).Allow {
			withdraw = append(withdraw, g)
		}
	}
	return withdraw
}
