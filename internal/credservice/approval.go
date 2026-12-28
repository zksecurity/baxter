package credservice

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	"github.com/zksecurity/baxter/internal/config"
)

type approvalTermsCtxKey struct{}

// WithApprovalTerms requires approval to match the terms from a rendered page.
func WithApprovalTerms(ctx context.Context, terms string) context.Context {
	return context.WithValue(ctx, approvalTermsCtxKey{}, terms)
}

type requestNonceCtxKey struct{}

// WithRequestNonce binds a review, approval, or decline to the exact request
// instance a form was rendered for. Request IDs are short and can be reused
// after a request is forgotten (terminal grace, per-identity eviction cap, or
// Baxter restart), so a per-request random nonce distinguishes a stale form
// from a later request that drew the same ID. Passing an empty nonce still
// enforces the check and fails with ErrRequestReplaced.
func WithRequestNonce(ctx context.Context, nonce string) context.Context {
	return context.WithValue(ctx, requestNonceCtxKey{}, nonce)
}

// ApproverSessionCheck verifies that the UI session performing a review or
// authority mutation is still live and returns its current verified groups
// along with a release function that must be called after the mutation
// completes (before releasing the core lock). Returning ok=false causes the
// operation to fail with ErrApproverSessionEnded; release is not called when
// ok is false.
type ApproverSessionCheck func() (groups []string, release func(), ok bool)

type approverSessionCheckCtxKey struct{}

// WithApproverSessionCheck binds a review or authority mutation to a live UI
// session check invoked under the core lock before returning or committing.
func WithApproverSessionCheck(ctx context.Context, check ApproverSessionCheck) context.Context {
	if check == nil {
		return ctx
	}
	return context.WithValue(ctx, approverSessionCheckCtxKey{}, check)
}

func acquireActorSession(ctx context.Context, fallback []string) ([]string, func(), error) {
	if ctx == nil {
		return fallback, func() {}, nil
	}
	check, ok := ctx.Value(approverSessionCheckCtxKey{}).(ApproverSessionCheck)
	if !ok || check == nil {
		return fallback, func() {}, nil
	}
	liveGroups, release, live := check()
	if !live {
		return nil, nil, ErrApproverSessionEnded
	}
	if release == nil {
		release = func() {}
	}
	return liveGroups, release, nil
}

func checkActorSessionOnce(ctx context.Context, fallback []string) ([]string, error) {
	liveGroups, release, err := acquireActorSession(ctx, fallback)
	if err != nil {
		return nil, err
	}
	release()
	return liveGroups, nil
}

// RequestNonceFromContext returns the request nonce attached via
// WithRequestNonce and reports whether one was attached.
func RequestNonceFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	nonce, ok := ctx.Value(requestNonceCtxKey{}).(string)
	return nonce, ok
}

func checkRequestNonce(ctx context.Context, pr *pendingRequest) error {
	submitted, ok := RequestNonceFromContext(ctx)
	if !ok || pr.nonce == "" || submitted != pr.nonce {
		return ErrRequestReplaced
	}
	return nil
}

// Bind approval to the reviewed text, expanded rules and the policy
// context in which this agent will use them.
func (c *memoryCore) reviewTermsLocked(pr *pendingRequest, enrollmentExpires time.Time, intentCeiling []config.RuleSummary, previous []approvedMessage) string {
	digest := sha256.New()
	fmt.Fprintf(digest, "%q %q %q %q %d\n", pr.id, pr.principalID, pr.identity.Client, pr.identity.Name, enrollmentExpires.UnixNano())
	if pr.intent != nil {
		fmt.Fprintf(digest, "intent %q %d %t %d %q\n", pr.intent.intentID, pr.intent.spec.accessDur, pr.intent.spec.refresh, pr.intent.spec.maxDur, pr.intent.text)
		fmt.Fprintf(digest, "client policy %q\n", c.cfg.ClientPolicy(pr.identity.Client))
		for _, msg := range previous {
			fmt.Fprintf(digest, "message %q %q\n", msg.ID, msg.Text)
		}
		fmt.Fprintf(digest, "policy %q\n", pr.intent.policy)
		for _, r := range intentCeiling {
			fmt.Fprintf(digest, "ceiling %q %q\n", r.Permission, r.Target)
		}
	}
	return hex.EncodeToString(digest.Sum(nil))
}

func (c *memoryCore) findRequestLocked(id string, now time.Time) *pendingRequest {
	pr := c.pendingByID[id]
	if pr == nil {
		return nil
	}
	if c.pendingPastGraceLocked(pr, now) {
		c.removeTerminalLocked(pr)
		return nil
	}
	if pr.state == RequestPending && !now.Before(pr.expiresAt) {
		c.expirePendingIfDueLocked(pr, now)
		if s := c.sessionsByID[pr.sessionID]; s != nil {
			c.pruneSessionLocked(s, now)
		}
	}
	return pr
}
func (c *memoryCore) ApprovePageView(ctx context.Context, requestID string) (*ApprovePageView, error) {
	return c.approvePageView(ctx, requestID, "", nil, nil)
}

func (c *memoryCore) approvePageView(ctx context.Context, requestID, actor string, groups []string, checkAccess func(*pendingRequest) ([]string, error)) (*ApprovePageView, error) {
	c.mu.Lock()
	if c.closed {
		c.unlock()
		return nil, ErrClosed
	}
	now := c.now().UTC()
	pr := c.findRequestLocked(requestID, now)
	if pr == nil {
		c.unlock()
		return nil, ErrRequestNotFound
	}
	if _, ok := RequestNonceFromContext(ctx); ok {
		if err := checkRequestNonce(ctx, pr); err != nil {
			c.unlock()
			return nil, err
		}
	}
	if checkAccess != nil {
		liveGroups, err := checkAccess(pr)
		if err != nil {
			c.unlock()
			return nil, err
		}
		groups = liveGroups
	}
	defer c.unlock()
	identity := pr.identity
	active := c.active[pr.principalID]
	if active != nil && !c.pruneSessionLocked(active, now) {
		active = nil
	}
	// A renewal does not change the certificate used to submit this request.
	if s := c.sessionsByID[pr.sessionID]; s != nil && pr.state == RequestPending {
		identity.EnrollmentExpires = c.identityDeadlineLocked(s.principal, now)
	}

	approvedGrantsActive := pr.state == RequestApproved && active != nil
	var intentView *ApproveIntentView
	var intentCeiling []config.RuleSummary
	var previous []approvedMessage
	if pr.intent != nil {
		intentCeiling = pr.intent.ceiling
		if pr.state == RequestPending {
			intentCeiling = ceilingOf(c.cfg, pr.intent.text, pr.intent.policy, pr.identity.Client, actor, groups)
			previous = approvedMessages(active, pr.intent, now)
		}
		approvedGrantsActive = approvedGrantsActive && active.intents[pr.intent.intentID] != nil
		intentView = &ApproveIntentView{
			IntentID:    pr.intent.intentID,
			Text:        pr.intent.text,
			Policy:      pr.intent.policy,
			Lifetime:    pr.intent.spec.accessDur,
			MaxLifetime: pr.intent.spec.maxDur,
			Refresh:     pr.intent.spec.refresh,
			Ceiling:     slices.Clone(intentCeiling),
		}
	}

	var history string
	if c.db != nil {
		history = historyID(c.cfg.AgentIdentity.NamespaceID, identity.Name)
	}
	return &ApprovePageView{Library: c.displayConfig.Library,
		HistoryID:            history,
		Identity:             identity,
		ApprovedGrantsActive: approvedGrantsActive,
		Terms:                c.reviewTermsLocked(pr, identity.EnrollmentExpires, intentCeiling, previous),
		Instance:             c.cfg.Instance,
		RequestID:            pr.id,
		RequestNonce:         pr.nonce,
		ShortID:              shortID(pr.id),
		State:                pr.state,
		SessionID:            pr.sessionID,
		SessionShort:         shortID(pr.sessionID),
		Intent:               intentView,
		Lifetime:             pr.lifetime,
		Refresh:              pr.refresh,
		CreatedAt:            pr.createdAt,
		ExpiresAt:            pr.expiresAt,
		ExpiresIn:            max(0, pr.expiresAt.Sub(now)),
	}, nil
}

func (c *memoryCore) actorSubject(ctx context.Context, actorUsername string) (issuer, subject string) {
	if id, ok := actorIdentityFromContext(ctx); ok {
		return id.issuer, id.subject
	}
	return c.cfg.IDP.Issuer, actorUsername
}

// ApproveRequest checks the live owner session, review nonce and terms
// under the same lock as installing the approved message or policy.
func (c *memoryCore) ApproveRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) (*ApproveRequestResult, error) {
	c.mu.Lock()
	defer c.unlock()
	if c.isClosedLocked() {
		return nil, ErrClosed
	}
	// Hold the UI session lock alongside c.mu through final validation and grant
	// installation so logout or session eviction is strictly ordered before or
	// after the approval commits.
	liveGroups, releaseSession, err := acquireActorSession(ctx, actorGroups)
	if err != nil {
		return nil, err
	}
	defer releaseSession()
	actorGroups = liveGroups
	now := c.now().UTC()
	actorIssuer, actorSub := c.actorSubject(ctx, actorUsername)

	pr := c.findRequestLocked(requestID, now)
	if pr == nil {
		return nil, ErrRequestNotFound
	}
	if err := checkRequestNonce(ctx, pr); err != nil {
		return nil, err
	}
	if pr.state != RequestPending {
		res := &ApproveRequestResult{
			RequestID: pr.id,
			Status:    pr.state,
			Reason:    pr.reason.String(),
		}
		if pr.intent != nil {
			res.IntentID = pr.intent.intentID
		}
		return res, ErrRequestNotPending
	}
	s, ok := c.sessionsByID[pr.sessionID]
	if !ok || !c.pruneSessionLocked(s, now) {
		c.markPendingTerminalLocked(pr, RequestExpired, reasonIdentityAuthorityEnded, now)
		return nil, ErrInvalidSession
	}

	if pr.intent == nil || !canApproveIntent(c.cfg, pr.intent, pr.identity.Client, actorUsername, actorGroups) {
		c.queueWarnLocked("approval_denied", "agent_id", pr.identity.Name, "session", pr.sessionID, "request", pr.id, "actor", actorUsername)
		res := &ApproveRequestResult{
			RequestID: pr.id,
			Status:    pr.state,
			Reason:    "not_authorized",
		}
		if pr.intent != nil {
			res.IntentID = pr.intent.intentID
		}
		return res, ErrNotAuthorized
	}
	submitted, _ := ctx.Value(approvalTermsCtxKey{}).(string)
	if submitted == "" {
		return nil, ErrApprovalTermsChanged
	}

	var intentCeiling []config.RuleSummary
	var previous []approvedMessage
	if pr.intent != nil {
		intentCeiling = ceilingOf(c.cfg, pr.intent.text, pr.intent.policy, pr.identity.Client, actorUsername, actorGroups)
		previous = approvedMessages(s, pr.intent, now)
	}
	if submitted != c.reviewTermsLocked(pr, c.identityDeadlineLocked(s.principal, now), intentCeiling, previous) {
		return nil, ErrApprovalTermsChanged
	}
	it, err := c.installApprovedIntentLocked(s, pr, intentCeiling, actorUsername, actorGroups, actorIssuer, actorSub, now)
	if err != nil {
		return nil, err
	}
	s.lastUsedAt.record(now)
	c.markPendingTerminalLocked(pr, RequestApproved, terminalReason{}, now)

	return &ApproveRequestResult{
		RequestID: pr.id,

		IntentID: it.id, Status: RequestApproved, ExpiresAt: it.expiry(),
	}, nil
}

// DeclineRequest ends a pending request immediately and requires the actor to be
// authorized for every pair in the request (§5.2 step 4, §6a). Callers must
// attach the reviewed request's nonce via WithRequestNonce.
func (c *memoryCore) DeclineRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) error {
	c.mu.Lock()
	defer c.unlock()
	if c.isClosedLocked() {
		return ErrClosed
	}
	liveGroups, releaseSession, err := acquireActorSession(ctx, actorGroups)
	if err != nil {
		return err
	}
	defer releaseSession()
	actorGroups = liveGroups

	now := c.now().UTC()

	pr := c.findRequestLocked(requestID, now)
	if pr == nil {
		return ErrRequestNotFound
	}
	if err := checkRequestNonce(ctx, pr); err != nil {
		return err
	}
	if pr.state != RequestPending {
		return ErrRequestNotPending
	}
	if pr.intent == nil || !canApproveIntent(c.cfg, pr.intent, pr.identity.Client, actorUsername, actorGroups) {
		c.queueWarnLocked("approval_decline_denied", "request", pr.id, "actor", actorUsername)
		return ErrNotAuthorized
	}
	// As with approval, check the deadline at the decision point, after
	// authorization and while the approver session is still locked.
	now = c.now().UTC()
	c.expirePendingIfDueLocked(pr, now)
	declined := pr.state == RequestPending
	if declined {
		c.markPendingTerminalLocked(pr, RequestDeclined, reasonRequestDeclined, now)
	}
	if s := c.sessionsByID[pr.sessionID]; s != nil {
		c.pruneSessionLocked(s, now)
	}
	if !declined {
		return ErrRequestNotPending
	}

	c.queueInfoLocked("request_declined", "agent_id", pr.identity.Name, "session", pr.sessionID, "request", pr.id, "actor", actorUsername)
	return nil
}
