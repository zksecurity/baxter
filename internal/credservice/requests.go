package credservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/enroll"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/gwcompat"
	"github.com/zksecurity/baxter/internal/logtext"
	"github.com/zksecurity/baxter/internal/requestid"
	"github.com/zksecurity/baxter/internal/termtext"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

const (
	maxLiveGrantsPerIdentity  = 512
	maxSubmissionsPerIdentity = 4
	maxRequestIDAttempts      = 64
)

var (
	errLiveGrantLimit            = errors.New("identity live grant limit reached")
	errSubmissionLimit           = errors.New("identity submission limit reached")
	errInvalidDefaultLifetime    = errors.New("invalid defaults.lifetime")
	errInvalidDefaultRedemptions = errors.New("invalid defaults.max_redemptions")
	errEmptyRequest              = errors.New("at least one pair is required")
	errOperationFenced           = errors.New("access changed during the request")
	errRequestIDCollision        = errors.New("request ID collision retry limit exceeded")
)

// ErrActiveIdentityLimit reports that the client already has max_sessions
// active identities, so another identity cannot start using access.
var ErrActiveIdentityLimit = errors.New("client active identity limit reached")

// PairIssue identifies a rejected input by its zero-based position. It does not
// echo unvalidated input, which can include a credential pasted in error.
type PairIssue struct {
	Index      int          `json:"index"`
	Code       errcode.Code `json:"code"`
	Message    string       `json:"message"`
	Usage      string       `json:"usage,omitempty"`
	Suggestion string       `json:"suggestion,omitempty"`
	// Alternative is an allowed pair to request instead of a pair policy
	// refuses, when one exists.
	Alternative *GrantNeed `json:"alternative,omitempty"`
	// Capability names the capability the input at Index requested and
	// Pair the expanded pair the issue is about. Both come from config and
	// the validated target, never echoing unvalidated input.
	Capability string `json:"capability,omitempty"`
	Pair       string `json:"pair,omitempty"`
}

type batchError struct {
	issues []PairIssue
	// retryAfter is the longest wait an upstream rate limit asked for,
	// for the pairs refused with errcode.RateLimited.
	retryAfter time.Duration
}

func (e *batchError) Error() string { return "The batch was rejected. See the listed pairs." }

// RequestPairResult describes the terms of a requested or live pair.
type RequestPairResult struct {
	Permission           string `json:"permission"`
	Target               string `json:"target"`
	RepoFullName         string `json:"repo_full_name,omitempty"`
	RepoID               int64  `json:"repo_id,omitzero"`
	RawDeliverable       bool   `json:"raw_deliverable,omitempty"`
	MaxRedemptions       int    `json:"max_redemptions,omitzero"`
	RemainingRedemptions *int   `json:"remaining_redemptions,omitzero"`
	Lifetime             string `json:"lifetime"`
	AccessDuration       string `json:"access_duration,omitempty"`
	MaxLifetime          string `json:"max_lifetime,omitempty"`
	Refresh              bool   `json:"refresh"`
	// Capability names the capability the pair was requested through.
	Capability  *CapabilityRefView `json:"capability,omitzero"`
	Scope       *[]string          `json:"scope,omitzero"`
	Disposition Disposition        `json:"disposition,omitempty"`
	Outcome     PairOutcome        `json:"outcome,omitempty"`
	GrantID     string             `json:"grant_id,omitempty"`
	ExpiresAt   *time.Time         `json:"expires_at,omitzero"`
	// Deadline is when a live grant ends at the latest, however it
	// refreshes: approval plus its maximum lifetime.
	Deadline *time.Time `json:"deadline,omitzero"`
}

func canDeliverRaw(cfg *config.Config, pair grants.Pair) (rawDeliverable bool) {
	switch pair.Permission {
	case secretpolicy.PermTokenRaw:
		rawDeliverable = true
	case secretpolicy.PermTokenUse:
		rawDeliverable = cfg.Secrets[pair.Target.Secret].Raw
	}
	return rawDeliverable
}

func deadlinePointer(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func pairResult(ps pairWithSpec) RequestPairResult {
	res := RequestPairResult{
		Permission: ps.pair.Permission, Target: ps.pair.Target.String(),
		RawDeliverable: ps.rawDeliverable, MaxRedemptions: ps.maxRedemptions,
		Lifetime: ps.spec.lifetimeLabel, Refresh: ps.spec.refresh,
		Capability: capabilityRefView(ps.capability),
	}
	if ps.spec.accessDur != 0 {
		res.AccessDuration = grantval.FormatLifetime(ps.spec.accessDur)
	}
	if ps.spec.maxDur != 0 {
		res.MaxLifetime = grantval.FormatLifetime(ps.spec.maxDur)
	}
	if ps.scope != nil {
		scope := make([]string, 0, len(ps.scope))
		for _, pair := range ps.scope {
			scope = append(scope, pair.Target.String())
		}
		res.Scope = &scope
	}
	return res
}

func (c *memoryCore) effectiveGrantSpecLocked(g *grantState, pair grants.Pair) pairWithSpec {
	rawDeliverable := canDeliverRaw(c.cfg, pair)
	return pairWithSpec{
		pair:               pair,
		spec:               pairGrantSpec{lifetimeLabel: g.lifetime, accessDur: g.accessDuration, refresh: g.refreshable, maxDur: g.maxLifetime},
		scope:              slices.Clone(g.hetznerScope),
		branchPrefix:       g.branchPrefix,
		agentName:          g.agentName,
		client:             g.client,
		capability:         g.capability,
		cloudflareResource: g.cloudflareResource,
		maxRedemptions:     g.maxRedemptions,
		rawDeliverable:     rawDeliverable,
	}
}

func (c *memoryCore) liveGrantResultLocked(s *sessionState, g *grantState, pair grants.Pair) RequestPairResult {
	res := pairResult(c.effectiveGrantSpecLocked(g, pair))
	b := g.repoBindings[repoSlug(pair)]
	res.RepoFullName, res.RepoID = b.slug, b.id
	res.GrantID = g.id
	res.RemainingRedemptions = g.remainingRawBudget()
	res.ExpiresAt = deadlinePointer(earliestDeadline(g.expiry(), s.deadline))
	res.Deadline = deadlinePointer(g.hardDeadline())
	return res
}

// Only in-flight preparations need a fence entry. Withdrawal invalidates it
// without keeping a tombstone for idle identities.
type requestFence struct {
	peer   enroll.Peer
	ctx    context.Context
	cancel context.CancelFunc
	users  int
}

func (c *memoryCore) fenceRequestsLocked(id string) {
	if fence := c.operations[id]; fence != nil {
		delete(c.operations, id)
		fence.cancel()
	}
}

func (c *memoryCore) captureRequestFenceLocked(id string, peer enroll.Peer, countSubmission bool) (*requestFence, error) {
	if countSubmission {
		if c.submissions[id] >= maxSubmissionsPerIdentity {
			return nil, errSubmissionLimit
		}
		c.submissions[id]++
	}
	fence := c.operations[id]
	if fence == nil {
		ctx, cancel := context.WithCancel(c.baseCtx)
		fence = &requestFence{peer: peer, ctx: ctx, cancel: cancel}
		c.operations[id] = fence
	}
	fence.users++
	return fence, nil
}

func (c *memoryCore) dropRequestFence(id string, fence *requestFence, countSubmission bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if countSubmission {
		c.submissions[id]--
		if c.submissions[id] == 0 {
			delete(c.submissions, id)
		}
	}
	fence.users--
	if fence.users == 0 && c.operations[id] == fence {
		c.fenceRequestsLocked(id)
	}
}

func (c *memoryCore) activePendingLocked(s *sessionState, now time.Time) *pendingRequest {
	if s == nil {
		return nil
	}
	for _, pr := range s.pending {
		if pr.state == RequestPending && now.Before(pr.expiresAt) {
			return pr
		}
	}
	return nil
}

func (c *memoryCore) recordSubmissionLocked(identity Identity, recID string, linked *pendingRequest, now time.Time) *requestRecord {
	c.recordSeq++
	rec := &requestRecord{
		id:          recID,
		seq:         c.recordSeq,
		principalID: identity.ID(),
		client:      identity.Client(),
		createdAt:   now,

		pending: linked,
	}
	c.retainRecordLocked(rec)
	c.setLatestLocked(identity, rec)
	return rec
}

// createIntent prepares an immutable submission. Every retry gets a receipt,
// but identical pending content shares the same review and deadline.
func (c *memoryCore) createIntent(ctx context.Context, identity Identity, in CreateIntentInput, fence *requestFence) (*CreateIntentResult, error) {
	id := identity.ID()
	c.mu.Lock()
	if err := c.checkIdentityLocked(identity, c.now().UTC()); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	if c.operations[id] != fence {
		c.mu.Unlock()
		return nil, errOperationFenced
	}
	cfg := c.cfg
	c.mu.Unlock()

	var normalizedIntentText string
	if len(in.Text) > MaxIntentBytes {
		return nil, &intentValidationError{code: errcode.InvalidInput, status: http.StatusBadRequest, message: fmt.Sprintf("Intent text must be at most %d bytes (16 KiB).", MaxIntentBytes)}
	}
	var err error
	if in.Text != "" || in.Policy == "" {
		normalizedIntentText, err = termtext.NormalizeIntentText(in.Text)
		if err != nil {
			return nil, &intentValidationError{code: errcode.InvalidInput, status: http.StatusBadRequest, message: err.Error() + "."}
		}
	}
	if in.Policy != "" {
		// Freeze exactly what the owner will review. Reloads never
		// reinterpret an approved policy using new helper definitions.
		in.Policy, err = cfg.Library.Expand(in.Policy)
		if err != nil {
			return nil, &intentValidationError{code: errcode.InvalidPolicy, status: http.StatusBadRequest, message: err.Error()}
		}
		if err := checkPolicy(in.Policy); err != nil {
			return nil, err
		}
		if len(cfg.PolicyCeiling(identity.Client(), "", nil)) == 0 {
			return nil, &intentValidationError{code: errcode.PermissionDenied, status: http.StatusForbidden, message: "No one can approve a policy for this client."}
		}
	}
	if normalizedIntentText != "" && !cfg.HasIntentApprover(identity.Client()) {

		return nil, &intentValidationError{code: errcode.PermissionDenied, status: http.StatusForbidden, message: "Approved messages are disabled for this client. See bx caps for its policy."}
	}
	intentSpec, err := parseIntentSpec(in.Lifetime, in.Refresh, cfg.IntentLifetime(identity.Client()))
	if err != nil {
		return nil, &intentValidationError{code: errcode.InvalidLifetime, status: http.StatusBadRequest, message: err.Error()}
	}

	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, err
	}
	if cfg != c.cfg || c.operations[id] != fence {
		return nil, errOperationFenced
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := c.active[id]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	existing := c.activePendingLocked(s, now)
	if existing != nil {
		if existing.intent.text != normalizedIntentText || existing.intent.policy != in.Policy || !sameIntentTerms(existing.intent.spec, intentSpec) {
			return nil, &intentValidationError{
				code:    errcode.PendingReview,
				status:  http.StatusConflict,
				message: "A different request is already waiting for review. Clear the pending request with \"bx clear\" first.",
			}
		}
	}
	if s != nil && normalizedIntentText != "" && len(approvedMessages(s, &pendingIntent{text: normalizedIntentText}, now)) >= MaxActiveIntentsPerIdentity {
		return nil, &intentValidationError{code: errcode.LimitReached, status: http.StatusTooManyRequests, message: "This agent has 16 active messages. End the exchange with bx intent rm before starting another."}
	}
	if in.Policy != "" && s != nil && c.policyCountLocked(s, now) >= maxPoliciesPerIdentity {
		return nil, &intentValidationError{code: errcode.LimitReached, status: http.StatusTooManyRequests, message: "This identity has 16 policies. End one with bx intent rm, or ask for one policy that has all of it."}
	}
	if err := gwcompat.Check(ctx); err != nil {
		return nil, err
	}

	recID, err := c.allocateRequestIDLocked(id, now)
	if err != nil {
		return nil, err
	}
	pr := existing
	if pr == nil {
		newIntentID, err := generateRandomID("int_")
		if err != nil {
			return nil, err
		}
		reqNonce, err := generateRandomID("")
		if err != nil {
			return nil, err
		}
		pendingGeneration, err := generateRandomID("")
		if err != nil {
			return nil, err
		}
		if s == nil {
			var err error
			s, err = c.startSlotLocked(identity, now, slotForPending)
			if err != nil {
				return nil, err
			}
		} else if !s.countedSlot {
			// Promoting a zero-grant stream-only slot into max_sessions must check
			// the client's grant/pending slot budget. Once promoted, it remains in
			// max_sessions until the slot ends rather than shifting back into the
			// stream-only pool.
			if err := c.checkSlotCapacityLocked(s.client, slotForPending, now); err != nil {
				return nil, err
			}
			s.countedSlot = true
		} else if len(s.grants) == 0 && len(s.pending) == 0 {
			// A counted slot whose last grant ended while a stream kept it alive
			// still holds a max_sessions slot, so adding a pending request checks
			// only the pending-only cap without double-counting the slot.
			if err := c.checkPendingCapLocked(s.client, now); err != nil {
				return nil, err
			}
		}

		principal := identity.principal()
		pr = &pendingRequest{
			identity: enrollmentView(principal, principal.NotAfter(), c.identityDeadlineLocked(principal, now)),
			id:       recID, generation: pendingGeneration, nonce: reqNonce, principalID: id, sessionID: s.id,
			intent:   &pendingIntent{intentID: newIntentID, text: normalizedIntentText, policy: in.Policy, spec: intentSpec},
			lifetime: grantval.FormatLifetime(intentSpec.accessDur), refresh: intentSpec.refresh,
			state: RequestPending, createdAt: now, expiresAt: earliestDeadline(now.Add(c.cfg.Requests.EffectiveExpiry()), s.deadline),
			done: make(chan struct{}),
		}
		c.scheduleRequestExpiryLocked(s, pr, now)
		s.pending[recID], c.pendingByID[recID] = pr, pr
		s.nextPendingExpiry = earliestDeadline(s.nextPendingExpiry, pr.expiresAt)
		c.scheduleSlotExpiryLocked(s, now)
		c.queueInfoLocked("request_created", append([]any{"session", s.id, "request", recID, "client", s.client}, submittedIntentLogArgs(pr.intent)...)...)
		c.auditRequestDetailLocked(s, pr)
	}
	c.cleanupEvictedIDLocked(recID, now)
	c.recordSubmissionLocked(identity, recID, pr, now)
	result := &CreateIntentResult{IntentID: pr.intent.intentID, RequestID: recID, PendingID: pr.id,
		ApprovalURL: c.approvalURLLocked(pr.id), Status: RequestPending, Lifetime: pr.lifetime, Refresh: pr.refresh, ExpiresAt: pr.expiresAt.UTC()}
	if pr.intent.spec.maxDur > 0 {
		result.MaxLifetime = grantval.FormatLifetime(pr.intent.spec.maxDur)
	}
	return result, nil
}

func (c *memoryCore) scheduleRequestExpiryLocked(s *sessionState, pr *pendingRequest, now time.Time) {
	pr.expiryTimer = time.AfterFunc(max(0, pr.expiresAt.Sub(now)), func() {
		c.mu.Lock()
		defer c.unlock()
		if c.closed {
			return
		}
		now := c.now().UTC()
		if pr.state == RequestPending && now.Before(pr.expiresAt) {
			c.scheduleRequestExpiryLocked(s, pr, now)
			return
		}
		c.expirePendingIfDueLocked(pr, now)
		if c.sessionsByID[s.id] == s {
			c.pruneSessionLocked(s, now)
		}
	})
}

// allocateRequestIDLocked picks an unused short request ID without mutating any
// history or pending state; past-grace entries are cleaned only at commit.
func (c *memoryCore) allocateRequestIDLocked(owner string, now time.Time) (string, error) {
	gen := c.newRequestID
	if gen == nil {
		gen = requestid.Generate
	}
	for range maxRequestIDAttempts {
		id, err := gen()
		if err != nil {
			return "", err
		}
		if pr := c.pendingByID[id]; pr != nil && !c.pendingPastGraceLocked(pr, now) {
			continue
		}
		if rec := c.recordsByID[id]; rec != nil && !c.recordPastGraceLocked(rec, now) {
			continue
		}
		if latest := c.latestByID[id]; latest != nil && latest.principalID != owner {
			continue
		}
		return id, nil
	}
	return "", errRequestIDCollision
}

func (c *memoryCore) cleanupEvictedIDLocked(id string, now time.Time) {
	if pr := c.pendingByID[id]; pr != nil && c.pendingPastGraceLocked(pr, now) {
		c.removeTerminalLocked(pr)
	}
	if rec := c.recordsByID[id]; rec != nil && c.recordPastGraceLocked(rec, now) {
		c.removeRecordLocked(rec)
	}
}

func (c *memoryCore) approvalURLLocked(id string) string {
	return c.cfg.StatusPage.EffectiveBaseURL() + "/approve/" + id
}

type clearPendingResult struct {
	CanceledRequestIDs []string `json:"canceled_request_ids"`
}

func (c *memoryCore) clearPending(ctx context.Context, identity Identity) (clearPendingResult, error) {
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return clearPendingResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return clearPendingResult{}, err
	}
	if err := gwcompat.Check(ctx); err != nil {
		return clearPendingResult{}, err
	}
	owner := identity.ID()
	res := clearPendingResult{CanceledRequestIDs: []string{}}
	s := c.active[owner]
	if s == nil || !c.pruneSessionLocked(s, now) {
		return res, nil
	}
	for _, pr := range s.pending {
		c.markPendingTerminalLocked(pr, RequestCanceled, reasonClearedByIdentity, now)
		c.queueInfoLocked("request_cancelled", "session", s.id, "request", pr.id, "reason", reasonClearedByIdentity.String())
		res.CanceledRequestIDs = append(res.CanceledRequestIDs, pr.id)
	}
	slices.Sort(res.CanceledRequestIDs)
	c.pruneSessionLocked(s, now)
	return res, nil
}

// auditRequestDetailLocked records at debug level what a request asks a person for, and the
// intents that are active. With the answer of the person, it tells what a decision on the
// same access should have been.
func (c *memoryCore) auditRequestDetailLocked(s *sessionState, pr *pendingRequest) {
	if !c.audit.debugEnabled() {
		return
	}
	args := []any{"session", s.id, "request", pr.id, "client", s.client,
		"intents", slices.Sorted(maps.Keys(s.intents))}
	if it := pr.intent; it != nil {
		text, err := logtext.JSON(it.text) // unlike the intent_text of request_created, exactly as written
		if err != nil {
			return
		}
		args = append(args, "intent", it.intentID, "text", text)
		if it.policy != "" {
			args = append(args, "policy", it.policy)
		}
	}
	c.queueDebugLocked("request_detail", args...)
}

// auditGrantDetailLocked records at debug level what a grant gives. A person may approve only a
// part of a request.
func (c *memoryCore) auditGrantDetailLocked(sessionID string, g *grantState) {
	if !c.audit.debugEnabled() {
		return
	}
	if pairs, err := pairsJSON(g.pairs); err == nil {
		c.queueDebugLocked("grant_detail", "session", sessionID, "grant", g.id, "pairs", pairs)
	}
}

func pairsJSON(pairs []grants.Pair) (json.RawMessage, error) {
	type access struct {
		Permission string `json:"permission"`
		Target     string `json:"target"`
	}
	out := []access{}
	for _, p := range pairs {
		out = append(out, access{p.Permission, p.Target.String()})
	}
	return logtext.JSON(out)
}
func (e *batchError) add(index int, permission string, code errcode.Code, message, suggestion string) *PairIssue {
	e.issues = append(e.issues, PairIssue{Index: index, Code: code, Message: message, Suggestion: suggestion})
	return &e.issues[len(e.issues)-1]
}
