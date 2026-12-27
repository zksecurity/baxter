package credservice

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/cloudflare"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/hcloudproxy/hetznerpolicy"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

var (
	// ErrLocked is returned by every operation while Baxter is waiting for
	// the owner's unlock passphrase (§10b, §12a).
	ErrLocked = errors.New("locked")
	// ErrStoreFenced is returned when the namespace store is fenced pending
	// operator verification and recovery.
	ErrStoreFenced = errors.New("store fenced")
	// ErrAlreadyUnlocked is returned if Unlock is called when already ready.
	ErrAlreadyUnlocked = errors.New("already unlocked")
	// ErrInvalidSession indicates an inactive authority generation.
	ErrInvalidSession = errors.New("identity authority is inactive")
	// ErrRequestNotFound indicates the request handle does not exist.
	ErrRequestNotFound = errors.New("request not found")
	// ErrRequestNotPending indicates the request is already approved, declined, or expired.
	ErrRequestNotPending = errors.New("request is no longer pending")
	// ErrApprovalTermsChanged means issuance would differ from the terms in the submitted form.
	ErrApprovalTermsChanged = errors.New("approval terms changed")
	// ErrRequestReplaced means a decision or review carried a missing, empty, or
	// mismatched request nonce (for example, a stale form for an earlier request
	// whose ID was reused).
	ErrRequestReplaced = errors.New("request ID now names a different request")
	// ErrGrantNotFound indicates the target grant or session was not found.
	ErrGrantNotFound = errors.New("grant or session not found")
	// ErrIntentNotFound indicates the target intent was not found.
	ErrIntentNotFound = errors.New("intent not found")
	// ErrAccessDenied indicates the session lacks a valid live grant for the requested pair.
	ErrAccessDenied = errors.New("access denied")
	// ErrRequestExpired indicates the pending approval request expired.
	ErrRequestExpired = errors.New("request_expired")
	// ErrRequestDeclined indicates the owner declined the approval request.
	ErrRequestDeclined = errors.New("request_declined")
	// ErrNotAuthorized indicates the signed-in user lacks permission for the requested UI action or pair.
	ErrNotAuthorized = errors.New("not authorized")
	// ErrApproverSessionEnded indicates the operator's UI session ended or was
	// replaced before the review or authority mutation committed.
	ErrApproverSessionEnded = errors.New("approver session ended")

	// ErrTooManyPairs indicates a single request_access call exceeded the pair limit.
	ErrTooManyPairs = errors.New("too many pairs in request")
	// ErrInvalidToken indicates an unknown, malformed, or revoked secret token (§6a).
	ErrInvalidToken = errors.New("invalid token")
	// ErrDestinationMismatch indicates a secret token was presented for a destination other than its approved origin (§6a).
	ErrDestinationMismatch = errors.New("destination mismatch")

	// ErrClosed indicates the credential service has been shut down by Close.
	ErrConfigChanged = errors.New("configuration changed during request; retry")
	ErrClosed        = errors.New("credential service closed")
)

// MissingGrantError reports that a session lacks a live grant covering Pair
// (and optionally additional Pairs when a multi-ref operation fails).
// It unwraps to ErrAccessDenied.
type MissingGrantError struct {
	Pair  grants.Pair
	Pairs []grants.Pair
	// Advice holds, per entry of MissingPairs, whether policy would refuse
	// the pair and the allowed alternative if any.
	Advice []PairAdvice
}

func (e *MissingGrantError) Error() string {
	return fmt.Sprintf("%s: missing %s", ErrAccessDenied, e.Pair.String())
}

func (e *MissingGrantError) Unwrap() error {
	return ErrAccessDenied
}

// MissingPairs returns all missing pairs recorded on e.
func (e *MissingGrantError) MissingPairs() []grants.Pair {
	if e == nil {
		return nil
	}
	if len(e.Pairs) > 0 {
		return e.Pairs
	}
	return []grants.Pair{e.Pair}
}

// AdviceFor returns the advice for MissingPairs()[i], or no advice.
func (e *MissingGrantError) AdviceFor(i int) PairAdvice {
	if e == nil || i < 0 || i >= len(e.Advice) {
		return PairAdvice{}
	}
	return e.Advice[i]
}

// Service is the in-process credential-service boundary consumed by the owner
// status and approval UI. Agent-facing HTTP, Git, and SSH handlers depend on
// narrower authorizer interfaces satisfied by *Manager.
type Service interface {
	IsLocked() bool
	HasUnlock() bool
	Unlock(ctx context.Context, in config.UnlockInput) error
	UnlockPlan() *config.UnlockPlan

	// ACL checks for UI and approval access (§5.7, §10b).
	CanAccessUI(username string, groups []string) bool
	CanUnlock(username string, groups []string) bool
	CanViewSessions(username string, groups []string) bool
	CanRevokeAll(username string, groups []string) bool
	CanApprovePair(username string, groups []string, pair grants.Pair) bool

	// Approver operations served on the UI listener (§5.2, §5.6, §5.7, §10b).
	// ReviewRequest verifies a request nonce only when ctx carries WithRequestNonce.
	// ApproveRequest and DeclineRequest require callers to attach the request's
	// nonce via WithRequestNonce (ApproveRequest also requires WithApprovalTerms).
	ReviewRequest(ctx context.Context, requestID, actor string, groups []string) (*ApprovePageView, error)
	ApproveRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) (*ApproveRequestResult, error)
	DeclineRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) error

	// Revocation and read-only status operations governed by gateway:sessions,
	// gateway:revoke, and self-revoke (§5.7, §10b).
	RevokeGrant(ctx context.Context, sessionID, grantID, actorUsername string, actorGroups []string) error
	RevokeIntent(ctx context.Context, sessionID, intentID, actorUsername string, actorGroups []string) error
	ClearIntentCache(ctx context.Context, sessionID, intentID, actorUsername string, actorGroups []string) (int, error)
	RevokeSession(ctx context.Context, sessionID, actorUsername string, actorGroups []string) error
	RevokeIdentity(ctx context.Context, principalID, actorUsername string, actorGroups []string) error
	RevokeAll(ctx context.Context, actorUsername string, actorGroups []string) (int, error)
	StatusSnapshot(ctx context.Context) (*StatusSnapshot, error)
	PolicyHistory(ctx context.Context, id, owner string) (PolicyHistory, error)
	// Stored secrets page: StoredSecrets needs gateway:sessions (checked
	// by the caller), DeleteStoredSecrets gateway:revoke.
	StoredSecrets(ctx context.Context) ([]StoredSecretView, error)
	DeleteStoredSecrets(ctx context.Context, creatorID, id, actorUsername string, actorGroups []string) (int, error)

	Close() error
}

// LifetimesCapability describes Baxter's grant lifetimes: the
// Baxter-wide idle timeout and maximum lifetime, and the rules whose
// access entries set their own. Idle is empty when grants are fixed to the
// maximum lifetime. When several rules cover a pair, the smallest maximum
// applies with its rule's idle timeout.
type LifetimesCapability struct {
	Idle  string             `json:"idle,omitempty"`
	Max   string             `json:"max"`
	Rules []RuleLifetimeTerm `json:"rules,omitempty"`
}

// RuleLifetimeTerm is the idle timeout and maximum lifetime of grants under
// one credential rule whose access entry sets its own lifetimes.
type RuleLifetimeTerm struct {
	Permission string `json:"permission"`
	Target     string `json:"target,omitempty"`
	Idle       string `json:"idle,omitempty"`
	Max        string `json:"max"`
}

// AgentCapability holds the agent-facing connection facts the operator set in
// the `agent` config section. It never carries secrets. Unset fields are
// omitted.
type AgentCapability struct {
	// HTTPSOrigin is the HTTPS origin for enrollment.
	HTTPSOrigin    string `json:"https_origin,omitempty"`
	KnownHostsPath string `json:"known_hosts_path,omitempty"`
}

// CapabilitiesResult is the in-process provider and grant inventory.
type CapabilitiesResult struct {
	GatewayVersion      string                                   `json:"gateway_version"`
	MinGWVersion        string                                   `json:"min_gw_version"`
	PrincipalID         string                                   `json:"principal_id"`
	Name                string                                   `json:"name"`
	Client              string                                   `json:"client"`
	EnrolledAt          time.Time                                `json:"enrolled_at"`
	NotBefore           time.Time                                `json:"not_before"`
	NotAfter            time.Time                                `json:"not_after"`
	EnrollmentExpiresAt time.Time                                `json:"enrollment_expires_at"`
	AuthorityGeneration string                                   `json:"-"`
	Permissions         []grantval.PermissionCapability          `json:"permissions"`
	GitHubScope         string                                   `json:"github_scope"`
	RepoPolicies        []githubpolicy.RepoPolicyCapability      `json:"repo_policies"`
	Boxes               []sshpolicy.BoxCapability                `json:"boxes"`
	Secrets             []secretpolicy.SecretCapability          `json:"secrets"`
	HetznerProjects     []hetznerpolicy.HetznerProjectCapability `json:"hetzner_projects,omitempty"`
	// Standing lists the rules that give standing access: used without a
	// request or grant. Instant lists the other approval-free rules, whose
	// pairs gw add grants at once (§5.1a).
	Standing         []config.RuleSummary `json:"standing,omitempty"`
	Instant          []config.RuleSummary `json:"instant,omitempty"`
	SigningPublicKey string               `json:"signing_public_key,omitempty"`
	// SignCommitRefused is set when Baxter policy refuses the agent a
	// request for sign:commit.
	SignCommitRefused bool `json:"sign_commit_refused,omitempty"`
	// SignTagRefused is set when Baxter policy refuses the agent a
	// request for sign:tag.
	SignTagRefused bool `json:"sign_tag_refused,omitempty"`
	// SignCommitRequiresIntent is set when sign:commit is reachable only
	// through an approvers: decider rule and the session has no live approved
	// intent covering it.
	SignCommitRequiresIntent bool `json:"sign_commit_requires_intent,omitempty"`
	// SignTagRequiresIntent is set when sign:tag is reachable only through
	// an approvers: decider rule and the session has no live approved intent
	// covering it.
	SignTagRequiresIntent bool `json:"sign_tag_requires_intent,omitempty"`
	// HasAutoRules reports whether at least one approvable "decider" access
	// rule applies to the requesting client.
	HasAutoRules bool `json:"has_auto_rules,omitempty"`
	// Policy decides about the client, if it has one. Then there are no rules.
	Policy string `json:"policy,omitempty"`
	// CommitIdentity is the author and committer identity of commits the
	// Baxter signs (github.identity). Present only when signing is configured.
	CommitIdentity *sshpolicy.CommitIdentityCapability `json:"commit_identity,omitzero"`
	Lifetimes      LifetimesCapability                 `json:"lifetimes"`
	Agent          *AgentCapability                    `json:"agent,omitzero"`
	BranchPrefix   string                              `json:"branch_prefix,omitempty"`
	LiveGrants     []GrantView                         `json:"-"`
	LiveGrantTerms []RequestPairResult                 `json:"live_grants"`
	Cloudflare     *cloudflare.Capability              `json:"cloudflare,omitzero"`
	// Capabilities lists the capabilities the agent's client sees.
	// CapabilityAccess groups the agent's grants requested through a
	// capability, and the capabilities standing access fully covers.
	Capabilities     []CapabilityDescription `json:"capabilities"`
	CapabilityAccess []CapabilityAccess      `json:"capability_access"`
}

// PairInput is an unparsed (permission, target) pair submitted by an agent.
type PairInput struct {
	Permission     string `json:"permission"`
	Target         string `json:"target"`
	Lifetime       string `json:"lifetime,omitempty"`
	Refresh        *bool  `json:"refresh,omitzero"`
	MaxRedemptions *int   `json:"max_redemptions,omitzero"`
}

// RequestAccessInput is the request payload for RequestAccess.
type RequestAccessInput struct {
	Identity Identity

	Pairs          []PairInput
	Intent         *CreateIntentInput
	Lifetime       string // default, a positive duration, or never
	Refresh        *bool  // nil: true where an idle timeout applies (and the lifetime is below the maximum)
	MaxRedemptions *int
	public         bool // applies the public agent API permission restrictions
}

// RequestState represents the lifecycle state of a pending approval request (§5.2).
type RequestState = grantval.RequestState

const (
	RequestPending  RequestState = grantval.RequestStatePending
	RequestApproved RequestState = grantval.RequestStateApproved
	RequestDeclined RequestState = grantval.RequestStateDeclined
	RequestExpired  RequestState = grantval.RequestStateExpired
	RequestCanceled RequestState = grantval.RequestStateCanceled
)

// Disposition describes how a submitted pair was handled in a request batch.
type Disposition = grantval.Disposition

const (
	DispositionGrantedNow      Disposition = grantval.DispositionGrantedNow
	DispositionHeld            Disposition = grantval.DispositionHeld
	DispositionSentForApproval Disposition = grantval.DispositionSentForApproval
	DispositionStanding        Disposition = grantval.DispositionStanding
)

// PairOutcome describes the effect of a requested pair relative to existing grants.
type PairOutcome = grantval.PairOutcome

const (
	PairOutcomeNew       PairOutcome = grantval.PairOutcomeNew
	PairOutcomeExtension PairOutcome = grantval.PairOutcomeExtension
	PairOutcomeHeld      PairOutcome = grantval.PairOutcomeHeld
	PairOutcomeStanding  PairOutcome = grantval.PairOutcomeStanding
)

// IntentDeleteStatus is the status returned by DELETE /gw/v1/intents/{id}.
type IntentDeleteStatus = grantval.IntentDeleteStatus

const (
	IntentDeleteRevoked  IntentDeleteStatus = grantval.IntentDeleteRevoked
	IntentDeleteCanceled IntentDeleteStatus = grantval.IntentDeleteCanceled
)

// TokenAuthResult holds the authorized secret configuration for one forwarded
// tokenized-secret request (§6a). SecretValue is populated only on success.
// Ctx is cancelled when this token is invalidated. Done closes when the
// authorizing grant ends.
type TokenAuthResult struct {
	Client      string
	SessionID   string
	GrantID     string
	SecretName  string
	Destination string
	SecretValue secret.String
	Inject      secretpolicy.InjectConfig
	UpstreamCA  string
	Upgrade     bool
	ExpiresAt   time.Time
	Ctx         context.Context
	Done        <-chan struct{}
	// LoadSecret supplies the provider credential after placement and request
	// checks. It is omitted for configured static secrets.
	LoadSecret func(context.Context) (string, func(int), error)
	// ConfirmUse validates the selected backing immediately before dispatch.
	ConfirmUse func(context.Context) (time.Time, error)
	// RecordUse rechecks the backing and records activity after upstream acceptance.
	RecordUse func(context.Context) error
	// OnUpstreamStatus, when set, is called with the upstream response status
	// (used to notice a minted credential the provider no longer accepts).
	OnUpstreamStatus func(status int)
	// Decide is set if the bearer allows nothing itself: each request with it is decided. Until
	// then there is no credential, and ConfirmUse and RecordUse fail. The result is for the one
	// request, and is what later calls of AuthorizeToken take as the selection. The path is as
	// it is sent, without the query.
	Decide func(ctx context.Context, method, path string) (*TokenAuthResult, error)
	// DecidedCtx ends with the grant that a decision gave. It is nil if there was none.
	DecidedCtx context.Context
	decided    *grantState
}

// RequestAccessResult holds the result returned to request_access (§5.2 step 2).
type RequestAccessResult struct {
	AlreadyGranted     bool
	GrantedImmediately bool
	GrantID            string

	SessionID        string
	RequestID        string
	PendingID        string
	IntentID         string
	ApproveURL       string
	Status           RequestState
	Pairs            []grants.Pair
	AutoGrantedPairs []grants.Pair

	Lifetime          string
	Refresh           bool
	IntentLifetime    string
	IntentMaxLifetime string
	IntentRefresh     bool
	ExpiresAt         time.Time
	Outcomes          []RequestPairResult
}

// ApprovePairView describes one pair on `/approve/<request_id>` with the exact
// lifetime and refresh setting that will be issued for it.
// IdentityView contains public enrollment details for the owner UI.
type IdentityView struct {
	Name               string
	Client             string
	Fingerprint        string
	KeyType            string
	EnrolledAt         time.Time
	CertificateExpires time.Time
	EnrollmentExpires  time.Time
}

// DefaultBranchEvidence reports what Baxter confirmed about whether an
// outside-agent-prefix github:write branch matches the repository's default branch.
type DefaultBranchEvidence uint8

const (
	// DefaultBranchNone means default-branch evidence is not applicable
	// (not an outside-agent-prefix github:write pair, or an active-session
	// snapshot that performs no live GitHub lookup).
	DefaultBranchNone DefaultBranchEvidence = iota
	// DefaultBranchUnchecked means the default branch could not be confirmed
	// (lookup failed, repo ID mismatch, resolver unavailable, or GitHub
	// omitted default_branch).
	DefaultBranchUnchecked
	// DefaultBranchConfirmedNotDefault means GitHub returned a non-empty
	// default_branch that differs from the requested branch.
	DefaultBranchConfirmedNotDefault
	// DefaultBranchConfirmedDefault means GitHub returned a non-empty
	// default_branch that matches the requested branch.
	DefaultBranchConfirmedDefault
)

func (e DefaultBranchEvidence) IsDefault() bool    { return e == DefaultBranchConfirmedDefault }
func (e DefaultBranchEvidence) IsNotDefault() bool { return e == DefaultBranchConfirmedNotDefault }
func (e DefaultBranchEvidence) IsUnchecked() bool  { return e == DefaultBranchUnchecked }

func (e DefaultBranchEvidence) String() string {
	switch e {
	case DefaultBranchNone:
		return "none"
	case DefaultBranchUnchecked:
		return "unchecked"
	case DefaultBranchConfirmedNotDefault:
		return "not_default"
	case DefaultBranchConfirmedDefault:
		return "default"
	default:
		return fmt.Sprintf("invalid(%d)", uint8(e))
	}
}

type ApprovePairView struct {
	CloudflareResource string
	RepoFullName       string
	RepoID             int64
	Pair               grants.Pair
	AccessDuration     time.Duration
	// MaxLifetime is the grant's maximum lifetime from approval; zero for
	// none.
	MaxLifetime          time.Duration
	Lifetime             string
	Refresh              bool
	Scope                []grants.Pair
	Extension            bool
	RawDeliverable       bool
	MaxRedemptions       int // Zero is unlimited for token:raw.
	RemainingRedemptions *int
	OutsideAgentPrefix   bool
	DefaultBranch        DefaultBranchEvidence
	DefaultBranchName    string
	BranchOwner          string
	AllowDelete          bool
	AllowUpdate          bool
	// StoredBy names the agent that stored the secret a token:redeem or
	// token:delete pair targets, and StoredDescription is the description
	// that agent supplied (display-only, unverified). StoredGone is set
	// when the secret does not exist, and StoredMissing when it did not when
	// the request was made.
	StoredBy          string
	StoredDescription string
	StoredGone        bool
	StoredMissing     bool

	// Capability names the capability the pair was requested through, along
	// with the description and definition identity recorded at request time.
	Capability            config.CapabilityRef
	CapabilityDescription string
	CapabilityDefID       string
}

// approvedMessage binds the review digest to the active instructions.
type approvedMessage struct {
	ID   string
	Text string
}

// ApproveIntentView holds the intent details rendered on `/approve/<request_id>`
// for an intent approval request.
type ApproveIntentView struct {
	IntentID    string
	Text        string
	Policy      string
	Lifetime    time.Duration
	MaxLifetime time.Duration
	Refresh     bool
	Ceiling     []config.RuleSummary
}

// ApprovePageView holds all non-secret details rendered on `/approve/<request_id>` (§5.2 step 4).
type ApprovePageView struct {
	Identity             IdentityView
	ApprovedGrantsActive bool
	Terms                string // Digest of the grant terms shown on this page.
	Instance             string
	RequestID            string
	RequestNonce         string // Per-request random nonce distinguishing reused short IDs.
	ShortID              string
	State                RequestState
	SessionID            string
	SessionShort         string
	Pairs                []grants.Pair
	PairViews            []ApprovePairView
	// Capabilities describes the capabilities named by PairViews, as
	// configured now; a capability no longer configured is left out.
	Capabilities []CapabilityDescription
	// Intent is non-nil when this approval request is for an agent intent.
	Intent      *ApproveIntentView
	Lifetime    string
	Refresh     bool
	PrivateRead bool
	CreatedAt   time.Time
	ExpiresAt   time.Time
	ExpiresIn   time.Duration
}

// ApproveRequestResult summarizes the outcome of approving a pending request (§5.2, §5.6).
type ApproveRequestResult struct {
	RequestID string
	IntentID  string
	Status    RequestState
	GrantID   string
	GrantIDs  []string
	Pairs     []grants.Pair
	ExpiresAt time.Time
	Reason    string
}

// AuthorizationResult confirms a live grant authorized a specific pair.
// Done is closed immediately when the authorizing grant or its session ends or is revoked.
// Ctx is the grant's context (Done is Ctx.Done()); a context derived from it
// is cancelled before the revoking call returns, which Done alone cannot
// guarantee to a watcher. Ctx may be nil for results not produced by the
// credential service.
type AuthorizationResult struct {
	core         *memoryCore
	BranchPrefix agentpki.BranchPrefix
	Client       string
	SessionID    string
	GrantID      string
	RepoID       int64 // immutable repository ID for GitHub pairs, otherwise zero
	ExpiresAt    time.Time
	Ctx          context.Context
	Done         <-chan struct{}
	// GrantDone holds the Done channels of every distinct grant matched by
	// a multi-target authorization (such as a multi-branch Git push).
	GrantDone []<-chan struct{}
	grantIDs  []string
	grantCtxs []context.Context
}

// BindContext is BindContext for every grant that backs r. It also checks that
// they are still live. The returned cancel function releases all watchers and
// waits for those of results that only have channels.
func (r *AuthorizationResult) BindContext(parent context.Context) (context.Context, context.CancelFunc) {
	if r == nil {
		return context.WithCancel(parent)
	}
	// The parent of the grants' context, to give the same cause to the other
	// ways to end.
	outer, end := context.WithCancelCause(parent)
	grantCtxs := r.grantCtxs
	if len(grantCtxs) == 0 {
		grantCtxs = []context.Context{r.Ctx}
	}
	ctx, unbind := BindContext(outer, grantCtxs...)
	var wg sync.WaitGroup
	if r.core != nil {
		if !r.core.stillAuthorized(r) {
			end(ErrAccessDenied)
		}
	} else {
		for _, done := range append([]<-chan struct{}{r.Done}, r.GrantDone...) {
			if done == nil {
				continue
			}
			select {
			case <-done:
				end(ErrAccessDenied)
				continue
			default:
			}
			wg.Go(func() {
				select {
				case <-done:
					end(ErrAccessDenied)
				case <-ctx.Done():
				}
			})
		}
	}
	return ctx, func() {
		unbind()
		end(nil)
		wg.Wait()
	}
}

// stillAuthorized reports whether the session and all grants of r are live.
// The admission of a git push under an intent has no grant yet; its context
// is that of the intent.
func (c *memoryCore) stillAuthorized(r *AuthorizationResult) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.sessionsByID[r.SessionID]
	now := c.now().UTC()
	if s == nil || now.Before(s.minLeafStart) || now.Before(c.issuer.NotBefore) || !now.Before(s.deadline) || !s.peer.CurrentEnrollment() {
		return false
	}
	for i, id := range r.grantIDs {
		g := s.grants[id]
		if g == nil || g.ctx != r.grantCtxs[i] || !c.isGrantLiveLocked(g, now) {
			return false
		}
	}
	return r.Ctx != nil && r.Ctx.Err() == nil && (r.ExpiresAt.IsZero() || now.Before(r.ExpiresAt))
}

// StatusSnapshot is the non-secret read-only view displayed on the owner status page (§10b).
type StatusSnapshot struct {
	IdleParents      []SessionView // Tree context only, no live authority.
	CredentialUsage  map[string]time.Time
	Reload           ReloadStatus
	AuditDropped     uint64
	AuditWriteErrors uint64
	Instance         string
	GeneratedAt      time.Time
	Sessions         []SessionView
	Clients          []config.ClientSummary
	Credentials      []cfgval.CredentialSummary
	Secrets          []secretpolicy.SecretSummary
	Boxes            []sshpolicy.BoxSummary
}

// SessionView is a non-secret view of one live session.
type SessionView struct {
	Parent           string // Parent enrollment name within the client, if any.
	PendingRequests  int
	StoredSecrets    int // stored with gw tokenize and not yet deleted
	ActiveStreams    int
	Identity         IdentityView
	AuthorityExpires time.Time
	PrincipalID      string
	ID               string
	ShortID          string
	Client           string
	CreatedAt        time.Time
	LastUsedAt       time.Time
	IdleFor          time.Duration
	Grants           []GrantView
	// Intents lists active approved intents for this session.
	Intents []IntentView
	// Capabilities groups the grants requested through a capability.
	Capabilities []CapabilityAccess
}

// IntentView is a non-secret view of one active or pending intent.
type IntentView struct {
	PolicyVersion   int                  `json:"-"`
	ID              string               `json:"id"`
	RequestID       string               `json:"request_id,omitempty"`
	Status          RequestState         `json:"status"`
	Text            string               `json:"text"`
	Policy          string               `json:"policy,omitempty"`
	Lifetime        string               `json:"lifetime"`
	AccessDuration  time.Duration        `json:"-"`
	MaxLifetime     string               `json:"max_lifetime,omitempty"`
	MaxDuration     time.Duration        `json:"-"`
	Refreshable     bool                 `json:"refresh"`
	Deadline        time.Time            `json:"deadline,omitzero"`
	LastUsedAt      time.Time            `json:"last_used_at,omitzero"`
	ApprovedBy      string               `json:"approved_by,omitempty"`
	CreatedAt       time.Time            `json:"created_at"`
	ApprovedAt      time.Time            `json:"approved_at,omitzero"`
	ExpiresAt       time.Time            `json:"expires_at"`
	CachedDecisions int                  `json:"cached_decisions"`
	Ceiling         []config.RuleSummary `json:"-"`
	OwnedByActor    bool                 `json:"-"`
}

// GrantView is a non-secret view of one grant.
type GrantView struct {
	ReviewPairs    []ApprovePairView `json:"-"` // Captured evidence and constraints for the owner UI.
	ID             string
	Only           string `json:"only,omitempty"` // the one request that it is for, or empty for all
	ApprovedBy     string
	Pairs          []grants.Pair
	Lifetime       string
	ApprovedAt     time.Time
	LastUsedAt     time.Time
	ExpiresAt      time.Time
	AccessDuration time.Duration
	// MaxLifetime and Deadline are the grant's maximum lifetime and the
	// time it ends at the latest, however it refreshes; zero for none.
	MaxLifetime  time.Duration
	Deadline     time.Time
	Refreshable  bool
	AutoApproved bool
	// AutoIntentID, AutoModel, and AutoConfidence are populated on
	// grants issued automatically under an approved intent.
	AutoIntentID   string        `json:"auto_intent_id,omitempty"`
	AutoModel      string        `json:"auto_model,omitempty"`
	AutoConfidence *float64      `json:"auto_confidence,omitempty"`
	Scope          []grants.Pair `json:"-"` // Additional restrictions shown in the owner UI.
	OwnedByActor   bool          `json:"-"` // Set only on status snapshots for a verified actor.
	// Capability names the capability the grant was requested through,
	// along with its recorded description and definition identity.
	Capability            config.CapabilityRef
	CapabilityDescription string
	CapabilityDefID       string `json:"-"`
}
