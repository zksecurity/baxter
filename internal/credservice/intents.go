package credservice

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zksecurity/baxter/internal/aws"
	"github.com/zksecurity/baxter/internal/buildinfo"
	"github.com/zksecurity/baxter/internal/cloudflare"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/decider"
	"github.com/zksecurity/baxter/internal/decider/requestinfo"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/gwcompat"
	"github.com/zksecurity/baxter/internal/logtext"
	"github.com/zksecurity/baxter/internal/permagent"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

const (
	routeIntents = "/gw/v1/intents"

	// MaxIntentBytes bounds the UTF-8 byte length of an agent intent document.
	MaxIntentBytes = 16 << 10
	// maxLoggedIntentBytes bounds the logged form of an intent text. Escaping
	// expands a byte at most fivefold (a newline is logged as \x0a, itself
	// escaped in JSON), so every accepted intent is logged whole.
	maxLoggedIntentBytes = 5 * MaxIntentBytes
	// Used for manual policies when a test configuration omits both bounds.
	defaultPolicyLifetime = 4 * time.Hour
	// Bound both policy input and per-message metadata. Many short
	// follow-ups fit in the same budget as 16 full-sized messages.
	maxApprovedTextBytes = 256 << 10
	maxApprovedMessages  = 512
)

// AutoDecideRateLimitError reports that an active intent's per-minute decider
// budget is exhausted during an implicit authorization check.
type AutoDecideRateLimitError struct {
	RetryAfter time.Duration
}

// RetryAfterSeconds returns the positive whole-second wait until the next
// automatic decider call is allowed.
func (e *AutoDecideRateLimitError) RetryAfterSeconds() int {
	secs := int((e.RetryAfter + time.Second - 1) / time.Second)
	if secs < 1 {
		return 1
	}
	return secs
}

func (e *AutoDecideRateLimitError) Error() string {
	return fmt.Sprintf("Automatic decider is rate limited, retry after %d s.", e.RetryAfterSeconds())
}

type toolOperationKey struct{}
type toolOperation struct {
	name, dispatch string
	write          bool
	// Part of the grant's operation key. A cached decision for a public
	// repository cannot cover a later read once it becomes private, or
	// vice versa (a policy can also deny public reads).
	publicRepo bool
	decider.GitHubTarget
	call call
}

// call is what an agent does with access that reaches further, such as a command on a host. Only
// a policy decides about it: its grant is for this call. Every other grant is for all calls.
type call struct {
	command, method, path string
	// service, region and action are of a request to AWS.
	service, region, action string
	// github records one GitHub API request as "METHOD host/path".
	github  string
	graphql string // canonical, validated selection and argument facts
	// opens marks a grant that allows nothing itself. It only lets an agent have a bearer, and
	// each request with that bearer is decided, see openedGrant.
	opens bool
}

// WithAWSRequest records a request to a service of AWS that has no permission for its action.
func WithAWSRequest(ctx context.Context, r aws.APIRequest) context.Context {
	op := operationFrom(ctx)
	op.call = call{method: r.Method, path: r.Path, service: r.Service, region: r.Region, action: r.Action}
	return context.WithValue(ctx, toolOperationKey{}, op)
}

// String is for people. It is empty if a grant is for all calls.
func (c call) String() string {
	switch {
	case c.opens:
		return "nothing yet: each request is decided"
	case c.github != "":
		return c.github
	case c.graphql != "":
		var doc requestinfo.GraphQL
		if json.Unmarshal([]byte(c.graphql), &doc) != nil {
			return "gh.graphql"
		}
		return doc.Summary()
	case c.service != "":
		return strings.Join(strings.Fields(c.service+" "+c.region+" "+c.action+" "+c.method+" "+c.path), " ")
	case c.method != "":
		return c.method + " " + c.path
	default:
		return c.command
	}
}

// WithCommand records the command that an SSH client runs. A shell has none.
func WithCommand(ctx context.Context, command string) context.Context {
	op := operationFrom(ctx)
	op.call.command = command
	return context.WithValue(ctx, toolOperationKey{}, op)
}

// WithGitHubWrite binds an automatic grant to the proxy's validated mutation.
func WithGitHubWrite(ctx context.Context, name string, target decider.GitHubTarget) context.Context {
	return context.WithValue(ctx, toolOperationKey{}, toolOperation{name: name, write: true, GitHubTarget: target})
}

// WithGitHubOperation records the proxy's validated plan, never client-supplied metadata.
func WithGitHubOperation(ctx context.Context, name string, workflow *decider.Workflow) context.Context {
	op := toolOperation{name: name}
	if workflow != nil {
		data, _ := json.Marshal(workflow)
		op.dispatch = string(data)
	}
	return context.WithValue(ctx, toolOperationKey{}, op)
}

// WithGraphQL binds the grant to the complete set of independently checked
// selections, including their resolved arguments.
func WithGraphQL(ctx context.Context, checks requestinfo.GraphQL) (context.Context, *GraphQLDecision) {
	data, _ := json.Marshal(checks)
	result := new(GraphQLDecision)
	ctx = context.WithValue(ctx, graphQLDecisionKey{}, result)
	return context.WithValue(ctx, toolOperationKey{}, toolOperation{name: "gh.graphql", call: call{graphql: string(data)}}), result
}

// GraphQLDecision belongs only to one synchronous authorization. It is
// never cached alongside a grant or shared with a sibling request.
type GraphQLDecision struct{ RefusedField string }
type graphQLDecisionKey struct{}

// WithGitHubRequest records one request without a specialized operation.
func WithGitHubRequest(ctx context.Context, request string) context.Context {
	return context.WithValue(ctx, toolOperationKey{}, toolOperation{name: request, call: call{github: request}})
}

// WithRequest records the HTTP request that an agent sends to an API. The path has no query.
func WithRequest(ctx context.Context, method, path string) context.Context {
	op := operationFrom(ctx)
	op.call.method, op.call.path = method, path
	return context.WithValue(ctx, toolOperationKey{}, op)
}

func operationFrom(ctx context.Context) toolOperation {
	op, _ := ctx.Value(toolOperationKey{}).(toolOperation)
	return op
}

// callOfAll stands for all calls that an access allows.
var callOfAll call

// credentialDescriptionLocked returns the description attached to the target
// credential (a stored secret's agent-provided description, or an operator-
// configured description on a secret, SSH box, Hetzner project,
// or Cloudflare scope), or "" when none is configured.
// Callers hold c.mu.
func (c *memoryCore) credentialDescriptionLocked(ps pairWithSpec) string {
	var resDesc string
	switch ps.pair.Target.Kind {
	case grants.TargetStoredSecret:
		if sec := c.availableStoredLocked(ps.pair.Target.Secret); sec != nil {
			resDesc = sec.description
		}
	case grants.TargetRawSecret, grants.TargetDestination:
		if ps.pair.Target.Secret != "" {
			resDesc = c.cfg.Secrets[ps.pair.Target.Secret].Description
		}
	case grants.TargetBox:
		resDesc = c.cfg.Boxes[ps.pair.Target.Box].Description
	case grants.TargetHetznerProject, grants.TargetHCloudDNS:
		resDesc = c.cfg.Hetzner.Projects[ps.pair.Target.Project].Description
	case grants.TargetCloudflare:
		if c.cfg.Cloudflare != nil {
			if scope, ok := strings.CutPrefix(ps.pair.Permission, cloudflare.PermissionPrefix); ok {
				resDesc = c.cfg.Cloudflare.Scopes[scope].Description
			}
		}
	}
	return strings.TrimSpace(resDesc)
}

func formatScopeList(scope []grants.Pair) string {
	if len(scope) == 0 {
		return ""
	}
	parts := make([]string, len(scope))
	for i, p := range scope {
		parts[i] = p.String()
	}
	slices.Sort(parts)
	return strings.Join(parts, ",")
}

func clampAutoGrantSpec(spec pairGrantSpec, intentExpiry, now time.Time) (pairGrantSpec, bool) {
	remaining := intentExpiry.Sub(now)
	if remaining <= 0 {
		return pairGrantSpec{}, false
	}
	out := spec
	if out.lifetimeLabel == "never" || out.accessDur <= 0 || out.accessDur >= remaining {
		out.accessDur = remaining
		out.lifetimeLabel = grantval.FormatLifetime(remaining)
	}
	if out.maxDur <= 0 || out.maxDur >= remaining {
		out.maxDur = remaining
	}
	if out.accessDur >= remaining {
		out.refresh = false
		out.maxDur = out.accessDur
	}
	return out, true
}

type decisionDetails struct {
	operation            string // Datalog operation name only, never its arguments
	source               string // client, manual or agent
	revision             int    // links the decision to the owner's policy history
	written              bool
	approvedMessages     int
	modelStatus          int
	timing               *decider.PolicyTiming
	id                   string // of the decision, also when it is used again
	injectionProbability float64
	model                string
	// confidence is the fast check's confidence when the fast check settled
	// the decision, and nil when the slow check did.
	confidence  *float64
	explanation decider.Reason
	stage       decider.Stage
}

// DecidedBy identifies which subsystem produced an auto_decision audit entry.
type DecidedBy string

const (
	// DecidedByPolicy is a policy that a person approved.
	DecidedByPolicy    DecidedBy = "policy"
	DecidedByBudget    DecidedBy = "budget"
	DecidedByRateLimit DecidedBy = "rate_limit"
	DecidedByDecider   DecidedBy = "decider"
)

// AutoDecisionLabel classifies the outcome recorded on an auto_decision audit
// entry and in the per-intent denial cache.
type AutoDecisionLabel string

const (
	AutoDecisionApprove         AutoDecisionLabel = "approve"
	AutoDecisionDeny            AutoDecisionLabel = "deny"
	AutoDecisionLowConfidence   AutoDecisionLabel = "low_confidence"
	AutoDecisionRefusal         AutoDecisionLabel = "refusal"
	AutoDecisionTimeout         AutoDecisionLabel = "timeout"
	AutoDecisionInvalidResponse AutoDecisionLabel = "invalid_response"
	AutoDecisionModelMismatch   AutoDecisionLabel = "model_mismatch"
	AutoDecisionRateLimited     AutoDecisionLabel = "rate_limited"
	AutoDecisionError           AutoDecisionLabel = "error"
)

type pendingIntent struct {
	intentID string
	text     string // empty for a policy alone
	policy   string // or empty, see policies.go
	spec     pairGrantSpec
	ceiling  []config.RuleSummary
}

// submittedIntentLogArgs returns the audit fields recording a newly submitted
// intent: its ID and the agent's own text. The text is logged once, when it
// is submitted, so declined and expired intents are recorded too. Escaping
// keeps it on one line: a newline is logged as \x0a and a backslash doubled.
func submittedIntentLogArgs(it *pendingIntent) []any {
	args := []any{"intent", it.intentID, "intent_text", logtext.EscapeHashed(it.text, maxLoggedIntentBytes)}
	if it.policy != "" {
		args = append(args, "policy", logtext.EscapeHashed(it.policy, maxLoggedIntentBytes))
	}
	return args
}

type intentState struct {
	policyVersion int
	id            string
	requestID     string
	sessionID     string
	principalID   string
	client        string
	text          string // empty for a policy alone
	policy        string // or empty, see policies.go
	// Earlier versions timed the whole approval. Only new approvals keep
	// their message when an accompanying manual policy ends.
	persistentMessage bool
	lifetimeLabel     string
	accessDuration    time.Duration
	maxLifetime       time.Duration
	refreshable       bool
	createdAt         time.Time
	approvedAt        time.Time
	lastUsedAt        activityTime
	sessionDeadline   time.Time
	approvedBy        string
	approverGroups    []string
	approverIssuer    string
	approverSub       string
	approvedCfg       *config.Config
	approvedCeiling   []config.RuleSummary
	ceiling           []config.RuleSummary
	revoked           bool
	expiryTimer       *time.Timer
	ctx               context.Context
	cancel            context.CancelFunc
}

func (it *intentState) ownedBy(issuer, subject string) bool {
	return subject != "" && it.approverIssuer == issuer && it.approverSub == subject
}

// hardDeadline caps a timed approval at the earlier of its maximum lifetime
// and the enrollment deadline.
func (it *intentState) hardDeadline() time.Time {
	var hard time.Time
	if it.maxLifetime > 0 && it.accessDuration > 0 {
		hard = it.approvedAt.Add(it.maxLifetime)
	}
	return earliestDeadline(hard, it.sessionDeadline)
}

// expiry is zero for an untimed message. In a combined approval the timer
// belongs to the manual policy. Earlier versions also timed messages.
func (it *intentState) expiry() time.Time {
	if it.persistentMessage && it.policy == "" {
		return time.Time{}
	}
	base := it.approvedAt
	if it.refreshable {
		if last := it.lastUsedAt.at(); last.After(base) {
			base = last
		}
	}
	return earliestDeadline(base.Add(it.accessDuration), it.hardDeadline())
}

// use extends a refreshing manual policy or a legacy timed message up to
// its hard deadline. New messages have no timer.
func (it *intentState) use(s *sessionState, now time.Time) {
	if it == nil || it.revoked {
		return
	}
	if s != nil {
		s.lastUsedAt.record(now)
	}
	// A repeated use at the same instant, or after the hard deadline
	// already limits the approval, has no durable authority change.
	previous := it.expiry()
	it.lastUsedAt.record(now)
	if s != nil && s.approvalsDirty != nil && it.refreshable && it.expiry().After(previous) {
		s.approvalsDirty.Store(true)
	}
}

func (it *intentState) isLive(now time.Time) bool {
	if it == nil || it.revoked {
		return false
	}
	end := it.expiry()
	return end.IsZero() || now.Before(end)
}

func (it *intentState) historyLabel() string {
	if it.text == "" {
		return "Manual Policy"
	}
	if it.policy != "" {
		return "Message and Manual Policy"
	}
	return "Message"
}

func (it *intentState) view(actor actorIdentity) IntentView {
	var maxLifetimeStr string
	if it.maxLifetime > 0 {
		maxLifetimeStr = grantval.FormatLifetime(it.maxLifetime)
	}
	var deadline time.Time
	if it.maxLifetime > 0 {
		deadline = it.hardDeadline()
	}
	return IntentView{
		ID:             it.id,
		RequestID:      it.requestID,
		Status:         RequestApproved,
		Text:           it.text,
		Policy:         it.policy,
		PolicyVersion:  it.policyVersion,
		Lifetime:       approvalLifetime(it.accessDuration),
		AccessDuration: it.accessDuration,
		MaxLifetime:    maxLifetimeStr,
		MaxDuration:    it.maxLifetime,
		Refreshable:    it.refreshable,
		Deadline:       deadline,
		LastUsedAt:     it.lastUsedAt.at(),
		ApprovedBy:     it.approvedBy,
		CreatedAt:      it.createdAt,
		ApprovedAt:     it.approvedAt,
		ExpiresAt:      it.expiry(),

		Ceiling:      slices.Clone(it.ceiling),
		OwnedByActor: it.ownedBy(actor.issuer, actor.subject),
	}
}

// All sources for a client share one policy writer. Keep its guidance and
// cached decisions separate from other clients using the same model.
func buildPolicyAgents(cfg *config.Config, httpClient *http.Client) map[string]decider.Decider {
	if cfg == nil || cfg.PolicyAgent == nil {
		return nil
	}
	p := cfg.PolicyAgent
	httpClient = decider.NoRedirectClient(httpClient)
	httpClient.Timeout = p.EffectiveTimeout()
	name := cmp.Or(p.Model, config.DefaultDeciderSlowCheckModel)
	agents := make(map[string]decider.Decider, len(cfg.Clients))
	for client, settings := range cfg.Clients {
		agents[client] = &permagent.Decider{Model: name, Agent: &permagent.Model{
			Endpoint: cmp.Or(p.Endpoint, config.DefaultOpenAISlowCheckEndpoint),
			Name:     name,
			Effort:   cmp.Or(p.Effort, config.DefaultDeciderPolicyEffort),
			Guidance: settings.Guidance,
			Key:      p.APIKey,
			HTTP:     httpClient,
		}}
	}
	return agents
}

func validIntentID(id string) bool {
	raw, ok := strings.CutPrefix(id, "int_")
	return ok && validHandle(raw)
}

// CreateIntentInput is the JSON body for POST /gw/v1/intents.
type CreateIntentInput struct {
	Text string `json:"text,omitempty"`
	// Policy is a policy in Datalog that the agent asks a person to approve, with Text or alone.
	Policy   string `json:"policy,omitempty"`
	Lifetime string `json:"lifetime,omitempty"`
	Refresh  *bool  `json:"refresh,omitzero"`
}

// CreateIntentResult is the JSON response for POST /gw/v1/intents.
type CreateIntentResult struct {
	IntentID    string       `json:"intent_id"`
	RequestID   string       `json:"request_id"`
	PendingID   string       `json:"pending_id"`
	ApprovalURL string       `json:"approval_url"`
	Status      RequestState `json:"status"`
	Lifetime    string       `json:"lifetime,omitempty"`
	MaxLifetime string       `json:"max_lifetime,omitempty"`
	Refresh     bool         `json:"refresh,omitempty"`
	ExpiresAt   time.Time    `json:"expires_at"`
}

// ListIntentsResult is the JSON response for GET /gw/v1/intents.
type ListIntentsResult struct {
	Intents []IntentView `json:"intents"`
}

// DeleteIntentResult is the JSON response for DELETE /gw/v1/intents/{id}.
type DeleteIntentResult struct {
	ID     string             `json:"id"`
	Status IntentDeleteStatus `json:"status"`
}

func approvalLifetime(duration time.Duration) string {
	if duration == 0 {
		return ""
	}
	return grantval.FormatLifetime(duration)
}

func parseIntentSpec(raw string, refresh *bool, lt config.GrantLifetime) (pairGrantSpec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "never" {
		return pairGrantSpec{}, errors.New("manual policies require a positive lifetime of at most 365d or default")
	}
	if lt.Idle == 0 && lt.Max == 0 {
		lt = config.GrantLifetime{Idle: defaultPolicyLifetime}
	}
	spec, err := parseGrantSpec(raw, refresh, lt)
	if err != nil {
		if errors.Is(err, errLifetimeExceedsMax) && lt.HasMax() {
			return pairGrantSpec{}, fmt.Errorf("lifetime exceeds the maximum lifetime of %s", grantval.FormatLifetime(lt.Max))
		}
		return pairGrantSpec{}, errors.New("lifetime must be default or a positive duration up to 365d")
	}
	return spec, nil
}

// approvedMessages is the exact history the owner is adding to. No draft is
// part of it, and an approval is valid only for the history at review time.
func approvedMessages(s *sessionState, next *pendingIntent, now time.Time) []approvedMessage {
	if s == nil || next.text == "" {
		return nil
	}
	var out []approvedMessage
	for _, id := range s.intentOrder {
		if it := s.intents[id]; it.isLive(now) && it.text != "" {
			out = append(out, approvedMessage{id, it.text})
		}
	}
	return out
}

func (s *sessionState) hasRoomForMessage(text string, now time.Time) bool {
	count, size := 1, len(text)
	for _, it := range s.intents {
		if it.isLive(now) && it.text != "" {
			count++
			size += len(it.text)
		}
	}
	return count <= maxApprovedMessages && size <= maxApprovedTextBytes
}

func (c *memoryCore) CreateIntent(ctx context.Context, identity Identity, in CreateIntentInput) (*CreateIntentResult, error) {
	id := identity.ID()
	c.mu.Lock()
	if err := c.checkIdentityLocked(identity, c.now().UTC()); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	fence, err := c.captureRequestFenceLocked(id, identity.peer, true)
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	defer c.dropRequestFence(id, fence, true)
	return c.createIntent(ctx, identity, in, fence)
}

type intentValidationError struct {
	code    errcode.Code
	status  int
	message string
}

func (e *intentValidationError) Error() string { return e.message }

func sameIntentTerms(a, b pairGrantSpec) bool {
	sameLifetime := (a.lifetimeLabel == "default" && b.lifetimeLabel == "default") ||
		(a.lifetimeLabel != "default" && b.lifetimeLabel != "default" && a.accessDur == b.accessDur)
	sameRefresh := a.refreshSet == b.refreshSet && a.askedRefresh == b.askedRefresh
	return sameLifetime && sameRefresh
}

func (c *memoryCore) ListIntents(ctx context.Context, identity Identity) (*ListIntentsResult, error) {
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, err
	}
	if err := gwcompat.Check(ctx); err != nil {
		return nil, err
	}
	s := c.active[identity.ID()]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	out := make([]IntentView, 0)
	if s != nil {
		for _, id := range s.intentOrder {
			if it := s.intents[id]; it != nil && it.isLive(now) {
				out = append(out, it.view(actorIdentity{}))
			}
		}
		var pendingViews []IntentView
		for _, pr := range s.pending {
			if pr.intent != nil && pr.state == RequestPending && now.Before(pr.expiresAt) {
				var maxLifetimeStr string
				if pr.intent.spec.maxDur > 0 {
					maxLifetimeStr = grantval.FormatLifetime(pr.intent.spec.maxDur)
				}
				pendingViews = append(pendingViews, IntentView{
					ID:             pr.intent.intentID,
					RequestID:      pr.id,
					Status:         RequestPending,
					Text:           pr.intent.text,
					Policy:         pr.intent.policy,
					Lifetime:       approvalLifetime(pr.intent.spec.accessDur),
					AccessDuration: pr.intent.spec.accessDur,
					MaxLifetime:    maxLifetimeStr,
					MaxDuration:    pr.intent.spec.maxDur,
					Refreshable:    pr.intent.spec.refresh,
					CreatedAt:      pr.createdAt,
					ExpiresAt:      pr.expiresAt,
				})
			}
		}
		slices.SortFunc(pendingViews, func(a, b IntentView) int {
			if n := a.CreatedAt.Compare(b.CreatedAt); n != 0 {
				return n
			}
			return strings.Compare(a.ID, b.ID)
		})
		out = append(out, pendingViews...)
	}
	return &ListIntentsResult{Intents: out}, nil
}

func (c *memoryCore) DeleteIntent(ctx context.Context, identity Identity, intentID string) (*DeleteIntentResult, error) {
	if !validIntentID(intentID) {
		return nil, ErrIntentNotFound
	}
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, err
	}
	if err := gwcompat.Check(ctx); err != nil {
		return nil, err
	}
	s := c.active[identity.ID()]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	if s == nil {
		return nil, ErrIntentNotFound
	}
	if it, ok := s.intents[intentID]; ok && it.isLive(now) {
		// An untrusted agent cannot erase just a later restriction to recover
		// earlier authority. It can forget the whole exchange.
		if it.text != "" {
			for _, other := range s.intents {
				if other.text != "" && other != it {
					c.revokeIntentLocked(s, other)
					c.revokeIntentGrantsLocked(s, other)
				}
			}
		}
		c.revokeIntentLocked(s, it)
		// Otherwise nobody could end them together with the intent any more.
		c.revokeIntentGrantsLocked(s, it)
		c.pruneSessionLocked(s, now)
		c.queueInfoLocked("intent_released", "agent_id", s.principal.Name(), "principal_id", s.principal.ID(), "intent", intentID, "client", s.client)
		if err := c.flushStateLocked(); err != nil {
			return nil, err
		}
		return &DeleteIntentResult{ID: intentID, Status: IntentDeleteRevoked}, nil
	}
	for _, pr := range s.pending {
		if pr.intent != nil && pr.intent.intentID == intentID && pr.state == RequestPending {
			if len(pr.pairSpecs) == 0 {
				c.markPendingTerminalLocked(pr, RequestCanceled, reasonClearedByIdentity, now)
				c.pruneSessionLocked(s, now)
				c.queueInfoLocked("request_cancelled", "agent_id", s.principal.Name(), "session", s.id, "request", pr.id, "reason", reasonClearedByIdentity.String())
			} else {
				pr.intent = nil
				c.queueInfoLocked("request_updated", "agent_id", s.principal.Name(), "session", s.id, "request", pr.id)
			}
			return &DeleteIntentResult{ID: intentID, Status: IntentDeleteCanceled}, nil
		}
	}
	return nil, ErrIntentNotFound
}

func (c *memoryCore) revokeIntentLocked(s *sessionState, it *intentState) {
	if it == nil || it.revoked {
		return
	}
	if it.expiryTimer != nil {
		it.expiryTimer.Stop()
		it.expiryTimer = nil
	}
	c.approvalsDirty.Store(true)
	it.revoked = true

	if it.cancel != nil {
		it.cancel()
	}
	if s != nil {
		delete(s.intents, it.id)
		s.history.record(PolicyEvent{At: c.now().UTC(), Source: it.historyLabel() + " Revoked", RelatedRevision: it.policyVersion})
		c.messagesChangedLocked(s, it, true)
		s.intentOrder = slices.DeleteFunc(s.intentOrder, func(id string) bool { return id == it.id })
	}
}

func (c *memoryCore) scheduleIntentExpiryLocked(s *sessionState, it *intentState, now time.Time) {
	if it.expiryTimer != nil {
		it.expiryTimer.Stop()
		it.expiryTimer = nil
	}
	end := it.expiry()
	if c.closed || it.revoked || end.IsZero() {
		return
	}
	d := max(0, end.Sub(now))
	it.expiryTimer = time.AfterFunc(d, func() {
		c.mu.Lock()
		defer c.unlockAsync()
		if c.closed || it.revoked {
			return
		}
		now := c.now().UTC()
		if now.Before(it.expiry()) {
			c.scheduleIntentExpiryLocked(s, it, now)
			return
		}
		// Use the same expiry path as a request that gets here before the timer.
		c.pruneSessionLocked(s, now)
	})
}

func (c *memoryCore) pruneIntentsLocked(s *sessionState, now time.Time) {
	if len(s.intents) == 0 {
		return
	}
	kept := s.intentOrder[:0]
	for _, id := range s.intentOrder {
		it, ok := s.intents[id]
		if !ok {
			continue
		}
		if it.isLive(now) {
			kept = append(kept, id)
			continue
		}
		if it.expiryTimer != nil {
			it.expiryTimer.Stop()
			it.expiryTimer = nil
		}
		c.approvalsDirty.Store(true)
		it.revoked = true

		if it.cancel != nil {
			it.cancel()
		}
		// In a combined review only the Datalog had a timer. Replace the
		// object, since an in-flight check can still hold the old policy.
		if it.persistentMessage && it.policy != "" {
			msg := c.restoredIntentLocked(s, it.saved().messageOnly(), now)
			if msg != nil {
				msg.approvedCfg = it.approvedCfg
				s.intents[id] = msg
				kept = append(kept, id)
				s.revision++
				s.history.record(PolicyEvent{At: it.expiry(), Source: "Manual Policy Expired", RelatedRevision: it.policyVersion})
				c.queueInfoLocked("policy_expired", "agent_id", s.principal.Name(), "session", s.id, "intent", id, "client", s.client)
				continue
			}
		}
		delete(s.intents, id)
		s.history.record(PolicyEvent{At: it.expiry(), Source: it.historyLabel() + " Expired", RelatedRevision: it.policyVersion})
		c.messagesChangedLocked(s, it, true)
		c.queueInfoLocked("intent_expired", "agent_id", s.principal.Name(), "session", s.id, "intent", id, "client", s.client)
	}
	s.intentOrder = kept
}

func (c *memoryCore) revokeAllSessionIntentsLocked(s *sessionState) {
	for _, it := range s.intents {
		if it.expiryTimer != nil {
			it.expiryTimer.Stop()
			it.expiryTimer = nil
		}
		c.approvalsDirty.Store(true)
		it.revoked = true

		if it.cancel != nil {
			it.cancel()
		}
	}
	clear(s.intents)
	s.intentOrder = nil
}

// revokeIntentGrantsLocked ends every grant issued under it.
func (c *memoryCore) revokeIntentGrantsLocked(s *sessionState, it *intentState) {
	for _, g := range s.grants {
		if g.autoIntentID == it.id {
			c.revokeGrantLocked(g)
		}
	}
}

// RevokeIntent revokes an active intent from the owner UI, and the grants
// issued under it. The next decision sees only the remaining messages.
func (c *memoryCore) RevokeIntent(ctx context.Context, sessionID, intentID, actorUsername string, actorGroups []string) error {
	c.mu.Lock()
	defer c.unlockAsync()
	if c.isClosedLocked() {
		return ErrClosed
	}
	liveGroups, releaseSession, err := acquireActorSession(ctx, actorGroups)
	if err != nil {
		return err
	}
	defer releaseSession()
	actorGroups = liveGroups

	issuer, subject := c.actorSubject(ctx, actorUsername)
	s, ok := c.sessionsByID[sessionID]
	if !ok {
		return ErrIntentNotFound
	}
	it, ok := s.intents[intentID]
	if !ok {
		return ErrIntentNotFound
	}
	allowed := c.canRevokeAll(actorUsername, actorGroups) || it.ownedBy(issuer, subject)
	if !allowed {
		c.queueWarnLocked("intent_revoke_denied", "agent_id", s.principal.Name(), "session", sessionID, "intent", intentID, "actor", actorUsername)
		return ErrNotAuthorized
	}
	c.revokeIntentLocked(s, it)
	c.revokeIntentGrantsLocked(s, it)
	c.pruneSessionLocked(s, c.now().UTC())
	c.queueInfoLocked("intent_revoked", "agent_id", s.principal.Name(), "session", sessionID, "intent", intentID, "actor", actorUsername)
	return c.flushStateLocked()
}

func (c *memoryCore) installApprovedIntentLocked(s *sessionState, pr *pendingRequest, ceiling []config.RuleSummary, actorUsername string, actorGroups []string, actorIssuer, actorSub string, now time.Time) (*intentState, error) {
	if c.db == nil {
		return nil, errSaveState
	}
	itCtx, itCancel := newGrantContext(s.ctx)
	it := &intentState{
		id:                pr.intent.intentID,
		requestID:         pr.id,
		sessionID:         s.id,
		principalID:       s.principal.ID(),
		client:            s.client,
		text:              pr.intent.text,
		persistentMessage: pr.intent.text != "",
		policy:            pr.intent.policy,
		lifetimeLabel:     pr.intent.spec.lifetimeLabel,
		accessDuration:    pr.intent.spec.accessDur,
		maxLifetime:       pr.intent.spec.maxDur,
		refreshable:       pr.intent.spec.refresh,
		createdAt:         pr.createdAt,
		approvedAt:        now,
		sessionDeadline:   c.identityDeadlineLocked(s.principal, now),
		approvedBy:        actorUsername,
		approverGroups:    slices.Clone(actorGroups),
		approverIssuer:    actorIssuer,
		approverSub:       actorSub,
		approvedCfg:       c.cfg,
		approvedCeiling:   slices.Clone(ceiling),
		ceiling:           slices.Clone(ceiling),

		ctx:    itCtx,
		cancel: itCancel,
	}
	expiresAt := it.expiry()
	if s.intents == nil {
		s.intents = make(map[string]*intentState)
	}
	s.intents[it.id] = it
	s.intentOrder = append(s.intentOrder, it.id)
	// Stage both records under c.mu. Until they commit, no timer, audit
	// event, waiter or active policy can observe a successful approval.
	before := s.history
	alreadyPending := c.pendingHistory[before.id] != nil
	s.history.Events = slices.Clone(before.Events)
	s.history.evicted = slices.Clone(before.evicted)
	s.history.activeManual = maps.Clone(before.activeManual)
	if it.text != "" {
		s.history.selectPolicy(0)
		c.policyUserMessageLocked(s, now, now)
	}
	s.history.approved(it)
	if err := c.writeStateLocked(true); err != nil {
		delete(s.intents, it.id)
		s.intentOrder = s.intentOrder[:len(s.intentOrder)-1]
		s.history = before
		if !alreadyPending {
			delete(c.pendingHistory, before.id)
		}
		itCancel()
		return nil, err
	}
	c.scheduleIntentExpiryLocked(s, it, now)
	c.dropPolicyGrantsLocked(s, it)
	pr.intent.ceiling = slices.Clone(ceiling)
	c.messagesChangedLocked(s, it, false)
	auditArgs := []any{
		"agent_id", s.principal.Name(),
		"session", s.id,
		"intent", it.id,
		"request", pr.id,
		"actor", actorUsername,
		"client", s.client,
	}
	if !expiresAt.IsZero() {
		auditArgs = append(auditArgs, "lifetime", grantval.FormatLifetime(it.accessDuration),
			"refresh", it.refreshable, "expires_at", expiresAt.UTC().Format(time.RFC3339Nano))
	}
	if it.maxLifetime > 0 {
		auditArgs = append(auditArgs,
			"max_lifetime", grantval.FormatLifetime(it.maxLifetime),
			"deadline", it.hardDeadline().UTC().Format(time.RFC3339Nano),
		)
	}
	c.queueInfoLocked("intent_approved", auditArgs...)
	return it, nil
}

// The built-in descriptions are independent of clients and credentials.
// Avoid rebuilding and sorting the catalog for every policy check.
var permissionDescriptions = sync.OnceValue(func() map[string]string {
	descriptions := make(map[string]string)
	for _, cap := range PermissionCapabilities(true, nil) {
		descriptions[cap.Permission] = cap.Description
	}
	return descriptions
})

// buildDeciderInputLocked constructs the minimal structured decider input:
// only the approved intent text, the permission and canonical target, the
// requesting agent's gateway-allocated ID, any
// credential description, and resource qualifiers (Hetzner scope, Cloudflare
// resource). Baxter enforces the rule ceiling and all lifetime, refresh,
// constraints itself.
func (c *memoryCore) buildDeciderInputLocked(it *intentState, ps pairWithSpec, agentName string) decider.Input {
	t := ps.pair.Target
	target := t.String()
	switch t.Kind {
	case grants.TargetRepoBranch, grants.TargetRepoTag:
		target = t.Owner + "/" + t.Repo
	case grants.TargetAWS:
		target = c.cfg.AWS.Account()
	case grants.TargetNone:
		if ps.pair.Permission == aws.PermAPI {
			target = c.cfg.AWS.APIRoleARN
		}
	}
	operation := ps.operation.name
	if operation == "" {
		operation = ps.pair.Permission
	}
	authority, ok := permissionDescriptions()[ps.pair.Permission]
	if !ok {
		authority = ps.pair.Permission
	}
	if t.Kind == grants.TargetAWS && t.AWS.FunctionARN != "" {
		authority += " " + t.AWS.MappingDescription()
	}
	var workflow json.RawMessage
	switch operation {
	case "git.fetch":
		authority = "Clone or fetch and read the entire repository. Git has no branch-only read permission. Working on a branch normally requires this read, including before a push."
	case "git.push":
		switch {
		case t.AllowDelete && t.Kind == grants.TargetRepoBranch:
			operation, authority = "git.delete_branch", "Delete this remote branch."
		case t.AllowDelete:
			operation, authority = "git.delete_tag", "Delete this remote tag."
		case t.AllowUpdate:
			operation, authority = "git.move_tag", "Overwrite an existing remote tag to point to a different commit."
		case t.Kind == grants.TargetRepoTag:
			operation, authority = "git.create_tag", "Create this new remote tag."
		default:
			authority = "Push commits to this branch. Commits can include merges and workflow files."
			if agentName != "" && githubpolicy.PatternCovers("agent/"+agentName+"/*", t.Branch) {
				authority += " This branch is under agent/ in the requesting agent's own namespace."
			} else if _, ok := githubpolicy.BranchOwnerFromPattern(t.Branch); ok {
				authority += " This branch is under agent/ outside the requesting agent's namespace."
			}
		}
		// A pattern reaches every ref it matches: say so instead of "this branch".
		switch {
		case operation == "git.push" && strings.Contains(t.Branch, "*"):
			authority = "Push commits to every branch matching this pattern. Commits can include merges and workflow files."
			if agentName != "" && strings.HasPrefix(t.Branch, "agent/"+agentName+"/") {
				authority += " Every branch it matches is in the requesting agent's own namespace."
			} else if t.Branch == "*" || strings.HasPrefix(t.Branch, "agent/") {
				authority += " The pattern also matches branches of other agents."
			}
		case operation == "git.delete_branch" && strings.Contains(t.Branch, "*"):
			authority = "Delete every remote branch matching this pattern."
		case operation == "git.create_tag" && strings.Contains(t.Tag, "*"):
			authority = "Create new remote tags with any name matching this pattern."
		}
		authority += " Also read the entire repository."
	}
	description := c.credentialDescriptionLocked(ps)
	switch t.Kind {
	case grants.TargetBox:
		if _, _, mode, err := sshpolicy.ParsePermission(ps.pair.Permission, nil); err == nil {
			switch mode {
			case "exec":
				authority = "Run commands over SSH on this host as this user."
			case "sftp":
				authority = "Transfer files over SFTP to and from this host as this user."
			default:
				authority = "Run commands and transfer files over SSH on this host as this user."
			}
		}
	case grants.TargetCloudflare:
		// A scope is defined by the operator, so its description says what it does.
		if authority == ps.pair.Permission && description != "" {
			authority = description
		}
	}
	switch ps.pair.Permission {
	case githubpolicy.PermPullRequestsRead:
		authority = "Read pull requests, diffs and checks in this repository. Cannot submit a review or change a PR."
	case githubpolicy.PermActionsWrite:
		authority = "Rerun workflows and failed jobs, and read Actions"
	}
	if ps.operation.write {
		switch operation {
		case "gh.pr.create":
			authority = "Open a pull request proposing changes from head to base. This writes PR metadata. Review, approval and merge are separate operations."
		case "gh.pr.comment", "gh.issue.comment":
			authority = "Post comments only on the numbered item in this repository."
		case "gh.pr.edit":
			authority = "Edit the text or project membership of the numbered pull request."
		case "gh.pr.approve":
			authority = "Submit an approving review on the numbered pull request."
		case "gh.pr.review":
			authority = "Submit a comment-only review on the numbered pull request."
		case "gh.pr.request_changes":
			authority = "Request changes on the numbered pull request."
		case "gh.pr.merge":
			authority = "Merge the numbered pull request if git.push also permits its base."
		case "gh.issue.state", "gh.pr.state":
			authority = "Change the state of this issue or pull request."
		case "gh.issue.edit":
			authority = "Change the project membership of this issue."
		case "gh.issue.create":
			authority = "Open issues in this repository only."
		case "gh.run.rerun":
			authority = "Rerun every job in this run, including jobs that already succeeded."
			if ps.operation.Jobs == "failed" {
				authority = "Rerun only failed jobs in this run."
			}
		}
	}
	if ps.operation.dispatch != "" {
		workflow = json.RawMessage(ps.operation.dispatch)
		authority = "Dispatch only this workflow with the specified ref and inputs"
	}
	return decider.Input{
		Intent: it.text,
		Request: decider.RequestInfo{
			GitHubTarget:       ps.operation.GitHubTarget,
			PublicRepo:         ps.operation.publicRepo,
			Branch:             t.Branch,
			AWSResource:        t.AWS.Resource,
			AWSFunctionARN:     t.AWS.FunctionARN,
			AWSRegion:          cmp.Or(t.AWS.Region, ps.operation.call.region),
			Tag:                t.Tag,
			AllowDelete:        t.AllowDelete,
			AllowUpdate:        t.AllowUpdate,
			Operation:          operation,
			Authority:          authority,
			Workflow:           workflow,
			GraphQL:            json.RawMessage(ps.operation.call.graphql),
			Permission:         ps.pair.Permission,
			Target:             target,
			Description:        description,
			AgentID:            agentName,
			HetznerScope:       formatScopeList(ps.scope),
			CloudflareResource: ps.cloudflareResource,
			Command:            ps.operation.call.command,
			Method:             ps.operation.call.method,
			Path:               ps.operation.call.path,
			AWSService:         ps.operation.call.service,
			AWSAction:          ps.operation.call.action,
		},
		Known: c.knownNamesLocked(ps),
	}
}

// knownNamesLocked returns the configured names that the names in ps can be
// confused with: the decider compares them with the intent text in code.
// Callers hold c.mu.
func (c *memoryCore) knownNamesLocked(ps pairWithSpec) decider.Known {
	t := ps.pair.Target
	known := decider.Known{
		Secrets:  slices.Sorted(maps.Keys(c.cfg.Secrets)),
		Hosts:    slices.Sorted(maps.Keys(c.cfg.Boxes)),
		Projects: slices.Sorted(maps.Keys(c.cfg.Hetzner.Projects)),
	}
	if t.Kind == grants.TargetBox {
		known.Accounts = slices.Sorted(maps.Keys(c.cfg.Boxes[t.Box].Accounts))
	}
	return known
}

func (c *memoryCore) auditAutoDecisionLocked(sessionID, client, agentID, permission, target string, decidedBy DecidedBy, decision AutoDecisionLabel, details decisionDetails, fallback config.AutoFallback) {
	args := []any{
		"agent_id", agentID,
		"session", sessionID,
		"client", client,
		"permission", permission,
		"decided_by", string(decidedBy),
		"decision", string(decision),
	}
	if details.id != "" {
		args = append(args, "decision_id", details.id)
	}
	if details.operation != "" {
		args = append(args, "operation", details.operation)
	}
	if details.source != "" {
		args = append(args, "policy_source", details.source)
	}
	if details.revision > 0 {
		args = append(args, "policy_revision", details.revision)
	}
	if t := details.timing; t != nil {
		if t.RewindReason != "" {
			args = append(args, "conversation_rewind", t.RewindReason)
		}
		if (t.Judgments > 0 || t.Summaries > 0) && c.cfg.PolicyAgent != nil {
			args = append(args, "reasoning_effort", cmp.Or(c.cfg.PolicyAgent.Effort, config.DefaultDeciderPolicyEffort))
		}
		args = append(args, "approved_messages", details.approvedMessages, "policy_written", details.written,
			"duration_ms", t.Elapsed.Milliseconds(),
			"conversation_page_ms", t.PageTime.Milliseconds(),
			"conversation_reads", t.Reads, "conversation_pages", t.Pages, "conversation_ms", t.Conversation.Milliseconds(),
			"summary_calls", t.Summaries, "summary_ms", t.Summary.Milliseconds(),
			"judge_calls", t.Judgments, "judge_ms", t.Judge.Milliseconds(),
			"conversation_failed", t.ConversationFailed, "caller_gone", t.Detached)
		if t.Pages > 0 && !t.ConversationFailed {
			args = append(args, "conversation_user_messages", t.UserMessages,
				"conversation_direct_messages", t.DirectMessages, "conversation_unknown_sources", t.UnknownSources)
		}
	}
	if details.explanation == decider.ReasonPossibleInjection {
		args = append(args, "injection_probability", details.injectionProbability)
		fallback = config.AutoFallbackRefuse
	} else if target != "" {
		args = append(args, "target", target)
	}
	if details.explanation != "" {
		args = append(args, "reason", string(details.explanation))
	}
	if details.stage != "" {
		args = append(args, "stage", string(details.stage))
	}
	if details.model != "" {
		args = append(args, "model", details.model)
	}
	if details.modelStatus != 0 {
		args = append(args, "model_status", details.modelStatus)
	}
	if details.confidence != nil {
		args = append(args, "confidence", *details.confidence)
	}
	if fallback != "" {
		args = append(args, "fallback", string(fallback))
	}
	if details.explanation == decider.ReasonPossibleInjection || details.explanation == decider.ReasonDeception ||
		details.timing != nil && details.timing.UnknownSources > 0 {
		c.queueWarnLocked("auto_decision", args...)
		return
	}
	c.queueInfoLocked("auto_decision", args...)
}

// auditDecisionDetailLocked records the request and model calls at debug
// level. The conversation stays out of the audit log. Workflow inputs and
// agent-supplied stored secret descriptions are marked as omitted.
func (c *memoryCore) auditDecisionDetailLocked(sessionID, client, agentID, decisionID string, label AutoDecisionLabel, in decider.Input, method config.AutoMethod, res decider.Result, calls []decider.Call, took time.Duration) {
	if !c.audit.debugEnabled() {
		return
	}
	request := in.Request
	var omitted []string
	if secretpolicy.IsStoredPermission(request.Permission) && request.Description != "" {
		request.Description = ""
		omitted = append(omitted, "description")
	}
	if len(request.Workflow) != 0 {
		var metadata struct {
			ID  string `json:"id"`
			Ref string `json:"ref"`
		}
		if err := json.Unmarshal(request.Workflow, &metadata); err != nil {
			return
		}
		request.Workflow, _ = json.Marshal(metadata)
		omitted = append(omitted, "workflow inputs")
	}
	requestJSON, err := logtext.JSON(request)
	if err != nil {
		return
	}
	known, err := logtext.JSON(in.Known)
	if err != nil {
		return
	}
	if calls == nil {
		calls = []decider.Call{} // a policy settled it
	}
	made, err := logtext.JSON(calls)
	if err != nil {
		return
	}
	args := []any{
		"session", sessionID,
		"client", client,
		"agent_id", agentID,
		"decision_id", decisionID,
		"decision", string(label),
		"decider_request", requestJSON,
		"known", known,
		"calls", made,
		"ms", took.Milliseconds(),
		"version", buildinfo.Version,
		"method", string(cmp.Or(method, config.AutoMethodDecide)),
		"approved", res.Approved,
		"stage", string(res.Stage),
		"tier", string(res.Tier),
		"min_confidence", res.Threshold,
		"injection_probability", res.InjectionProbability,
	}
	if len(omitted) > 0 {
		args = append(args, "omitted", omitted)
	}
	if res.Checks != "" {
		args = append(args, "checks", res.Checks)
	}
	if res.Policy != "" {
		args = append(args, "policy", res.Policy)
	}
	if res.SlowCheckChoice != "" {
		args = append(args, "slow_check_choice", string(res.SlowCheckChoice))
	}
	if res.Choice != "" {
		args = append(args, "choice", string(res.Choice))
	}
	if res.Confidence != nil {
		args = append(args, "confidence", *res.Confidence)
	}
	if len(res.Probabilities) > 0 {
		if probabilities, err := logtext.JSON(res.Probabilities); err == nil {
			args = append(args, "probabilities", probabilities)
		}
	}
	if res.Model != "" {
		args = append(args, "model", res.Model)
	}
	if res.Reason != "" {
		args = append(args, "reason", string(res.Reason))
	}
	c.queueDebugLocked("auto_decision_detail", args...)
}

func classifyDecisionAuditLabel(res decider.Result, err error) AutoDecisionLabel {
	if err != nil {
		var ce *decider.CallError
		if errors.As(err, &ce) {
			switch ce.Kind {
			case decider.ErrKindTimeout:
				return AutoDecisionTimeout
			case decider.ErrKindInvalidResponse:
				return AutoDecisionInvalidResponse
			case decider.ErrKindModelMismatch:
				return AutoDecisionModelMismatch
			case decider.ErrKindRefusal:
				return AutoDecisionRefusal
			default:
				return AutoDecisionError
			}
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return AutoDecisionTimeout
		}
		return AutoDecisionError
	}
	if res.Approved {
		return AutoDecisionApprove
	}
	if res.Reason == decider.ReasonLowConfidence {
		return AutoDecisionLowConfidence
	}
	return AutoDecisionDeny
}

type autoDecisionGrantMeta struct {
	manual         bool // by a policy that a person approved, see policies.go
	decisionID     string
	intentID       string
	intentApprover string
	approverGroups []string
	approverIssuer string
	approverSub    string
	model          string
	confidence     *float64
	byPolicy       bool
}

func (c *memoryCore) installAutoIntentGrantLocked(s *sessionState, ps pairWithSpec, binding repoBinding, grantID string, meta autoDecisionGrantMeta, now time.Time) *grantState {
	// Messages have already been checked as a group. For reviewed
	// policies also bind the decision to the live approval itself.
	var policy *intentState
	if meta.manual {
		policy = s.intents[meta.intentID]
	}
	gCtx, gCancel := newGrantContext(s.ctx)
	var confCopy *float64
	if meta.confidence != nil {
		v := *meta.confidence
		confCopy = &v
	}
	g := &grantState{
		id: grantID, policy: policy,
		repoBindings:       bindingsForPairs(map[string]repoBinding{repoSlug(ps.pair): binding}, []grants.Pair{ps.pair}),
		branchPrefix:       s.principal.BranchPrefix(),
		agentName:          s.principal.Name(),
		client:             s.client,
		sessionID:          s.id,
		approvedBy:         "auto:" + meta.intentID,
		intentApprover:     meta.intentApprover,
		approverGroups:     slices.Clone(meta.approverGroups),
		approverIssuer:     meta.approverIssuer,
		approverSub:        meta.approverSub,
		autoIntentID:       meta.intentID,
		byManualPolicy:     meta.manual,
		fromChat:           !meta.manual && c.cfg.HasConversation(s.client),
		operation:          ps.operation,
		autoModel:          meta.model,
		byPolicy:           meta.byPolicy,
		autoConfidence:     confCopy,
		pairs:              []grants.Pair{ps.pair},
		hetznerScope:       ps.scope,
		cloudflareResource: ps.cloudflareResource,
		lifetime:           ps.spec.lifetimeLabel,
		accessDuration:     ps.spec.accessDur,
		maxLifetime:        ps.spec.maxDur,
		approvedAt:         now,
		refreshable:        ps.spec.refresh,
		ctx:                gCtx,
		cancel:             gCancel,
	}
	if !meta.manual && !g.opens() {
		g.activity = &s.history.activity
		g.lifetime = grantval.PolicyLifetime
	} else {
		c.scheduleGrantExpiryLocked(g, now)
	}
	s.grants[grantID] = g
	s.grantOrder = append(s.grantOrder, grantID)
	c.indexGrantLocked(s, g)
	s.lastUsedAt.record(now)

	args := []any{
		"session", s.id,
		"grant", grantID,
		"client", s.client,
		"agent_id", s.principal.Name(),
		"decision_id", meta.decisionID,
		"model", meta.model,
	}
	if g.opens() {
		args = append(args, "each_request_decided", true)
	}
	if confCopy != nil {
		args = append(args, "confidence", *confCopy)
	}
	args = append(args, g.termLogArgs()...)
	c.queueInfoLocked("grant_auto_approved", args...)
	c.auditGrantDetailLocked(s, g)

	if t := ps.pair.Target; t.Kind == grants.TargetStoredSecret {
		owner := ""
		if stored := c.availableStoredLocked(t.Secret); stored != nil {
			owner = stored.creatorID
		}
		shareArgs := []any{
			"session", s.id,
			"grant", grantID,
			"permission", ps.pair.Permission,
			"ref", t.Secret,
			"owner", owner,
			"principal_id", s.principal.ID(),
			"agent_id", s.principal.Name(),
			"client", s.client,
			"model", meta.model,
		}
		if confCopy != nil {
			shareArgs = append(shareArgs, "confidence", *confCopy)
		}
		c.queueInfoLocked("stored_secret_auto_shared", shareArgs...)
	}
	return g
}

// The client policy must route this exact operation to the policy agent.
// A probe may check an existing policy, but cannot start a model call.
func (c *memoryCore) tryAutoDecideImplicitLocked(ctx context.Context, s *sessionState, pair grants.Pair, binding repoBinding, cloudflareResource string) (*grantState, error) {

	if s == nil || c.cfg.ClientPolicy(s.client) == "" {
		return nil, nil
	}
	if g, denied, err := c.decideByPoliciesLocked(ctx, s, pair, binding, cloudflareResource); g != nil || denied || err != nil {
		return g, err
	}
	if !countsAsUse(ctx) || !allowsAutoDecide(ctx) {
		return nil, nil
	}
	return c.decideFromMessagesLocked(ctx, s, pair, binding, cloudflareResource)
}
func (c *memoryCore) findImplicitLiveGrantLocked(operation toolOperation, s *sessionState, pair grants.Pair, repoID int64, cloudflareResource string, now time.Time) *grantState {
	for _, id := range s.grantOrder {
		g := s.grants[id]
		if g == nil || !g.matchesOperation(operation, pair) || !c.isGrantLiveLocked(g, now) || !matchesRepoBinding(g, pair, repoID) {
			continue
		}
		if cloudflareResource != "" && g.cloudflareResource != cloudflareResource {
			continue
		}
		if slices.ContainsFunc(g.pairs, func(held grants.Pair) bool { return grants.Covers(held, pair) }) {
			return g
		}
	}
	return nil
}

func (c *memoryCore) reconcileIntentsLocked(old, next *config.Config, now time.Time) {

	c.policyAgents = buildPolicyAgents(next, c.deciderHTTPClient)
	for _, s := range c.sessionsByID {
		if s.autoPolicy != "" {
			c.clearAutoPolicyLocked(s)
		}
		if s.cancelDecision != nil {
			s.cancelDecision()
		}
		c.closeConversationLocked(s)
		s.history.finish(now, "Update Canceled")
		for _, id := range slices.Clone(s.intentOrder) {
			it := s.intents[id]
			if it == nil {
				continue
			}
			effective := config.IntersectCeilings(ceilingOf(it.approvedCfg, it.text, it.policy, s.client, it.approvedBy, it.approverGroups),
				ceilingOf(next, it.text, it.policy, s.client, it.approvedBy, it.approverGroups))
			if len(effective) == 0 || old.ClientPolicy(s.client) != next.ClientPolicy(s.client) || old.Owner != next.Owner {
				c.revokeIntentLocked(s, it)
				c.revokeIntentGrantsLocked(s, it)
				c.queueWarnLocked("intent_revoked_policy_change", "agent_id", s.principal.Name(), "session", s.id, "intent", id, "client", s.client, "reason", reasonConfigChanged.String())
				continue
			}

		}
	}
}
func (c *memoryCore) serveCreateIntent(w http.ResponseWriter, r *http.Request, identity Identity, fence *requestFence) int {
	var in CreateIntentInput
	if status := readBoundedControlJSON(w, r, &in, maxControlBody, true); status != 0 {
		return status
	}
	res, err := c.createIntent(r.Context(), identity, in, fence)
	if err != nil {
		var ve *intentValidationError
		if errors.As(err, &ve) {
			return writeControlError(w, ve.status, ve.code, ve.message, nil)
		}
		return writeOperationError(w, err)
	}
	return jsonResponse(w, http.StatusOK, res)
}

func (c *memoryCore) serveListIntents(w http.ResponseWriter, r *http.Request, identity Identity) int {
	res, err := c.ListIntents(r.Context(), identity)
	if err != nil {
		return writeOperationError(w, err)
	}
	return jsonResponse(w, http.StatusOK, res)
}

func (c *memoryCore) serveDeleteIntent(w http.ResponseWriter, r *http.Request, identity Identity) int {
	intentID := strings.TrimPrefix(r.URL.Path, routeIntents+"/")
	res, err := c.DeleteIntent(r.Context(), identity, intentID)
	if err != nil {
		if errors.Is(err, ErrIntentNotFound) {
			return writeControlError(w, http.StatusNotFound, errcode.IntentNotFound, "Intent not found.", nil)
		}
		return writeOperationError(w, err)
	}
	return jsonResponse(w, http.StatusOK, res)
}

// makeRoomForPolicyGrantLocked drops the grant that was not used for the longest time, of those
// that a policy gave, when an agent has as many as it can. The policy gives it again without a
// model when it is needed. So an agent can work on any number of files, one after the other.
func (c *memoryCore) makeRoomForPolicyGrantLocked(s *sessionState) {
	if s.grantCount() < maxLiveGrantsPerIdentity {
		return
	}
	var victim *grantState
	for _, id := range s.grantOrder {
		g := s.grants[id]
		if g != nil && g.byPolicy && !c.grantInUseLocked(s, g) && (victim == nil || g.lastActivity().Before(victim.lastActivity())) {
			victim = g
		}
	}
	if victim != nil {
		c.queueInfoLocked("policy_grant_dropped", "agent_id", s.principal.Name(), "session", s.id, "grant", victim.id, "client", s.client)
		c.revokeGrantLocked(victim)
	}
}
