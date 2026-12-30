package credservice

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/jsontext"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/gwcompat"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

const (
	routeTokenize = "/gw/v1/tokenize"
	// Accommodate a 64 KiB UTF-8 string under worst-case JSON escaping
	// (\uXXXX) plus a description.
	maxTokenizeRequestBytes   = 512 << 10
	maxStoredPerIdentity      = secretpolicy.MaxStoredPerIdentity
	maxStoredBytesPerIdentity = 1 << 20
	maxStoredTotalBytes       = 64 << 20
)

// ErrStoredSecretGone refuses approving a request whose token:redeem or
// token:delete pair names a stored secret that was deleted since, or that did
// not exist when the request was made.
var ErrStoredSecretGone = errors.New("the stored secret in this request does not exist")

// storedSecret survives its creator and grants. The creator name is display
// metadata, and cannot authorize access after a restart.
type storedSecret struct {
	id          string
	creatorName string
	creatorID   string
	client      string
	description string // agent-supplied, display-only, never logged
	value       []byte
	createdAt   time.Time
	lastUsedAt  time.Time
	disabled    bool
}

// storedUsage is what one identity has stored and not yet deleted, for the
// per-identity caps.
type storedUsage struct {
	count int
	bytes int
}

type secretBytes []byte

func (b *secretBytes) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() != '"' {
		return errors.New("expected JSON string")
	}
	raw, err := dec.ReadValue()
	if err != nil {
		return err
	}
	unquoted, err := jsontext.AppendUnquote(nil, raw)
	if err != nil {
		clear(unquoted[:cap(unquoted)])
		return err
	}
	*b = unquoted
	return nil
}

type tokenizeInput struct {
	Name        string      `json:"name"`
	Value       secretBytes `json:"value"`
	Description string      `json:"description,omitzero"`
}

type tokenizeOutput struct {
	Ref string `json:"ref"`
}

// StoredGrantView is one live grant on a stored secret.
type StoredGrantView struct {
	Agent       string    `json:"agent"`
	PrincipalID string    `json:"-"`
	SessionID   string    `json:"-"`
	GrantID     string    `json:"grant_id,omitempty"`
	Permission  string    `json:"permission"`
	Creator     bool      `json:"creator,omitzero"` // given by bx tokenize
	Lifetime    string    `json:"lifetime,omitempty"`
	Refresh     bool      `json:"refresh,omitzero"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"`
	Deadline    time.Time `json:"deadline,omitzero"`
}

// StoredSecretView describes a stored secret without its value.
type StoredSecretView struct {
	Disabled      bool              `json:"-"` // the owner can re-enable it; absent from agent lists
	Ref           string            `json:"ref"`
	StoredBy      string            `json:"stored_by"`
	CreatorID     string            `json:"-"`
	CreatorClient string            `json:"-"`
	Description   string            `json:"description,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	LastUsedAt    time.Time         `json:"last_used_at,omitzero"`
	Size          int               `json:"size"`
	Grants        []StoredGrantView `json:"grants,omitempty"`
}

type storedListOutput struct {
	Secrets []StoredSecretView `json:"secrets"`
}

func (c *memoryCore) maxStoredBytesForClientLocked() int {
	clients := max(1, len(c.cfg.Clients))
	return max(1, c.maxStoredBytes/clients)
}

// Agent-facing lookups treat a disabled reference exactly like an absent one.
// The owner and capacity accounting still see it.
func (c *memoryCore) availableStoredLocked(id string) *storedSecret {
	if s := c.stored[id]; s != nil && !s.disabled {
		return s
	}
	return nil
}

// storedGrantLocked returns a live grant of permission on the stored secret
// id held under s, or nil.
func (c *memoryCore) storedGrantLocked(s *sessionState, permission, id string, now time.Time) *grantState {
	if s == nil {
		return nil
	}
	var best *grantState
	for _, g := range s.grantIndex[pairIndexKey(secretpolicy.StoredPair(permission, id))] {
		if g.fromChat || !c.isGrantLiveLocked(g, now) {
			continue
		}
		if best == nil || earliestDeadline(g.expiry(), s.deadline).After(earliestDeadline(best.expiry(), s.deadline)) {
			best = g
		}
	}
	return best
}

// endStoredGrantsLocked revokes every grant on the stored secret id.
func (c *memoryCore) endStoredGrantsLocked(id string, now time.Time) {
	for _, s := range c.sessionsByID {
		ended := false
		for _, perm := range []string{secretpolicy.PermTokenRedeem, secretpolicy.PermTokenDelete} {
			for _, g := range slices.Clone(s.grantIndex[pairIndexKey(secretpolicy.StoredPair(perm, id))]) {
				c.revokeGrantLocked(g)
				ended = true
			}
		}
		if ended {
			c.pruneSessionLocked(s, now)
		}
	}
}

// removeStoredLocked deletes sec, wipes its value and ends every grant on it.
func (c *memoryCore) removeStoredLocked(sec *storedSecret, now time.Time) {
	delete(c.stored, sec.id)
	c.storedBytes -= len(sec.value)
	c.storedBytesByClient[sec.client] -= len(sec.value)
	if c.storedBytesByClient[sec.client] <= 0 {
		delete(c.storedBytesByClient, sec.client)
	}
	usage := c.storedByCreator[sec.creatorID]
	usage.count--
	usage.bytes -= len(sec.value)
	if usage.count <= 0 {
		delete(c.storedByCreator, sec.creatorID)
	} else {
		c.storedByCreator[sec.creatorID] = usage
	}
	clear(sec.value[:cap(sec.value)])
	sec.value = nil
	c.endStoredGrantsLocked(sec.id, now)
}

// clearAllStoredLocked wipes the decrypted values and working key on lock.
func (c *memoryCore) clearAllStoredLocked() {
	for id, sec := range c.stored {
		clear(sec.value[:cap(sec.value)])
		sec.value = nil
		delete(c.stored, id)
	}
	c.storedBytes = 0
	clear(c.storedBytesByClient)
	clear(c.storedByCreator)
}

// No stored value or free-form description becomes input to the policy agent.
// This can release and reacquire c.mu. Check quotas and allocate IDs afterwards.
func (c *memoryCore) authorizeStorageLocked(ctx context.Context, identity Identity, permission string) error {
	now := c.now().UTC()
	s := c.active[identity.ID()]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	s, err := c.slotForPolicyLocked(s, identity, now)
	if err != nil {
		return err
	}
	pair := grants.Pair{Permission: permission, Target: grants.Target{Kind: grants.TargetNone}}
	if s == nil {
		return c.principalMissingGrantLocked(identity.principal(), []grants.Pair{pair})
	}
	g := c.findOperationGrantLocked(s, pair, now, 0, operationFrom(ctx))
	if g == nil {
		g, err = c.tryAutoDecideImplicitLocked(ctx, s, pair, repoBinding{}, "")
		if err != nil {
			return err
		}
	}
	now = c.now().UTC()
	if g == nil || !c.isGrantLiveLocked(g, now) {
		e := c.missingGrantLocked(s, []grants.Pair{pair})
		c.pruneSessionLocked(s, now)
		return e
	}
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return err
	}
	g.use(s, now)
	return nil
}

func (c *memoryCore) serveTokenize(w http.ResponseWriter, r *http.Request, identity Identity, fence *requestFence) int {
	var in tokenizeInput
	if status := readBoundedControlJSON(w, r, &in, maxTokenizeRequestBytes, true); status != 0 {
		clear(in.Value[:cap(in.Value)])
		return status
	}
	defer func() {
		clear(in.Value[:cap(in.Value)])
		in.Value = nil
	}()

	if err := secretpolicy.ValidateStoredName(in.Name); err != nil {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, err.Error(), nil)
	}
	if len(in.Value) == 0 {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Secret value must not be empty.", nil)
	}
	if len(in.Value) > secretpolicy.MaxStoredValueBytes {
		return writeControlError(w, http.StatusRequestEntityTooLarge, errcode.ValueTooLarge, "Secret value exceeds the 64 KiB limit.", nil)
	}
	if !utf8.Valid(in.Value) || bytes.IndexByte(in.Value, 0) >= 0 {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Secret value must be valid UTF-8 without NUL bytes.", nil)
	}
	if err := secretpolicy.ValidateDescription(in.Description); err != nil {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Invalid description: "+err.Error()+".", nil)
	}

	// Copy decoded bytes into an exact-sized slice so escaped wire encodings
	// never retain oversized decoder capacity in memory.
	storedValue := make([]byte, len(in.Value))
	copy(storedValue, in.Value)
	stored := false
	defer func() {
		if !stored {
			clear(storedValue[:cap(storedValue)])
		}
	}()

	c.mu.Lock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	if fence != nil && (fence.ctx.Err() != nil || c.operations[identity.ID()] != fence) {
		c.mu.Unlock()
		return writeOperationError(w, errOperationFenced)
	}
	if err := r.Context().Err(); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	if err := gwcompat.Check(r.Context()); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	if c.db == nil {
		c.unlock()
		return writeControlError(w, http.StatusServiceUnavailable, errcode.TokenizeDisabled, "The database is unavailable.", nil)
	}
	if err := c.authorizeStorageLocked(r.Context(), identity, secretpolicy.PermTokenStore); err != nil {
		c.unlock()
		return writeOperationError(w, err)
	}
	if fence != nil && (fence.ctx.Err() != nil || c.operations[identity.ID()] != fence) {
		c.unlock()
		return writeOperationError(w, errOperationFenced)
	}
	now = c.now().UTC()
	p := identity.principal()
	client := p.Client()
	if c.storedBytes+len(storedValue) > c.maxStoredBytes ||
		c.storedBytesByClient[client]+len(storedValue) > c.maxStoredBytesForClientLocked() {
		c.unlock()
		return writeControlError(w, http.StatusTooManyRequests, errcode.TokenizeCapacity, "The stored secret memory cap for this client or Baxter has been reached. Delete unused secrets with \"bx tokenize --delete\" and try again.", nil)
	}
	owner := identity.ID()
	usage := c.storedByCreator[owner]
	if usage.count >= maxStoredPerIdentity {
		c.unlock()
		return writeControlError(w, http.StatusTooManyRequests, errcode.TokenizeLimit, "This identity already has 64 stored secrets. Delete unused secrets with \"bx tokenize --delete\" and try again.", nil)
	}
	if usage.bytes+len(storedValue) > maxStoredBytesPerIdentity {
		c.unlock()
		return writeControlError(w, http.StatusTooManyRequests, errcode.TokenizeCapacity, "This identity's stored secret memory limit has been reached. Delete unused secrets with \"bx tokenize --delete\" and try again.", nil)
	}
	id := p.Name() + "/" + in.Name
	sec := &storedSecret{
		id: id, creatorName: p.Name(), creatorID: owner, client: client,
		description: in.Description, value: storedValue, createdAt: now,
	}
	if err := c.updateStoredLocked(sec, nil, now); err != nil {
		c.unlock()
		if errors.Is(err, errStoredNameUsed) {
			return writeControlError(w, http.StatusConflict, errcode.TokenizeNameUsed, "This agent has already used that name. Choose another.", nil)
		}
		return writeControlError(w, http.StatusServiceUnavailable, errcode.TokenizeUnavailable, err.Error(), nil)
	}
	stored = true

	c.queueInfoLocked("secret_stored", "agent_id", p.Name(), "principal_id", owner, "ref", id, "client", client)
	c.unlock()
	status := jsonResponse(w, http.StatusOK, tokenizeOutput{Ref: grantval.StoredRefPrefix + id})
	_ = http.NewResponseController(w).Flush()
	return status
}

// storedNoAccessLocked is the refusal without a grant of permission on the
// stored secret id. References can be guessed, so it is the same whether or
// not there is such a secret.
func (c *memoryCore) storedNoAccessLocked(identity Identity, permission, id string) apiProblem {
	return apiProblem{
		Code:    errcode.GrantMissing,
		Message: "You have no " + permission + " grant on this reference, or no stored secret has it. Check the reference before you ask for access.",
		Need:    []GrantNeed{c.needLocked(identity.principal(), secretpolicy.StoredPair(permission, id))},
	}
}

// deleteStoredLocked authorizes each reference, then checks the whole batch
// again under the lock before committing a single encrypted snapshot. Asking
// the policy agent about a later item can invalidate an earlier grant.
func (c *memoryCore) deleteStoredLocked(ctx context.Context, identity Identity, s *sessionState, ids []string) (apiProblem, int, error) {
	doomed := make([]*storedSecret, len(ids))
	chosen := make([]*grantState, len(ids))
	for i, id := range ids {
		doomed[i] = c.availableStoredLocked(id)
		g := c.storedGrantLocked(s, secretpolicy.PermTokenDelete, id, c.now().UTC())
		if g == nil && s != nil {
			var err error
			g, err = c.tryAutoDecideImplicitLocked(ctx, s, secretpolicy.StoredPair(secretpolicy.PermTokenDelete, id), repoBinding{}, "")
			if err != nil {
				return apiProblem{}, 0, err
			}
		}
		chosen[i] = g
	}
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return apiProblem{}, 0, err
	}
	for i, id := range ids {
		g := chosen[i]
		if doomed[i] == nil || c.availableStoredLocked(id) != doomed[i] || g == nil || c.active[identity.ID()] != s || !now.Before(s.deadline) || !c.isGrantLiveLocked(g, now) {
			return c.storedNoAccessLocked(identity, secretpolicy.PermTokenDelete, id), http.StatusForbidden, nil
		}
	}
	if len(doomed) > 0 {
		if err := c.updateStoredLocked(nil, doomed, now); err != nil {
			return apiProblem{Code: errcode.TokenizeUnavailable, Message: err.Error()}, http.StatusServiceUnavailable, nil
		}
	}
	for i, sec := range doomed {
		c.queueInfoLocked("stored_secret_deleted", "ref", sec.id, "owner", sec.creatorID, "agent_id", identity.AgentID(), "principal_id", identity.ID(), "grant", chosen[i].id, "client", identity.principal().Client())
	}
	return apiProblem{}, http.StatusNoContent, nil
}

func (c *memoryCore) serveDeleteTokenize(w http.ResponseWriter, r *http.Request, identity Identity) int {
	id := strings.TrimPrefix(r.URL.Path, routeTokenize+"/")
	if err := secretpolicy.ValidateStoredID(id); err != nil {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "This is not the reference of a stored secret.", nil)
	}
	c.mu.Lock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	if err := gwcompat.Check(r.Context()); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	s := c.active[identity.ID()]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	s, err := c.slotForPolicyLocked(s, identity, now)
	if err != nil {
		c.unlock()
		return writeOperationError(w, err)
	}
	problem, status, err := c.deleteStoredLocked(r.Context(), identity, s, []string{id})
	c.unlock()
	if err != nil {
		return writeOperationError(w, err)
	}
	if status != http.StatusNoContent {
		return writeControlProblem(w, status, problem)
	}
	w.WriteHeader(http.StatusNoContent)
	return http.StatusNoContent
}

// Bulk deletion is restricted to this agent's own secrets. Every
// reference must pass secret.delete before the transaction commits.
func (c *memoryCore) serveDeleteAllTokenize(w http.ResponseWriter, r *http.Request, identity Identity) int {
	c.mu.Lock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	if err := gwcompat.Check(r.Context()); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	var ids []string
	s := c.active[identity.ID()]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	s, err := c.slotForPolicyLocked(s, identity, now)
	if err != nil {
		c.unlock()
		return writeOperationError(w, err)
	}
	for id, sec := range c.stored {
		if !sec.disabled && sec.creatorID == identity.ID() {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	problem, status, err := c.deleteStoredLocked(r.Context(), identity, s, slices.Compact(ids))
	c.unlock()
	if err != nil {
		return writeOperationError(w, err)
	}
	if status != http.StatusNoContent {
		return writeControlProblem(w, status, problem)
	}
	w.WriteHeader(http.StatusNoContent)
	return http.StatusNoContent
}

// storedGrantViewsLocked returns the live grants on stored secrets, by id.
// Callers prune every session first (pruneAllLocked), so sessions past
// their deadline are gone.
func (c *memoryCore) storedGrantViewsLocked(now time.Time) map[string][]StoredGrantView {
	out := make(map[string][]StoredGrantView)
	for _, s := range c.sessionsByID {
		for _, gid := range s.grantOrder {
			g := s.grants[gid]
			if g == nil || g.pairs[0].Target.Kind != grants.TargetStoredSecret || !c.isGrantLiveLocked(g, now) {
				continue
			}
			p := g.pairs[0]
			sec := c.availableStoredLocked(p.Target.Secret)
			if sec == nil {
				continue
			}
			out[p.Target.Secret] = append(out[p.Target.Secret], StoredGrantView{
				Agent: s.principal.Name(), PrincipalID: s.principal.ID(), SessionID: s.id, GrantID: g.id,
				Permission: p.Permission, Creator: sec.creatorID == s.principal.ID(), Lifetime: g.lifetime, Refresh: g.refreshable,
				ExpiresAt: earliestDeadline(g.expiry(), s.deadline), Deadline: g.hardDeadline(),
			})
		}
	}
	for id := range out {
		slices.SortFunc(out[id], func(a, b StoredGrantView) int {
			if n := cmp.Compare(a.Agent, b.Agent); n != 0 {
				return n
			}
			if n := cmp.Compare(a.Permission, b.Permission); n != 0 {
				return n
			}
			return cmp.Compare(a.GrantID, b.GrantID)
		})
	}
	return out
}

func storedView(sec *storedSecret, holders []StoredGrantView) StoredSecretView {
	return StoredSecretView{
		Ref: grantval.StoredRefPrefix + sec.id, StoredBy: sec.creatorName, CreatorID: sec.creatorID,
		CreatorClient: sec.client, Description: sec.description, CreatedAt: sec.createdAt,
		LastUsedAt: sec.lastUsedAt, Size: len(sec.value), Grants: holders, Disabled: sec.disabled,
	}
}

func sortStoredViews(views []StoredSecretView) {
	slices.SortFunc(views, func(a, b StoredSecretView) int {
		if n := a.CreatedAt.Compare(b.CreatedAt); n != 0 {
			return n
		}
		return cmp.Compare(a.Ref, b.Ref)
	})
}

// serveListTokenize lists the stored secrets the caller stored or holds a
// grant on, without values. Other agents' grants are listed without their
// grant IDs.
func (c *memoryCore) serveListTokenize(w http.ResponseWriter, r *http.Request, identity Identity) int {
	c.mu.Lock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	if err := gwcompat.Check(r.Context()); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	if err := c.authorizeStorageLocked(r.Context(), identity, secretpolicy.PermTokenList); err != nil {
		c.unlock()
		return writeOperationError(w, err)
	}
	now = c.now().UTC()
	// Grants of every session are listed, so every session must be
	// pruned: one past its deadline holds no live grant.
	c.pruneAllLocked(now)
	holders := c.storedGrantViewsLocked(now)
	out := storedListOutput{Secrets: []StoredSecretView{}}
	for id, sec := range c.stored {
		if sec.disabled {
			continue
		}
		mine := sec.creatorID == identity.ID()
		views := slices.Clone(holders[id])
		for i := range views {
			if views[i].PrincipalID == identity.ID() {
				mine = true
			} else {
				views[i].GrantID = ""
			}
		}
		if mine {
			out.Secrets = append(out.Secrets, storedView(sec, views))
		}
	}
	c.unlock()
	sortStoredViews(out.Secrets)
	return jsonResponse(w, http.StatusOK, out)
}

// StoredSecrets lists every stored secret, without values, for the owner
// UI's Stored secrets page (gateway:sessions).
func (c *memoryCore) StoredSecrets(ctx context.Context) ([]StoredSecretView, error) {
	c.mu.Lock()
	defer c.unlock()
	if c.isClosedLocked() {
		return nil, ErrClosed
	}
	now := c.now().UTC()
	c.pruneAllLocked(now)
	holders := c.storedGrantViewsLocked(now)
	views := make([]StoredSecretView, 0, len(c.stored))
	for id, sec := range c.stored {
		views = append(views, storedView(sec, holders[id]))
	}
	sortStoredViews(views)
	return views, nil
}

// DeleteStoredSecrets deletes, for an owner with gateway:revoke, one stored
// secret (id set) or every secret creatorID stored (id empty), ending every
// grant on them. It returns how many were deleted; deleting what is
// already gone deletes nothing and is no error.
func (c *memoryCore) DeleteStoredSecrets(ctx context.Context, creatorID, id, actorUsername string, actorGroups []string) (int, error) {
	c.mu.Lock()
	defer c.unlockAsync()
	if c.isClosedLocked() {
		return 0, ErrClosed
	}
	liveGroups, releaseSession, err := acquireActorSession(ctx, actorGroups)
	if err != nil {
		return 0, err
	}
	defer releaseSession()
	if !c.canRevokeAll(actorUsername, liveGroups) {
		c.queueWarnLocked("stored_secret_delete_denied", "actor", actorUsername)
		return 0, ErrNotAuthorized
	}
	now := c.now().UTC()
	var doomed []*storedSecret
	for _, sec := range c.stored {
		if sec.creatorID == creatorID && (id == "" || sec.id == id) {
			doomed = append(doomed, sec)
		}
	}
	if len(doomed) == 0 {
		return 0, nil
	}
	if err := c.updateStoredLocked(nil, doomed, now); err != nil {
		return 0, err
	}
	slices.SortFunc(doomed, func(a, b *storedSecret) int { return cmp.Compare(a.id, b.id) })
	for _, sec := range doomed {
		c.queueInfoLocked("stored_secret_deleted_by_owner", "agent_id", sec.creatorName, "ref", sec.id, "owner", sec.creatorID, "actor", actorUsername)
	}
	return len(doomed), nil
}

// SetStoredEnabled is an owner action, never an agent operation. Commit
// before publication. Replace the pointer on both transitions so a check
// that dropped the lock cannot span a disable/enable cycle.
func (c *memoryCore) SetStoredEnabled(ctx context.Context, creatorID, id string, enabled bool, actorUsername string, actorGroups []string) error {
	c.mu.Lock()
	defer c.unlockAsync()
	if c.isClosedLocked() {
		return ErrClosed
	}
	liveGroups, release, err := acquireActorSession(ctx, actorGroups)
	if err != nil {
		return err
	}
	defer release()
	if !c.canRevokeAll(actorUsername, liveGroups) {
		c.queueWarnLocked("stored_secret_toggle_denied", "actor", actorUsername)
		return ErrNotAuthorized
	}
	sec := c.stored[id]
	if sec == nil || sec.creatorID != creatorID {
		return ErrStoredSecretGone
	}
	if sec.disabled != enabled {
		return nil
	}
	next := *sec
	next.disabled = !enabled
	if err := c.saveStoredLocked(&next); err != nil {
		c.queueWarnLocked("tokenized_snapshot_write_failed", "changed", false)
		return err
	}
	c.stored[id] = &next
	if !enabled {
		c.endStoredGrantsLocked(id, c.now().UTC())
	}
	c.queueInfoLocked("stored_secret_toggled", "agent_id", sec.creatorName, "ref", id, "owner", creatorID, "actor", actorUsername, "enabled", enabled)
	return nil
}
