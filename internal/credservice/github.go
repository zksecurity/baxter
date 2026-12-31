package credservice

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/gitgw/gitpolicy"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants"
)

// RepositoryCause is the closed set of reasons Baxter cannot use a
// GitHub repository. Its values are safe to log.
type RepositoryCause string

const (
	// RepositoryNotFound: GitHub does not show the repository under the
	// name to Baxter's credential. It does not exist, the credential
	// cannot see it, or it moved to another name.
	RepositoryNotFound RepositoryCause = "not_found"
	// RepositoryLookupFailed: Baxter could not ask GitHub (transport
	// failure, unexpected status or response). Retrying may help.
	RepositoryLookupFailed RepositoryCause = "lookup_failed"
	// RepositoryIdentityChanged: the name now leads to a different
	// repository than the one the grant was approved for (deleted and
	// recreated, or another repository took the name).
	RepositoryIdentityChanged RepositoryCause = "identity_changed"
	// RepositoryRateLimited: GitHub refused the lookup for a rate limit.
	// The name may well be right; the error chain carries GitHub's wait
	// as a *githubpolicy.RateLimitError.
	RepositoryRateLimited RepositoryCause = "rate_limited"
	// RepositoryMoved: GitHub redirects the name to the repository's new
	// location (renamed or transferred). The redirect is not followed.
	RepositoryMoved RepositoryCause = "moved"
	// RepositoryLookupRefused: GitHub refused the lookup with 403 for a
	// reason other than a rate limit (the credential lacks access, or a
	// secondary limit GitHub signals without headers). Retrying at once
	// does not help.
	RepositoryLookupRefused RepositoryCause = "lookup_refused"
)

func (c RepositoryCause) LogValue() slog.Value { return slog.StringValue(string(c)) }

// RepositoryError reports why Baxter could not use a GitHub repository.
type RepositoryError struct {
	Repository string // owner/repository as it was named
	Cause      RepositoryCause
	Err        error // the upstream failure, if any
}

func (e *RepositoryError) Error() string {
	var msg string
	switch e.Cause {
	case RepositoryNotFound:
		msg = "GitHub repository " + e.Repository + " not found"
	case RepositoryLookupFailed:
		msg = "GitHub repository " + e.Repository + " could not be checked"
	case RepositoryRateLimited:
		msg = "GitHub repository " + e.Repository + " could not be checked: rate limited"
	case RepositoryMoved:
		msg = "GitHub repository " + e.Repository + " was renamed or transferred"
	case RepositoryLookupRefused:
		msg = "GitHub refused the lookup of repository " + e.Repository
	default:
		msg = "GitHub repository " + e.Repository + " is not the repository the grant was approved for"
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *RepositoryError) Unwrap() error { return e.Err }

// Is matches a *RepositoryError target with the same cause, and the same
// repository when the target names one.
func (e *RepositoryError) Is(target error) bool {
	t, ok := target.(*RepositoryError)
	return ok && t.Cause == e.Cause && (t.Repository == "" || t.Repository == e.Repository)
}

// RepositoryCauseOf returns the cause of a RepositoryError in err's chain.
func RepositoryCauseOf(err error) (RepositoryCause, bool) {
	var repoErr *RepositoryError
	if errors.As(err, &repoErr) {
		return repoErr.Cause, true
	}
	return "", false
}

// ApprovalEvidenceError identifies the binding that failed a decision-time check.
type ApprovalEvidenceError struct {
	Repository string // Canonical owner/repository key for a GitHub binding.
	Pair       grants.Pair
	Cause      error
}

func (e *ApprovalEvidenceError) Error() string { return e.Cause.Error() }
func (e *ApprovalEvidenceError) Unwrap() error { return e.Cause }

func (e *ApprovalEvidenceError) Matches(pair grants.Pair) bool {
	if e.Repository != "" {
		return githubpolicy.IsPermission(pair.Permission) && repoSlug(pair) == e.Repository
	}
	return pair == e.Pair
}

type repoBinding struct {
	slug string // owner/repository as the agent spelled it
	id   int64
}

type gitHubWriteFlags struct {
	outsideAgentPrefix bool
	defaultBranch      DefaultBranchEvidence
	defaultBranchName  string
	branchOwner        string
	allowDelete        bool
	allowUpdate        bool
}

// computeGitHubWriteFlags derives the approval warnings for a contents:write
// pair. lookedUp reports whether the caller looked up the repository's default
// branch; defaultBranch is the name it returned (empty when the lookup failed
// or GitHub omitted it). A bare "*" pattern always reaches the default branch.
func computeGitHubWriteFlags(pair grants.Pair, agentName, defaultBranch string, lookedUp bool) gitHubWriteFlags {
	if pair.Permission != githubpolicy.PermContentsWrite {
		return gitHubWriteFlags{}
	}
	flags := gitHubWriteFlags{
		allowDelete: pair.Target.AllowDelete,
		allowUpdate: pair.Target.AllowUpdate,
	}
	if pair.Target.Kind != grants.TargetRepoBranch {
		return flags
	}
	ownPattern := "agent/" + agentName + "/*"
	insideOwn := agentName != "" && githubpolicy.PatternCovers(ownPattern, pair.Target.Branch)
	flags.outsideAgentPrefix = !insideOwn
	if flags.outsideAgentPrefix {
		if owner, ok := githubpolicy.BranchOwnerFromPattern(pair.Target.Branch); ok && owner != agentName {
			flags.branchOwner = owner
		}
	}
	defaultBranch = strings.TrimSpace(defaultBranch)
	switch {
	case pair.Target.Branch == "*":
		flags.defaultBranch = DefaultBranchConfirmedDefault
		flags.defaultBranchName = defaultBranch
	case !lookedUp:
		flags.defaultBranch = DefaultBranchNone
	case defaultBranch == "":
		flags.defaultBranch = DefaultBranchUnchecked
	case githubpolicy.MatchRefPattern(pair.Target.Branch, defaultBranch):
		flags.defaultBranch = DefaultBranchConfirmedDefault
		flags.defaultBranchName = defaultBranch
	case flags.outsideAgentPrefix:
		// The non-default note qualifies the outside-prefix warning.
		flags.defaultBranch = DefaultBranchConfirmedNotDefault
	}
	return flags
}

func repoSlug(pair grants.Pair) string {
	return pair.Target.Owner + "/" + pair.Target.Repo
}

func matchesRepoBinding(g *grantState, pair grants.Pair, repoID int64) bool {
	return repoID == 0 || g.repoBindings[repoSlug(pair)].id == repoID
}

func (c *memoryCore) resolveRepo(ctx context.Context, slug string, cfg *config.Config, resolver githubpolicy.RepoIdentityResolver, gitLabAPIURL string) (knownRepo, error) {
	known, _ := ctx.Value(knownRepoKey{}).(knownRepo)
	if known.source == cfg && strings.EqualFold(known.slug, slug) {
		return known, nil
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.baseCtx, cancel)
	defer stop()
	defer cancel()
	known = knownRepo{slug: slug, source: cfg}
	if gitLabAPIURL != "" {
		// Like other custom SSH remotes, GitLab is authorized by host/path.
		// Its project ID is not a GitHub repository ID.
		_, path, _ := strings.Cut(slug, "/")
		public, err := gitpolicy.GitLabPublic(ctx, gitLabAPIURL, path)
		if err != nil {
			return knownRepo{}, err
		}
		known.public = public
		return known, nil
	}
	resolved, err := resolver(ctx, slug)
	c.usage.record("github_token", c.now())
	if err != nil {
		return knownRepo{}, &RepositoryError{Repository: slug, Cause: lookupCause(err), Err: err}
	}
	if resolved.ID <= 0 {
		return knownRepo{}, &RepositoryError{Repository: slug, Cause: RepositoryLookupFailed, Err: githubpolicy.ErrInvalidRepoResponse}
	}
	known.id, known.public = resolved.ID, resolved.Public
	return known, nil
}

// lookupCause classifies a failed repository lookup. A rate limit comes
// first: it is also a failed lookup. A move comes before not found: GitHub's
// redirect is wrapped as not found under the requested name.
func lookupCause(err error) RepositoryCause {
	var limited *githubpolicy.RateLimitError
	switch {
	case errors.As(err, &limited):
		return RepositoryRateLimited
	case errors.Is(err, githubpolicy.ErrRepoMoved):
		return RepositoryMoved
	case errors.Is(err, githubpolicy.ErrRepoNotFound):
		return RepositoryNotFound
	case errors.Is(err, githubpolicy.ErrRepoLookupRefused):
		return RepositoryLookupRefused
	default:
		return RepositoryLookupFailed
	}
}

// queueRepoCheckFailedLocked logs why a repository lookup refused an
// operation: the closed cause as reason, and the upstream failure's closed
// kind and HTTP status (0 for none). The repository name is the caller's
// and stays out.
func (c *memoryCore) queueRepoCheckFailedLocked(principal agentpki.SealedPrincipal, err error) {
	if errors.Is(err, gitpolicy.ErrGitLabLookup) {
		c.queueWarnLocked("gitlab_repo_check_failed", "agent_id", principal.Name(), "client", principal.Client())
		return
	}
	cause, _ := RepositoryCauseOf(err)
	kind, status := githubpolicy.LookupFailure(err)
	c.queueWarnLocked("github_repo_check_failed", "agent_id", principal.Name(), "principal_id", principal.ID(), "client", principal.Client(),
		"reason", cause, "upstream", string(kind), "upstream_status", status)
}

func bindingsForPairs(bindings map[string]repoBinding, pairs []grants.Pair) map[string]repoBinding {
	var subset map[string]repoBinding
	for _, pair := range pairs {
		if b, ok := bindings[repoSlug(pair)]; githubpolicy.IsPermission(pair.Permission) && ok {
			if subset == nil {
				subset = make(map[string]repoBinding)
			}
			subset[repoSlug(pair)] = b
		}
	}
	return subset
}

// findGitPushGrantLocked is only for SSH receive-pack admission, before the
// ref update command list is parsed. Any live github:contents:write grant
// (branch or tag pattern) on the repository admits the push stream; per-ref
// authorization runs once the command list is read.
func (c *memoryCore) findGitPushGrantLocked(s *sessionState, pair grants.Pair, now time.Time, repoID int64) *grantState {
	for _, id := range s.grantOrder {
		g := s.grants[id]
		if g == nil || !c.isGrantLiveLocked(g, now) || !matchesRepoBinding(g, pair, repoID) {
			continue
		}
		if slices.ContainsFunc(g.pairs, func(held grants.Pair) bool {
			return held.Permission == pair.Permission &&
				strings.EqualFold(held.Target.Owner, pair.Target.Owner) &&
				strings.EqualFold(held.Target.Repo, pair.Target.Repo)
		}) {
			return g
		}
	}
	return nil
}

// authoritySource finds the authority slot an authorization runs under.
// A policy check can start a slot for an mTLS caller.
// SSH callers present a session that already exists.
type authoritySource struct {
	find     func(time.Time) (*sessionState, error)
	identity *Identity
}

// slotLocked returns the caller's slot, or nil with the principal and
// errNoAuthoritySlot when a current mTLS identity has none yet.
func (src authoritySource) slotLocked(now time.Time) (*sessionState, agentpki.SealedPrincipal, error) {
	s, err := src.find(now)
	if err == nil {
		return s, s.principal, nil
	}
	if src.identity != nil && errors.Is(err, errNoAuthoritySlot) {
		return nil, src.identity.principal(), err
	}
	return nil, agentpki.SealedPrincipal{}, err
}

type knownRepoKey struct{}

type knownRepo struct {
	slug   string
	id     int64
	public bool
	source *config.Config
}

// WithKnownRepo shares the verified identity and visibility with related
// checks in this operation. Callers cannot attach the result to another name.
func (r *AuthorizationResult) WithKnownRepo(ctx context.Context) context.Context {
	return context.WithValue(ctx, knownRepoKey{}, r.repo)
}

// SameGitAccess guards the handoff from authorization to the SSH relay.
// If the repository changed while the first grant was being obtained, a
// second, independently valid grant must not keep the original one alive.
func (r *AuthorizationResult) SameGitAccess(next *AuthorizationResult) bool {
	return next != nil && r.RepoID == next.RepoID && r.repo.public == next.repo.public
}

func (c *memoryCore) usesPublicRepoLocked(s *sessionState, now time.Time) bool {
	if convscope.UsesPublicRepo(c.cfg.ClientPolicy(s.client)) {
		return true
	}
	for _, it := range s.intents {
		if it.isLive(now) && convscope.UsesPublicRepo(it.policy) {
			return true
		}
	}
	return false
}

// The name index is just a prefilter. Do not query providers on behalf of
// an unauthorized call, or hold the core lock during the query. Multiple
// pairs are used only for one Git push and all name the same repository.
// Each operation must pass the applicable client policy.
func (c *memoryCore) authorizeWithRepo(ctx context.Context, pairs []grants.Pair, src authoritySource, admitPush bool) (*AuthorizationResult, error) {
	slug := repoSlug(pairs[0])
	checkRepo := githubpolicy.IsPermission(pairs[0].Permission)
	checkVisibility := githubpolicy.IsReadPermission(pairs[0].Permission)
	remote := gitpolicy.IsPermission(pairs[0].Permission)
	if checkRepo {
		for i := range pairs {
			pairs[i].Target.Owner = strings.ToLower(pairs[i].Target.Owner)
			pairs[i].Target.Repo = strings.ToLower(pairs[i].Target.Repo)
		}
	}
	findGrant := func(s *sessionState, pair grants.Pair, now time.Time, repoID int64) *grantState {
		return c.findOperationGrantLocked(s, pair, now, repoID, operationFrom(ctx))
	}
	if admitPush {
		findGrant = c.findGitPushGrantLocked
	}
	// The name prefilter and the immutable-ID check must include both
	// visibility states. Only the exact state can authorize the final use.
	findByName := func(s *sessionState, pair grants.Pair, now time.Time) *grantState {
		g := findGrant(s, pair, now, 0)
		if g == nil && checkVisibility {
			op := operationFrom(ctx)
			op.publicRepo = !op.publicRepo
			g = c.findOperationGrantLocked(s, pair, now, 0, op)
		}
		return g
	}

	c.mu.Lock()
	now := c.now().UTC()
	s, principal, slotErr := src.slotLocked(now)
	if s == nil && src.identity != nil && errors.Is(slotErr, errNoAuthoritySlot) {
		var err error
		if s, err = c.slotForPolicyLocked(s, *src.identity, now); err != nil {
			c.unlock()
			return nil, err
		}
	}
	byPolicy := s != nil && c.cfg.ClientPolicy(s.client) != ""
	var admission verdict
	if s == nil && !(src.identity != nil && errors.Is(slotErr, errNoAuthoritySlot)) {
		c.unlock()
		return nil, slotErr
	}
	var gitLabAPIURL string
	var skippedGitLab bool
	if remote {
		host, path := pairs[0].Target.Owner, pairs[0].Target.Repo
		r, ok := c.cfg.Git[host]
		if !ok || !byPolicy || !gitpolicy.RemoteHost(host) || !gitpolicy.ValidPath(path) || path != gitpolicy.Canonical(path) {
			c.unlock()
			return nil, ErrAccessDenied
		}
		if pairs[0].Permission == gitpolicy.PermFetch && r.GitLabAPIURL != "" {
			gitLabAPIURL = r.GitLabAPIURL
			checkVisibility = true
		}
	}
	var missingPre []grants.Pair
	for _, pair := range pairs {
		var candidate *grantState
		if s != nil {
			candidate = findByName(s, pair, now)
		}
		// GitHub always needs the immutable ID. An existing grant can go
		// straight to that check without reading the policy again.
		var usesPublic bool
		if checkVisibility && byPolicy && (candidate == nil || gitLabAPIURL != "") {
			usesPublic = c.usesPublicRepoLocked(s, now)
			// GitLab has a separate lookup just for visibility. An auto
			// policy can introduce a visibility condition on this request.
			if gitLabAPIURL != "" && !usesPublic && !convscope.NeedsModel(c.cfg.ClientPolicy(s.client)) {
				gitLabAPIURL = ""
				skippedGitLab = true
			}
		}
		if !checkRepo && !remote {

			if s == nil || !byPolicy {
				missing := c.principalMissingGrantLocked(principal, []grants.Pair{pair})
				c.unlock()
				return nil, missing
			}
			if candidate == nil {
				autoGrant, autoErr := c.tryAutoDecideImplicitLocked(ctx, s, pair, repoBinding{}, "")
				if autoErr != nil {
					c.unlock()
					return nil, autoErr
				}
				if autoGrant != nil {
					now = c.now().UTC()
					candidate = autoGrant
				}
			}
			if candidate == nil && byPolicy {
				missing := c.missingGrantLocked(s, []grants.Pair{pair})
				c.pruneSessionLocked(s, now)
				c.unlock()
				return nil, missing
			}

			res, err := c.authorizeSessionLocked(ctx, s, pair, now, 0, candidate, false)
			c.unlock()
			return res, err
		}
		intentEligible := false
		if candidate == nil && byPolicy {
			var err error
			if usesPublic {
				// Check both possible visibility states before contacting the provider.
				v, err := c.judgeRequestLocked(ctx, s, pair, "", true)
				if err != nil {
					c.unlock()
					return nil, err
				}
				now = c.now().UTC()
				if v.eligibleForLookup(ctx) {
					continue
				}
			}
			if admitPush {
				admission, err = c.admitsPushLocked(ctx, s, pair)
				if err == nil && !admission.allowed && admission.by == nil && admission.intent {
					err = c.checkPushActivityLocked(ctx, s, pair)
				}
				intentEligible = admission.gives()
			} else {
				var v verdict
				v, err = c.judgeLocked(ctx, s, pair, "")
				intentEligible = v.eligibleForLookup(ctx)
			}
			if err != nil {
				c.unlock()
				return nil, err
			}
			now = c.now().UTC()

		}
		if candidate == nil && !intentEligible {
			missingPre = append(missingPre, pair)
		}
	}
	if len(missingPre) > 0 {
		missing := c.principalMissingGrantLocked(principal, missingPre)
		if byPolicy {
			c.pruneSessionLocked(s, now)
		}
		c.unlock()
		return nil, missing
	}
	// A client's first Datalog decision can be the only thing keeping a
	// new session alive until the provider returns the repository ID.
	if s == nil {
		c.unlock()
		return nil, ErrAccessDenied
	}
	checking, cfg, resolver, revision := s, c.cfg, c.repoResolver, s.revision
	checking.judging++
	c.unlock()

	var known knownRepo
	if checkRepo || gitLabAPIURL != "" {
		var err error
		known, err = c.resolveRepo(ctx, slug, cfg, resolver, gitLabAPIURL)
		if err != nil {
			c.mu.Lock()
			checking.judging--
			if c.sessionsByID[checking.id] == checking {
				c.pruneSessionLocked(checking, c.now().UTC())
			}
			c.queueRepoCheckFailedLocked(principal, err)
			c.unlock()
			return nil, err
		}
	}
	id := known.id
	if checkVisibility {
		op := operationFrom(ctx)
		op.publicRepo = known.public
		ctx = context.WithValue(ctx, toolOperationKey{}, op)
	}
	c.mu.Lock()
	defer c.unlock()
	defer func() { checking.judging-- }()
	if cfg != c.cfg || skippedGitLab && revision != checking.revision {
		return nil, ErrConfigChanged
	}
	now = c.now().UTC()
	s, _, err := src.slotLocked(now)
	if err != nil {
		return nil, err
	}
	if s != checking {
		return nil, ErrInvalidSession
	}
	var (
		first         *AuthorizationResult
		matchedGrants []*grantState
		missingPost   []grants.Pair
		seenGrants    = make(map[string]struct{}, len(pairs))
	)
	for _, pair := range pairs {
		matched := findGrant(s, pair, now, id)
		if matched == nil {
			if held := findByName(s, pair, now); held != nil && !matchesRepoBinding(held, pair, id) {
				c.queueWarnLocked("github_repo_identity_mismatch", "agent_id", s.principal.Name(), "session", s.id, "client", s.client)
				// A new grant for the same pair pins the repository as it is now.
				return nil, fmt.Errorf("%w: %w", &RepositoryError{Repository: slug, Cause: RepositoryIdentityChanged}, c.missingGrantLocked(s, []grants.Pair{pair}))
			}
			if admission.gives() {
				// The ref names arrive after receive-pack starts. This admission
				// cannot outlive the policy or messages that permitted negotiation.
				if revision != s.revision {
					return nil, ErrConfigChanged
				}
				result := &AuthorizationResult{core: c, AgentID: s.principal.Name(), SessionID: s.id, Client: s.client, BranchPrefix: s.principal.BranchPrefix(), RepoID: id, repo: known,
					ExpiresAt: s.deadline, Ctx: s.ctx, Done: s.ctx.Done(), GrantDone: []<-chan struct{}{s.ctx.Done()}, grantCtxs: []context.Context{s.ctx}}
				bind := func(it *intentState) {
					result.GrantDone = append(result.GrantDone, it.ctx.Done())
					result.grantCtxs = append(result.grantCtxs, it.ctx)
					if admission.by != nil || !it.persistentMessage {
						result.ExpiresAt = earliestDeadline(result.ExpiresAt, it.expiry())
					}
				}
				switch {
				case admission.allowed:
				case admission.by != nil:
					if !admission.by.isLive(now) {
						return nil, ErrAccessDenied
					}
					bind(admission.by)
				case admission.intent:
					if !s.history.activity.active(now) {
						return nil, c.missingGrantLocked(s, []grants.Pair{pair})
					}
					result.ExpiresAt = earliestDeadline(result.ExpiresAt, s.history.activity.PauseAt)
					for _, it := range s.intents {
						if it.text != "" && it.isLive(now) {
							bind(it)
						}
					}
					if len(result.grantCtxs) == 1 && !cfg.HasConversation(s.client) {
						return nil, ErrAccessDenied
					}
				}
				return result, nil
			}
			if !admitPush {
				autoGrant, autoErr := c.tryAutoDecideImplicitLocked(ctx, s, pair, repoBinding{slug: slug, id: id}, "")
				if autoErr != nil {
					return nil, autoErr
				}
				if autoGrant != nil {
					now = c.now().UTC()
					matched = autoGrant
				}
			}
		}
		if matched == nil {
			missingPost = append(missingPost, pair)
			continue
		}
		if len(missingPost) > 0 {
			continue
		}
		res, err := c.authorizeSessionLocked(WithoutGrantActivity(ctx), s, pair, now, id, matched, admitPush)
		if err != nil {
			return nil, err
		}
		if first == nil {
			first = res
			first.repo = known
		}
		if _, dup := seenGrants[matched.id]; !dup {
			seenGrants[matched.id] = struct{}{}
			matchedGrants = append(matchedGrants, matched)
		}
	}
	if len(missingPost) > 0 {
		c.pruneSessionLocked(s, now)
		return nil, c.missingGrantLocked(s, missingPost)
	}
	// Negotiation may match a cached grant for any ref in the repository.
	// Only the subsequent check of all submitted refs counts as a push.
	if !admitPush && countsAsUse(ctx) {
		for _, pair := range pairs {
			c.usePairLocked(s, pair, now, id, operationFrom(ctx))
		}
	}
	first.ExpiresAt = s.deadline
	first.GrantDone = make([]<-chan struct{}, 0, len(matchedGrants))
	first.grantIDs = make([]string, 0, len(matchedGrants))
	first.grantCtxs = make([]context.Context, 0, len(matchedGrants))
	for _, g := range matchedGrants {
		first.ExpiresAt = earliestDeadline(first.ExpiresAt, g.expiry())
		first.GrantDone = append(first.GrantDone, g.ctx.Done())
		first.grantIDs = append(first.grantIDs, g.id)
		first.grantCtxs = append(first.grantCtxs, g.ctx)
	}
	return first, nil
}
