package credservice

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/convscope/t3chat"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/shadow"
)

// ConversationHeader is how bx says which conversation the agent has, such as
// t3code:<thread>. Shadow mode tries out policies with it. Nothing else uses it.
const ConversationHeader = "X-Bx-Conversation"

// newShadow starts shadow mode, or returns nil when it is off. A problem does not stop Baxter:
// shadow mode must not affect the work of agents.
func newShadow(cfg *config.Config, warn func(event string, args ...any)) *shadow.Recorder {
	if cfg.Permissions.Auto.Mode != config.AutoShadow {
		return nil
	}
	opts := shadow.Options{Dir: cfg.Permissions.Auto.Log, Policies: map[string]string{}, Warn: warn, Configured: map[string][]string{
		"repositories":     slices.Sorted(maps.Keys(cfg.GitHub.Repos)),
		"secrets":          slices.Sorted(maps.Keys(cfg.Secrets)),
		"hosts":            slices.Sorted(maps.Keys(cfg.Boxes)),
		"hetzner projects": slices.Sorted(maps.Keys(cfg.Hetzner.Projects)),
	}}
	for name, client := range cfg.Clients {
		opts.Policies[name] = client.Policy
	}
	if p := cfg.Permissions.Auto.Model; p != nil && cfg.Permissions.Auto.Conversations.T3Code != nil {
		// Neither may send its key to another address.
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		full, t3 := p.WithDefaults(), cfg.Permissions.Auto.Conversations.T3Code
		opts.Agent = &shadow.Model{Endpoint: full.Endpoint, Name: full.Name, Effort: full.Effort, Key: full.APIKey, HTTP: client}
		opts.MaxCallsPerHour = full.MaxCallsPerHour
		opts.Readers = map[string]shadow.Reader{"t3code": (&t3chat.Client{URL: t3.URL, Token: t3.Token, HTTP: client}).Turns}
	}
	r, err := shadow.New(opts)
	if err != nil {
		warn("shadow_disabled", "reason", err.Error())
		return nil
	}
	return r
}

type requestDetailKey struct{}

// WithCommand notes the command of an SSH request, for shadow mode.
func WithCommand(ctx context.Context, command string) context.Context {
	return context.WithValue(ctx, requestDetailKey{}, command)
}

// observeLocked hands a decision to shadow mode. That gets a copy, and nothing comes back.
func (c *memoryCore) observeLocked(ctx context.Context, p agentpki.SealedPrincipal, pair grants.Pair, scope []grants.Pair, allowed bool, by, method, path string) {
	if c.shadow == nil {
		return
	}
	ps := pairWithSpec{operation: operationFrom(ctx), pair: pair, scope: scope}
	req := c.buildDeciderInputLocked(&intentState{}, ps, p.Name()).Request
	req.Method, req.Path = method, path
	req.Command, _ = ctx.Value(requestDetailKey{}).(string)
	c.shadow.Observe(shadow.Decision{At: c.now().UTC(), AgentID: p.ID(), Agent: p.Name(), Client: p.Client(), Request: req, Allowed: allowed, By: by})
}

// grantedBy says what gave a grant.
func grantedBy(g *grantState) string {
	switch {
	case g == nil:
		return ""
	case g.standing != nil:
		return "standing access"
	case g.autoIntentID != "":
		return "intent"
	case g.storedCreator:
		return "own secret"
	case g.autoApproved || g.approvedBy == "":
		return "instant access"
	}
	return "a person"
}

// observeAuthorization is observeLocked for what the ordinary authorization decided. Checks that
// are no use of a grant, and errors that say nothing about access, are left out.
func (c *memoryCore) observeAuthorization(ctx context.Context, pairs []grants.Pair, src authoritySource, admitPush bool, res *AuthorizationResult, err error) {
	if c.shadow == nil || admitPush || !countsAsUse(ctx) {
		return
	}
	var missing *MissingGrantError
	if err != nil && (!errors.As(err, &missing) || !allowsAutoDecide(ctx)) {
		return
	}
	c.mu.Lock()
	defer c.unlock()
	_, p, _ := src.slotLocked(c.now().UTC())
	if p.ID() == "" {
		return
	}
	for _, pair := range pairs {
		by := ""
		if err == nil {
			if s := c.sessionsByID[res.SessionID]; s != nil {
				by = grantedBy(s.grants[res.GrantID])
			}
		}
		c.observeLocked(ctx, p, pair, nil, err == nil, by, "", "")
	}
}

// plainRequestPath returns a path as a policy sees it, without a query.
func plainRequestPath(path string) string { return "/" + strings.TrimLeft(path, "/") }

// observeRaw is observeLocked for raw values of secrets. A refusal is about one of them.
func (c *memoryCore) observeRaw(ctx context.Context, identity Identity, pairs []grants.Pair, problem apiProblem, status int) {
	c.mu.Lock()
	defer c.unlock()
	if status != http.StatusOK {
		if len(problem.Pairs) != 1 || problem.Pairs[0].Index >= len(pairs) {
			return
		}
		pairs = pairs[problem.Pairs[0].Index:][:1]
	}
	for _, pair := range pairs {
		c.observeLocked(ctx, identity.principal(), pair, nil, status == http.StatusOK, "", "", "")
	}
}

// converses notes the conversation that an agent says it has.
func (c *memoryCore) converses(id, conversation string) {
	if conversation == "" {
		return
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	c.shadow.Converses(id, conversation)
}
