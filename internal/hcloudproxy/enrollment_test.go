package hcloudproxy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/zksecurity/baxter/internal/testfixture/policytest"

	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/hcloudproxy/hetznerpolicy"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

type testBinding struct {
	identity credservice.Identity
	project  string
}

// testAuthorizer binds fixture credentials to an enrollment and project.
type testAuthorizer struct {
	svc      *credservice.Manager
	mu       sync.Mutex
	bindings map[string]testBinding
}

func (a *testAuthorizer) admit(t testing.TB) credservice.Identity {
	t.Helper()
	req, _ := enrolled.Request(t, a.svc.AgentHandler(), enrolled.Origin, enrolled.Token)
	identity, err := a.svc.Admit(req)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func (a *testAuthorizer) bind(identity credservice.Identity, pair fixturePair) string {
	project, _, _ := strings.Cut(pair.Target, "[")
	project, _, _ = strings.Cut(project, "/")
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.bindings == nil {
		a.bindings = make(map[string]testBinding)
	}
	token := fmt.Sprintf("gwh_%060d", len(a.bindings))
	a.bindings[token] = testBinding{identity: identity, project: project}
	return token
}

func (a *testAuthorizer) AuthorizeHetznerToken(_ context.Context, token, project string) (*hetznerpolicy.HetznerAuthResult, error) {
	a.mu.Lock()
	binding, exists := a.bindings[token]
	a.mu.Unlock()
	if !exists {
		return nil, credservice.ErrInvalidToken
	}
	if strings.HasPrefix(binding.project, "https:") || strings.HasSuffix(binding.project, "@https:") {
		return nil, credservice.ErrInvalidToken
	}
	if binding.project != project {
		return &hetznerpolicy.HetznerAuthResult{Project: binding.project}, credservice.ErrDestinationMismatch
	}
	result, err := a.svc.AuthorizeHetzner(context.Background(), binding.identity, project)
	if errors.Is(err, credservice.ErrInvalidSession) || (result == nil && errors.Is(err, credservice.ErrAccessDenied)) {
		return nil, credservice.ErrInvalidToken
	}
	if err != nil {
		return result, err
	}
	return selectFixtureScopes(a.svc, project, result)
}

// A real bearer is still verified by the service. In tests exercising
// provider-side filtering, select just the explicit fixture decisions.
func scopedTransport(svc *credservice.Manager) hetznerAuth {
	return func(ctx context.Context, token, project string) (*hetznerpolicy.HetznerAuthResult, error) {
		result, err := svc.AuthorizeHetznerToken(ctx, token, project)
		if err != nil {
			return result, err
		}
		return selectFixtureScopes(svc, project, result)
	}
}

func selectFixtureScopes(svc *credservice.Manager, project string, result *hetznerpolicy.HetznerAuthResult) (*hetznerpolicy.HetznerAuthResult, error) {
	// Project only explicit fixture decisions. The manager also opens
	// placeholders for the normal HTTP transport, which are checked only
	// when the proxy knows a real method and path.
	snap, err := svc.StatusSnapshot(context.Background())
	if err != nil {
		return nil, err
	}
	var pairs []grants.Pair
	for _, session := range snap.Sessions {
		if session.ID != result.SessionID {
			continue
		}
		for _, g := range session.Grants {
			for _, p := range g.Pairs {
				if p.Target.Project == project && len(result.PairContexts[p]) != 0 {
					pairs = append(pairs, p)
					result.GrantID = g.ID
				}
			}
		}
	}
	if !hetznerpolicy.AuthorizeProject(svc.Config().Hetzner, project, pairs, result) {
		return nil, credservice.ErrInvalidToken
	}
	result.BeforeLookup = nil
	return result, nil
}

func (a *testAuthorizer) IsLocked() bool { return a.svc.IsLocked() }

func (a *testAuthorizer) AdviseSession(sessionID string, pair grants.Pair) credservice.PairAdvice {
	return a.svc.AdviseSession(sessionID, pair)
}

// These are typed inputs to the proxy's independent label, DNS and
// attachment checks. Only the test transport supplies selected pairs.
// Real bearer tests also exercise the HTTP method/path policy on every call.
type fixturePair struct {
	Permission, Target, Lifetime string
	Refresh                      *bool
}
type fixtureInput struct {
	Identity credservice.Identity
	Pairs    []fixturePair
}

// approveAccess uses a reviewed policy and the in-process authorizer to
// create a cancellable decision for each selected provider scope.
func approveAccess(svc *credservice.Manager, t testing.TB, in fixtureInput) (*credservice.AuthorizationResult, error) {
	t.Helper()
	var first *credservice.AuthorizationResult
	for _, p := range in.Pairs {
		pair, err := grants.ParsePair(p.Permission, p.Target, svc.Config().Catalog())
		if err != nil {
			return nil, err
		}
		if strings.HasSuffix(p.Permission, ":dangerous") && !pair.Target.HasLabel {
			// Keep the scope after the paired write has been revoked.
			write := strings.TrimSuffix(p.Permission, ":dangerous") + ":write"
			for _, w := range in.Pairs {
				if w.Permission != write {
					continue
				}
				other, err := grants.ParsePair(w.Permission, w.Target, svc.Config().Catalog())
				if err != nil {
					return nil, err
				}
				if other.Target.Project == pair.Target.Project {
					pair.Target = other.Target
					break
				}
			}
		}
		spec := "hcloud"
		if strings.HasPrefix(p.Permission, "hetzner:storage:") {
			spec = "storage"
		}
		rule := fmt.Sprintf(`allow() :- request(%q,%q).`, spec, pair.Target.Project)
		if strings.HasSuffix(p.Permission, ":read") {
			rule = fmt.Sprintf(`allow() :- request(%q,%q,"GET").`, spec, pair.Target.Project)
		}
		if p.Permission == "token:use" {
			rule = `allow() :- request("secret.use","other-api").`
		}
		policytest.Submit(t, svc, in.Identity, credservice.CreateIntentInput{Policy: rule, Lifetime: p.Lifetime, Refresh: p.Refresh})
		res, err := svc.Authorize(credservice.WithoutGrantActivity(t.Context()), in.Identity, pair)
		if err != nil {
			return nil, err
		}
		if first == nil {
			first = res
		}
	}
	return first, nil
}
