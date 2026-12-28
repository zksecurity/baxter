package credservice

import (
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
)

func TestReviewDigestTracksPolicyAndEnrollmentExpiry(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*config.Config)
	}{
		{"client policy", func(cfg *config.Config) {
			cfg.Clients = maps.Clone(cfg.Clients)
			testPolicy(cfg, `approval() :- request("gh.read").`)
		}},
		{"enrollment expiry", func(cfg *config.Config) {
			identity := *cfg.AgentIdentity
			identity.MaxIdentityAge = config.Duration(5 * 24 * time.Hour)
			cfg.AgentIdentity = &identity
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newConcManager(t, concConfig(t))
			_, identity := enrollTestPeer(t, m)
			ctx := t.Context()
			req, err := m.CreateIntent(ctx, identity, CreateIntentInput{Policy: readPolicy})
			if err != nil {
				t.Fatal(err)
			}
			old, err := m.ReviewRequest(ctx, req.RequestID, concApprover, nil)
			if err != nil {
				t.Fatal(err)
			}
			next := *m.Config()
			tc.edit(&next)
			if err := m.applyConfig(m.core, &next, nil); err != nil {
				t.Fatal(err)
			}
			if tc.name == "client policy" {
				if _, err := m.ApproveRequest(viewApproveCtx(ctx, old), req.RequestID, concApprover, nil); !errors.Is(err, ErrRequestNotPending) {
					t.Fatalf("review survived client policy change: %v", err)
				}
				return
			}
			if _, err := m.ApproveRequest(viewApproveCtx(ctx, old), req.RequestID, concApprover, nil); !errors.Is(err, ErrApprovalTermsChanged) {
				t.Fatalf("old form remained valid after %s changed: %v", tc.name, err)
			}
			approveRequest(t, m, req.RequestID)
		})
	}
}

func TestApprovalBindsExactProposal(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	id := newTestIdentity(t, m)
	created := propose(t, m, id, readPolicy)
	view, err := m.ApprovePageView(t.Context(), created.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*pendingIntent){

		func(p *pendingIntent) { p.policy = signPolicy },
		func(p *pendingIntent) { p.spec.refresh = !p.spec.refresh },
		func(p *pendingIntent) { p.spec.accessDur += time.Minute },
		func(p *pendingIntent) { p.spec.maxDur += time.Minute },
	} {
		m.core.mu.Lock()
		proposal := m.core.pendingByID[created.RequestID].intent
		before := *proposal
		change(proposal)
		m.core.mu.Unlock()
		if _, err := m.ApproveRequest(viewApproveCtx(t.Context(), view), created.RequestID, concApprover, nil); !errors.Is(err, ErrApprovalTermsChanged) {
			t.Fatalf("changed proposal accepted: %v", err)
		}
		m.core.mu.Lock()
		*proposal = before
		m.core.mu.Unlock()
	}
	approveRequest(t, m, created.RequestID)
}
