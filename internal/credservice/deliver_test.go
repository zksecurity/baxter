package credservice

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// endingWriter ends the access when the answer starts.
type endingWriter struct {
	*httptest.ResponseRecorder
	end func()
}

func (w *endingWriter) WriteHeader(status int) {
	w.end()
	w.ResponseRecorder.WriteHeader(status)
}

// A value does not reach the agent once its secret is deleted or its grant revoked, also when
// Baxter had already read it.
func TestRawDeliveryEndsWithAccess(t *testing.T) {
	m, err := newTestManager(t, storedConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	p, id := enrollTestPeer(t, m)
	ref, _ := storeSecret(t, m, p, "stored-canary", "for a test")
	grant := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":5}`, http.StatusOK)
	last := func() submission {
		return rawRequest(t, m, p, `{"permission":"token:raw","target":"backup","max_redemptions":1}`, http.StatusOK)
	}
	session := func() string {
		snap, err := m.StatusSnapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return snap.Sessions[0].ID
	}()
	last()
	for _, tc := range []struct {
		name, item, value string
		end               func() error
		delivered         bool
	}{
		{"nothing ends", `{"secret":"deploy","max_value_bytes":32}`, rawTestValue, func() error { return nil }, true},
		// Spending the last use ends the grant too, and is no reason to keep the value back.
		{"the last use", `{"secret":"backup","max_value_bytes":32}`, "backup-canary", func() error { return nil }, true},
		{"the secret is deleted", `{"stored":"` + ref + `","max_value_bytes":32}`, "stored-canary", func() error {
			_, err := m.DeleteStoredSecrets(t.Context(), id.ID(), "", "approver-1", nil)
			return err
		}, false},
		{"the grant is revoked", `{"secret":"deploy","max_value_bytes":32}`, rawTestValue, func() error {
			return m.RevokeGrant(t.Context(), session, grant.Pairs[0].GrantID, "approver-1", nil)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeRawRedeem, strings.NewReader(`{"items":[`+tc.item+`],"available_value_bytes":32}`))
			r.TLS = p.TLS
			w := &endingWriter{httptest.NewRecorder(), func() {
				if err := tc.end(); err != nil {
					t.Error(err)
				}
			}}
			m.AgentHandler().ServeHTTP(w, r)
			if w.Code != http.StatusOK || strings.Contains(w.Body.String(), tc.value) != tc.delivered {
				t.Errorf("HTTP %d, delivered %v, want %v: %s", w.Code, !tc.delivered, tc.delivered, w.Body)
			}
		})
	}
}

// The same for the result of an operation on a provider.
func TestOperationDeliveryEndsWithGrant(t *testing.T) {
	cfg := concConfig(t)
	cfg.CredentialGroups["reads"] = []string{"github:contents:read acme/*"}
	cfg.Access["reads"] = &config.AccessEntry{None: true}
	m := newConcManager(t, cfg)
	peer, id := enrollTestPeer(t, m)
	res, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: id, Lifetime: "1h", Pairs: []PairInput{{Permission: "github:contents:read", Target: "acme/widgets"}}})
	if err != nil {
		t.Fatal(err)
	}
	pair := concPair(t, "github:contents:read", "acme/widgets")
	op := JSONAgentOperation(1<<10, 1<<20, func(ctx context.Context, identity Identity, _ struct{}) (string, error) {
		auth, err := m.Authorize(ctx, identity, pair)
		if err != nil {
			return "", err
		}
		return strings.Repeat("private", 10000), CheckAgentOperation(ctx, auth)
	}, func(struct{}, error) AgentProblem { return AgentProblem{} })
	r := httptest.NewRequest(http.MethodPost, enrolled.Origin+"/op", strings.NewReader(`{}`))
	r.TLS = peer.TLS
	w := &endingWriter{httptest.NewRecorder(), func() {
		if err := m.RevokeGrant(t.Context(), res.SessionID, res.GrantID, concApprover, nil); err != nil {
			t.Error(err)
		}
	}}
	done := make(chan struct{})
	go func() { defer close(done); op(w, r, id) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the delivery hangs")
	}
	if w.Body.Len() != 0 {
		t.Errorf("%d bytes after the revoke", w.Body.Len())
	}
}
