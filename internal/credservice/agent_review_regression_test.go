package credservice

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

const autoRequestBody = `{"policy":"allow() :- request(\"sign.commit\")."}`

type gatedBody struct {
	*strings.Reader
	entered chan struct{}
	resume  <-chan struct{}
}

func (b *gatedBody) Read(buf []byte) (int, error) {
	if b.entered != nil {
		close(b.entered)
		b.entered = nil
		<-b.resume
	}
	return b.Reader.Read(buf)
}

func startBodyRead(t *testing.T, m *Manager, peer *http.Request, body string, resume <-chan struct{}) <-chan *httptest.ResponseRecorder {
	t.Helper()
	entered := make(chan struct{})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+routeIntents,
		&gatedBody{Reader: strings.NewReader(body), entered: entered, resume: resume})
	req.TLS = peer.TLS
	out := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		m.AgentHandler().ServeHTTP(rec, req)
		out <- rec
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("request never reached body read")
	}
	return out
}

func TestAgentRevokeFencesAdmittedBodyRead(t *testing.T) {
	m := newConcManager(t, concConfig(t), WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
		t.Error("superseded submission reached repository lookup")
		return 123, nil
	}))
	peer, owner := enrollTestPeer(t, m)
	resume := make(chan struct{})
	out := startBodyRead(t, m, peer, autoRequestBody, resume)
	if err := m.RevokeIdentity(t.Context(), owner.ID(), concApprover, nil); err != nil {
		t.Fatalf("RevokeIdentity: %v", err)
	}
	close(resume)
	controlProblem(t, <-out, http.StatusConflict)
	caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if len(caps.LiveGrantTerms) != 0 {
		t.Fatalf("pre-revoke body installed a grant: %+v", caps.LiveGrantTerms)
	}
}

func TestAgentSubmissionLimitIncludesFencedBodies(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	peer, owner := enrollTestPeer(t, m)
	resume := make(chan struct{})
	var results []<-chan *httptest.ResponseRecorder
	for range maxSubmissionsPerIdentity {
		results = append(results, startBodyRead(t, m, peer, autoRequestBody, resume))
	}
	ctx := t.Context()
	p := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeIntents, autoRequestBody), http.StatusTooManyRequests)
	if p.Code != errcode.LimitReached {
		t.Fatalf("submission cap: %+v", p)
	}
	if err := m.RevokeIdentity(ctx, owner.ID(), concApprover, nil); err != nil {
		t.Fatalf("RevokeIdentity: %v", err)
	}
	controlProblem(t, control(m, ctx, peer, http.MethodPost, routeIntents, autoRequestBody), http.StatusTooManyRequests)
	close(resume)
	for _, result := range results {
		controlProblem(t, <-result, http.StatusConflict)
	}
	for range maxSubmissionsPerIdentity + 1 {
		controlProblem(t, control(m, ctx, peer, http.MethodPost, routeIntents, "{"), http.StatusBadRequest)
	}
	controlResult[CreateIntentResult](t, control(m, ctx, peer, http.MethodPost, routeIntents, autoRequestBody), http.StatusOK)
}

func TestAgentLongPollRejectsDeadIdentity(t *testing.T) {
	for _, mode := range []string{"leaf_expiry", "cutoff", "removal", "ca_rotation", "lock", "close"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m := newConcManager(t, concConfig(t), WithSweeperInterval(24*time.Hour))
				peer, owner := enrollTestPeer(t, m)
				if mode == "leaf_expiry" {
					time.Sleep(time.Until(owner.principal().NotAfter()) - 30*time.Second)
					owner = admitTestPeer(t, m, peer)
				}
				ctx := t.Context()
				req, err := m.CreateIntent(ctx, owner, CreateIntentInput{Policy: signPolicy})
				if err != nil {
					t.Fatal(err)
				}
				out := make(chan *httptest.ResponseRecorder, 1)
				go func() { out <- control(m, ctx, peer, http.MethodGet, routeRequests+"/"+req.RequestID+"?wait=60", "") }()
				synctest.Wait()
				want := http.StatusForbidden
				switch mode {
				case "leaf_expiry":
					time.Sleep(30 * time.Second)
					want = http.StatusUnauthorized
				case "lock":
					m.enrollment.Lock()
					want = http.StatusServiceUnavailable
				case "close":
					if err := m.Close(); err != nil {
						t.Fatal(err)
					}
					want = http.StatusServiceUnavailable
				default:
					next := *m.Config()
					switch mode {
					case "cutoff":
						next.Clients = maps.Clone(next.Clients)
						client := next.Clients[enrolled.Client]
						client.IdentitiesNotBefore = config.NewUTCTimestamp(owner.principal().EnrolledAt())
						next.Clients[enrolled.Client] = client
					case "removal":
						next.Clients = map[string]config.ClientConfig{
							"other": {TokenHash: config.HashClientToken("gwc_other_identity_12345")},
						}
					case "ca_rotation":
						issuer, err := agentpki.GenerateCA("replacement", time.Now().UTC(), 90*24*time.Hour)
						if err != nil {
							t.Fatal(err)
						}
						identity := *next.AgentIdentity
						identity.CACert, identity.CAKey = string(issuer.CertPEM), string(issuer.KeyPEM)
						next.AgentIdentity = &identity
					}
					if err := m.applyConfig(m.core, &next, nil); err != nil {
						t.Fatal(err)
					}
				}
				controlProblem(t, <-out, want)
			})
		})
	}
}
