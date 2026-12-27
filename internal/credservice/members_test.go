package credservice

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"crypto/mldsa"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/enroll"
	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/gwcompat"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

type testMember struct {
	req  *http.Request
	name string
	key  *mldsa.PrivateKey
}

func mintTestMember(t *testing.T, m *Manager, parent *http.Request, lease time.Duration) *testMember {
	t.Helper()
	time.Sleep(time.Nanosecond)
	out := memberCall(m, parent, http.MethodPost, enroll.RouteMint, fmt.Sprintf(`{"lease_seconds":%d}`, int(lease.Seconds())))
	var minted enrollproto.MintResponse
	if err := json.Unmarshal(out.Body.Bytes(), &minted); err != nil || out.Code != http.StatusOK {
		t.Fatalf("mint: %d %s", out.Code, out.Body)
	}
	req, res, cert := enrolled.ClientCertificate(t, m.AgentHandler(), enrolled.Origin, minted.Ticket)
	return &testMember{req: req, name: res.Name, key: cert.PrivateKey.(*mldsa.PrivateKey)}
}

func memberCall(m *Manager, peer *http.Request, method, route, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, enrolled.Origin+route, strings.NewReader(body))
	r.TLS = peer.TLS
	r.Header.Set("Content-Type", "application/json")
	out := httptest.NewRecorder()
	m.AgentHandler().ServeHTTP(out, r)
	return out
}

// renew gets a new certificate for the same key and uses it once.
func (s *testMember) renew(t *testing.T, m *Manager) {
	t.Helper()
	csr, err := agentpki.CreateCSR(s.key)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(enrollproto.RenewRequest{CSR: string(csr)})
	out := memberCall(m, s.req, http.MethodPost, enroll.RouteRenew, string(body))
	var res enrollproto.RenewResponse
	if err := json.Unmarshal(out.Body.Bytes(), &res); err != nil || !res.Renewed {
		t.Fatalf("renew: %d %s", out.Code, out.Body)
	}
	leaf := enrolled.Certificate(t, res.Certificate)
	next := s.req.Clone(t.Context())
	next.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, s.req.TLS.VerifiedChains[0][1]}}}
	s.req = next
	admitTestPeer(t, m, s.req)
}

func memberConfig(t *testing.T) *config.Config {
	cfg := concConfig(t)
	cfg.Access[config.BuiltinPermRevoke] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}
	return cfg
}

func TestRemovingASubIdentityEndsOnlyItsWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, memberConfig(t))
		parent, _ := enrollTestPeer(t, m)
		box := mintTestMember(t, m, parent, 0)
		inner := mintTestMember(t, m, box.req, 0)
		other := mintTestMember(t, m, parent, 0)

		streams := map[string]*SSHSession{}
		forwards := map[string]*http.Request{}
		for name, r := range map[string]*http.Request{"parent": parent, "box": box.req, "inner": inner.req, "other": other.req} {
			s, err := m.OpenSSH(t.Context(), r.TLS, gwcompat.Minimum)
			if err != nil {
				t.Fatal(name, err)
			}
			defer s.Close()
			streams[name] = s
			fwd, ok := m.AdmitForwarding(httptest.NewRecorder(), r.WithContext(gwcompat.MarkVersion(t.Context(), "bx/"+gwcompat.Minimum)))
			if !ok {
				t.Fatal(name, "was not admitted")
			}
			forwards[name] = fwd
		}
		if streams["box"].SessionID != streams["parent"].SessionID {
			t.Fatal("the box has a session of its own")
		}
		if err := m.ManageOperator(t.Context(), concApprover, nil, "delete", box.name, ""); err != nil {
			t.Fatal(err)
		}
		// Right when the removal returns, without waiting for anything.
		for name, ended := range map[string]bool{"parent": false, "other": false, "box": true, "inner": true} {
			if got := forwards[name].Context().Err() != nil; got != ended {
				t.Errorf("request of %s ended: %v, want %v", name, got, ended)
			}
			if got := streams[name].Context.Err() != nil; got != ended {
				t.Errorf("stream of %s ended: %v, want %v", name, got, ended)
			}
		}
		if _, err := m.Admit(box.req); err == nil {
			t.Error("a removed box is admitted")
		}
	})
}

func TestWorkGoesOnWhileALeaseIsRenewed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, memberConfig(t))
		parent, _ := enrollTestPeer(t, m)
		box := mintTestMember(t, m, parent, 5*time.Minute)
		stream, err := m.OpenSSH(t.Context(), box.req.TLS, gwcompat.Minimum)
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		own, err := m.OpenSSH(t.Context(), parent.TLS, gwcompat.Minimum)
		if err != nil {
			t.Fatal(err)
		}
		defer own.Close()
		for range 10 {
			time.Sleep(2 * time.Minute)
			box.renew(t, m)
		}
		synctest.Wait()
		if stream.Context.Err() != nil {
			t.Fatal("a stream ended although the lease was renewed")
		}
		// Now the machine is gone.
		time.Sleep(4 * time.Minute)
		synctest.Wait()
		if stream.Context.Err() != nil {
			t.Fatal("a stream ended before the lease did")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if stream.Context.Err() == nil {
			t.Error("a stream goes on after the lease ended")
		}
		if own.Context.Err() != nil {
			t.Error("the end of the lease ended a stream of the parent")
		}
		if _, err := m.Admit(box.req); err == nil {
			t.Error("an ended lease is admitted")
		}
	})
}

func TestBearersBelongToTheIdentityThatAskedForThem(t *testing.T) {
	m := newConcManager(t, memberConfig(t))
	parent, id := enrollTestPeer(t, m)
	box := mintTestMember(t, m, parent, 0)
	asked := memberCall(m, box.req, http.MethodPost, routeRequests, `{"pairs":[{"permission":"token:use","target":"`+concSecret+`@`+concSecretDest+`"}]}`)
	var held submission
	if err := json.Unmarshal(asked.Body.Bytes(), &held); err != nil || held.RequestID == "" {
		t.Fatalf("request: %d %s", asked.Code, asked.Body)
	}
	if held.Status == RequestPending {
		approveRequest(t, m, held.RequestID)
	}
	body := `{"audience":"token/` + concSecret + `@` + concSecretDest + `","reuse":true}`
	issue := func(r *http.Request) (id string) {
		t.Helper()
		out := memberCall(m, r, http.MethodPost, routeBearers, body)
		var b bearerOutput
		if err := json.Unmarshal(bytes.TrimSpace(out.Body.Bytes()), &b); err != nil || b.ID == "" {
			t.Fatalf("no bearer: %d %s", out.Code, out.Body)
		}
		return b.ID
	}
	first, second := issue(parent), issue(box.req)
	if first == second {
		t.Error("a box reuses the bearer of its parent")
	}
	c := id.core
	count := func() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.bearers) }
	if err := m.ManageOperator(t.Context(), concApprover, nil, "delete", box.name, ""); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 1 {
		t.Errorf("%d bearers after the removal, want that of the parent", n)
	}
}

// The certificate that a session was last used with can be that of a box. The
// approvals of the agent must survive its removal and a restart.
func TestApprovalsSurviveTheRemovalOfASubIdentity(t *testing.T) {
	for _, removed := range []bool{true, false} {
		now, advance := reviewTestClock()
		cfg := enrolled.Config(t, memberConfig(t), now())
		open := func() *Manager {
			m, err := NewUnlocked(cfg, nil, WithClock(now), WithGitHubRepoResolver(githubrepo.Resolve))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = m.Close() })
			return m
		}
		m := open()
		parent, _ := enrollTestPeer(t, m)
		advance(time.Second)
		box := mintTestMember(t, m, parent, 0)
		// The box starts the session, and its certificate lasts longer.
		asked := memberCall(m, box.req, http.MethodPost, routeRequests, `{"pairs":[{"permission":"token:use","target":"`+concSecret+`@`+concSecretDest+`"}],"defaults":{"lifetime":"2h"}}`)
		var held submission
		if err := json.Unmarshal(asked.Body.Bytes(), &held); err != nil || held.RequestID == "" {
			t.Fatalf("request: %d %s", asked.Code, asked.Body)
		}
		approveRequest(t, m, held.RequestID)
		admitTestPeer(t, m, parent)
		if removed {
			if err := m.ManageOperator(t.Context(), concApprover, nil, "delete", box.name, ""); err != nil {
				t.Fatal(err)
			}
		}
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		m = open()
		peers := map[string]*http.Request{"parent": parent}
		if !removed {
			peers["box"] = box.req
		}
		for name, req := range peers {
			if _, err := authorizeTool(t, m, admitTestPeer(t, m, req), "token:use", concSecret+"@"+concSecretDest); err != nil {
				t.Errorf("removed=%v: %s lost the approval: %v", removed, name, err)
			}
		}
	}
}

// The owner can also remove a box whose agent has no session.
func TestStatusShowsSubIdentitiesWithoutASession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, memberConfig(t))
		parent, id := enrollTestPeer(t, m)
		box := mintTestMember(t, m, parent, time.Minute)
		admitTestPeer(t, m, box.req)
		tree := func() map[string]string {
			t.Helper()
			snap, err := m.StatusSnapshot(t.Context())
			if err != nil || len(snap.Sessions) != 0 {
				t.Fatalf("%d sessions, %v", len(snap.Sessions), err)
			}
			out := map[string]string{}
			for _, v := range snap.IdleParents {
				out[v.Identity.Name] = v.Parent
			}
			return out
		}
		top := id.principal().Name()
		if got := tree(); len(got) != 2 || got[box.name] != top {
			t.Errorf("tree: %v", got)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if got := tree(); len(got) != 0 {
			t.Errorf("tree after the lease: %v", got)
		}
	})
}
