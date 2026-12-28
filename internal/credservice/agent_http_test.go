package credservice

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/errcode"

	"github.com/zksecurity/baxter/internal/buildinfo"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/database"
	"github.com/zksecurity/baxter/internal/enroll"
	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/gwcompat"
	"github.com/zksecurity/baxter/internal/namestore"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
)

func control(m *Manager, ctx context.Context, peer *http.Request, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, method, enrolled.Origin+path, strings.NewReader(body))
	if peer != nil {
		r.TLS = peer.TLS
	} else {
		r.Header.Set("Authorization", "Bearer "+enrolled.Token)
	}
	out := httptest.NewRecorder()
	m.AgentHandler().ServeHTTP(out, r)
	return out
}

func controlResult[T any](t *testing.T, r *httptest.ResponseRecorder, status int) T {
	t.Helper()
	if r.Code != status || r.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("HTTP %d, want %d and no-store: %s", r.Code, status, r.Body)
	}
	var out T
	if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v: %s", err, r.Body)
	}
	return out
}

func controlProblem(t *testing.T, r *httptest.ResponseRecorder, status int) apiProblem {
	t.Helper()
	return controlResult[struct {
		Error apiProblem `json:"error"`
	}](t, r, status).Error
}

func TestAgentGWVersion(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	handler := m.AgentHandler()
	peer, _ := enrolled.Request(t, handler, enrolled.Origin, enrolled.Token)
	for _, tc := range []struct {
		ua       string
		rejected bool
	}{
		{"bx/v0.1.0", true},
		{"bx/v0.2.3", true},
		{"bx/" + gwcompat.Minimum, false},
		{"bx/1.0.0+build", false},
		{"gw/v0.1.0", true},
		{"gw/v0.2.3", true},
		{"gw/v0.2.4", true},
		{"gw/0.3.0-rc.1", true},
		{"gw/" + gwcompat.Minimum, false},
		{"gw/1.0.0+build", false},
		{"", false},
		{"other/v0.1.0", false},
		{"gw/(devel)", false},
		{"gw/v0.1", false},
	} {
		t.Run(tc.ua, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, enrolled.Origin+routeCapabilities, nil)
			req.TLS = peer.TLS
			req.Header.Set("User-Agent", tc.ua)
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, req)
			if tc.rejected {
				want := "Upgrade bx to " + gwcompat.Minimum + " or later.\n"
				if out.Code != http.StatusUpgradeRequired || out.Body.String() != want ||
					out.Header().Get("X-Min-Gw-Version") != gwcompat.Minimum ||
					out.Header().Get("X-Gateway-Error") != errcode.UpgradeRequired.String() ||
					!strings.HasPrefix(out.Header().Get("Content-Type"), "text/plain") {
					t.Fatalf("got HTTP %d %v %q, want 426 with X-Gateway-Error=%s and %q", out.Code, out.Header(), out.Body.String(), errcode.UpgradeRequired, want)
				}
				return
			}
			caps := controlResult[CapabilitiesResult](t, out, http.StatusOK)
			if caps.GatewayVersion != buildinfo.Version || caps.MinGWVersion != gwcompat.Minimum {
				t.Fatalf("unexpected capabilities versions: %q, %q", caps.GatewayVersion, caps.MinGWVersion)
			}
		})
	}
}

func TestAgentGWVersionPreservesDenials(t *testing.T) {
	cfg := concConfig(t)
	m := newConcManager(t, cfg)
	h := m.AgentHandler()
	peer, _ := enrolled.Request(t, h, enrolled.Origin, enrolled.Token)

	send := func(method, path, body, token string, authenticated bool, version string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, enrolled.Origin+path, strings.NewReader(body))
		req.Header.Set("User-Agent", version)
		if authenticated {
			req.TLS = peer.TLS
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		out := httptest.NewRecorder()
		h.ServeHTTP(out, req)
		return out
	}
	denial := func(method, path, body, token string, authenticated bool, want int) {
		t.Helper()
		baseline := send(method, path, body, token, authenticated, "")
		out := send(method, path, body, token, authenticated, "gw/v0.1.0")
		if out.Code != want || out.Code != baseline.Code || out.Body.String() != baseline.Body.String() ||
			out.Header().Get(gwcompat.MinimumHeader) != "" || strings.Contains(out.Body.String(), gwcompat.Minimum) {
			t.Fatalf("%s %s: got HTTP %d %v %q, want normal denial HTTP %d %q", method, path, out.Code, out.Header(), out.Body.String(), want, baseline.Body.String())
		}
	}

	denial(http.MethodGet, routeCapabilities, "", "", false, http.StatusUnauthorized)
	denial(http.MethodPost, enroll.RouteEnroll, "", "wrong", false, http.StatusUnauthorized)
	denial(http.MethodPost, enroll.RouteEnrollCheck, "", "wrong", false, http.StatusUnauthorized)
	denial(http.MethodPost, enroll.RouteRenew, "{}", "", false, http.StatusUnauthorized)
	denial(http.MethodPost, routeRawRedeem, `{"items":[{"secret":"absent","max_value_bytes":128}],"available_value_bytes":128}`, "", true, http.StatusForbidden)

	_, csr := enrolled.CSR(t)
	enrollment, err := json.Marshal(enrollproto.EnrollRequest{Origin: enrolled.Origin, CSR: csr})
	if err != nil {
		t.Fatal(err)
	}
	// Rejected enrollments must not consume the bootstrap rate budget or reserve a name.
	allocated := func() uint64 {
		t.Helper()
		raw, err := database.Namespace(cfg.AgentIdentity.NameStateDir, namestore.DefaultMaxSnapshotBytes)
		if err != nil {
			t.Fatal(err)
		}
		var snap namestore.Snapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			t.Fatal(err)
		}
		var n uint64
		for _, next := range snap.Slugs {
			n += uint64(next)
		}
		return n
	}
	before := allocated()
	for range cfg.AgentIdentity.EffectiveEnrollRateLimit() + 1 {
		out := send(http.MethodPost, enroll.RouteEnroll, string(enrollment), enrolled.Token, false, "gw/v0.2.3")
		if out.Code != http.StatusUpgradeRequired {
			t.Fatalf("authorized old enrollment: HTTP %d %q", out.Code, out.Body.String())
		}
	}
	if got := allocated(); got != before {
		t.Fatalf("rejected enrollments reserved %d names", got-before)
	}
	okEnroll := send(http.MethodPost, enroll.RouteEnroll, string(enrollment), enrolled.Token, false, "gw/"+gwcompat.Minimum)
	if okEnroll.Code != http.StatusOK {
		t.Fatalf("current enrollment after old rejection: HTTP %d %q", okEnroll.Code, okEnroll.Body.String())
	}
	var enrolledResp enrollproto.EnrollResponse
	if err := json.Unmarshal(okEnroll.Body.Bytes(), &enrolledResp); err != nil || enrolledResp.Name == "" {
		t.Fatalf("current enrollment name = (%q, %v), want a name", enrolledResp.Name, err)
	}
	if got := allocated(); got != before+1 {
		t.Fatalf("names allocated after one accepted enrollment = %d, want %d", got, before+1)
	}
	out := send(http.MethodPost, enroll.RouteRenew, "{}", "", true, "gw/v0.1.0")
	if out.Code != http.StatusUpgradeRequired {
		t.Fatalf("authorized old renewal: HTTP %d %q", out.Code, out.Body.String())
	}

	next := *cfg
	next.Clients = map[string]config.ClientConfig{}
	if err := m.applyConfig(m.core, &next, nil); err != nil {
		t.Fatal(err)
	}
	denial(http.MethodGet, routeCapabilities, "", "", true, http.StatusForbidden)
	denial(http.MethodPost, enroll.RouteRenew, "{}", "", true, http.StatusForbidden)
}

func TestAgentCapabilitiesAndDocs(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	peer, enrollment := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token)
	ctx := t.Context()
	for _, path := range []string{routeCapabilities, routeRequests, routeDocs + "overview", routeRequests + "/aaaaaaaa"} {
		rec := control(m, ctx, nil, http.MethodGet, path, "")
		p := controlProblem(t, rec, http.StatusUnauthorized)
		if p.Code != errcode.Unauthorized || rec.Header().Get(enrollproto.EnrollmentExpiresHeader) != "" {
			t.Fatalf("bootstrap-only %s: %+v header=%q", path, p, rec.Header().Get(enrollproto.EnrollmentExpiresHeader))
		}
	}
	capsRec := control(m, ctx, peer, http.MethodGet, routeCapabilities, "")
	if got := capsRec.Header().Get(enrollproto.EnrollmentExpiresHeader); got != enrollment.EnrollmentExpiresAt {
		t.Fatalf("capabilities %s = %q, want %q", enrollproto.EnrollmentExpiresHeader, got, enrollment.EnrollmentExpiresAt)
	}
	caps := controlResult[CapabilitiesResult](t, capsRec, http.StatusOK)
	if caps.PrincipalID != enrollment.PrincipalID || caps.Client != enrollment.Client || caps.Name != enrollment.Name ||
		caps.EnrollmentExpiresAt.Format(time.RFC3339Nano) != enrollment.EnrollmentExpiresAt ||
		!caps.NotAfter.Equal(peer.TLS.PeerCertificates[0].NotAfter) || !caps.NotBefore.Equal(peer.TLS.PeerCertificates[0].NotBefore) ||
		caps.BranchPrefix != "agent/"+enrollment.Name+"/" {
		t.Fatalf("capabilities identity: %+v, enrollment: %+v", caps, enrollment)
	}
	if caps.CommitIdentity == nil || caps.CommitIdentity.Name != "Example Owner" || caps.CommitIdentity.Email != "owner@example.com" ||
		caps.SigningPublicKey == "" || len(caps.LiveGrantTerms) != 0 {
		t.Fatalf("capabilities signing and grant terms: %+v", caps)
	}
	for _, topic := range []string{"overview", "enrollment", "requests", "github", "aws", "raw"} {
		doc := control(m, ctx, peer, http.MethodGet, routeDocs+topic, "")
		if doc.Code != http.StatusOK || doc.Header().Get("Cache-Control") != "no-store" ||
			doc.Header().Get(enrollproto.EnrollmentExpiresHeader) != enrollment.EnrollmentExpiresAt ||
			doc.Header().Get("Content-Type") != "text/markdown; charset=utf-8" || !bytes.HasPrefix(doc.Body.Bytes(), []byte("# ")) {
			t.Fatalf("docs %s: %d %v %s", topic, doc.Code, doc.Header(), doc.Body)
		}
	}
	reqRec := control(m, ctx, peer, http.MethodPost, routeIntents, autoRequestBody)
	sub := controlResult[CreateIntentResult](t, reqRec, http.StatusOK)
	if got := reqRec.Header().Get(enrollproto.EnrollmentExpiresHeader); got != enrollment.EnrollmentExpiresAt {
		t.Fatalf("requests POST %s = %q, want %q", enrollproto.EnrollmentExpiresHeader, got, enrollment.EnrollmentExpiresAt)
	}
	stRec := control(m, ctx, peer, http.MethodGet, routeRequests+"/"+sub.RequestID, "")
	if stRec.Code != http.StatusOK || stRec.Header().Get(enrollproto.EnrollmentExpiresHeader) != enrollment.EnrollmentExpiresAt {
		t.Fatalf("request status %s: code=%d got=%q want=%q", enrollproto.EnrollmentExpiresHeader, stRec.Code, stRec.Header().Get(enrollproto.EnrollmentExpiresHeader), enrollment.EnrollmentExpiresAt)
	}
	relRec := control(m, ctx, peer, http.MethodPost, routeRelease, `{"all":true}`)
	if relRec.Code != http.StatusOK || relRec.Header().Get(enrollproto.EnrollmentExpiresHeader) != enrollment.EnrollmentExpiresAt {
		t.Fatalf("release %s: code=%d got=%q want=%q", enrollproto.EnrollmentExpiresHeader, relRec.Code, relRec.Header().Get(enrollproto.EnrollmentExpiresHeader), enrollment.EnrollmentExpiresAt)
	}
	rawDoc := control(m, ctx, peer, http.MethodGet, routeDocs+"raw", "").Body.String()
	if strings.Contains(rawDoc, "```yaml") || strings.Contains(rawDoc, "credential-groups:") ||
		!strings.Contains(rawDoc, "/gw/v1/capabilities") || !strings.Contains(rawDoc, "/gw/v1/raw/redeem") {
		t.Fatal("raw topic did not describe the agent-side flow")
	}
	controlProblem(t, control(m, ctx, peer, http.MethodGet, routeDocs+"../enroll", ""), http.StatusNotFound)
}

func TestAgentRequestStatusOwnerCursorPollAndCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		peer, owner := enrollTestPeer(t, m)
		other, _ := enrollTestPeer(t, m)
		ctx := t.Context()
		makePending := func(target string) *CreateIntentResult {
			t.Helper()
			res, err := m.CreateIntent(ctx, owner, CreateIntentInput{Policy: fmt.Sprintf(`allow() :- request("gh.read",%q).`, target) + "\n" + signPolicy})
			if err != nil || res.Status != RequestPending {
				t.Fatalf("seed request: %+v, %v", res, err)
			}
			return res
		}
		earlier := makePending("example/earlier")
		if err := m.DeclineRequest(requestNonceCtx(ctx, m, earlier.RequestID), earlier.RequestID, concApprover, nil); err != nil {
			t.Fatalf("decline earlier request: %v", err)
		}
		time.Sleep(time.Millisecond)
		first := makePending("example/first")
		controlProblem(t, control(m, ctx, other, http.MethodGet, routeRequests+"/"+first.RequestID, ""), http.StatusNotFound)
		otherPage := controlResult[requestPage](t, control(m, ctx, other, http.MethodGet, routeRequests, ""), http.StatusOK)
		if len(otherPage.Requests) != 0 {
			t.Fatalf("another identity's requests listed: %+v", otherPage)
		}
		page := func(cursor string) requestPage {
			return controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests+"?limit=1"+cursor, ""), http.StatusOK)
		}
		p1 := page("")
		p2 := page("&cursor=" + p1.NextCursor)
		if len(p1.Requests) != 1 || len(p2.Requests) != 1 || p1.NextCursor == "" || p2.NextCursor != "" ||
			p1.Requests[0].RequestID != first.RequestID || p2.Requests[0].RequestID != earlier.RequestID ||
			p1.Requests[0].ApprovalURL != m.Config().StatusPage.EffectiveBaseURL()+"/approve/"+p1.Requests[0].RequestID {
			t.Fatalf("pagination not stable across pending and terminal requests: %+v, %+v", p1, p2)
		}
		get := func(id string) *httptest.ResponseRecorder {
			return control(m, ctx, peer, http.MethodGet, routeRequests+"/"+id+"?wait=60", "")
		}
		waiters := make(chan *httptest.ResponseRecorder, 2)
		for range 2 {
			go func() { waiters <- get(first.RequestID) }()
		}
		synctest.Wait()
		controlProblem(t, get(first.RequestID), http.StatusTooManyRequests)

		r := controlResult[clearPendingResult](t, control(m, ctx, peer, http.MethodDelete, routeRequests, ""), http.StatusOK)
		if len(r.CanceledRequestIDs) != 1 || r.CanceledRequestIDs[0] != first.RequestID {
			t.Fatalf("clear pending did not cancel pending batch: %+v", r)
		}
		for range 2 {
			v := controlResult[requestView](t, <-waiters, http.StatusOK)
			if v.Status != RequestCanceled || v.IntentID != first.IntentID || v.TerminalAt == nil ||
				v.TerminalReason != "cleared_by_identity" || v.ApprovalURL != "" {
				t.Fatalf("poll did not return the full terminal batch: %+v", v)
			}
		}
		view, err := m.ApprovePageView(ctx, first.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.ApproveRequest(viewApproveCtx(ctx, view), first.RequestID, concApprover, nil); !errors.Is(err, ErrRequestNotPending) {
			t.Fatalf("canceled request remained approvable: %v", err)
		}

		second := makePending("example/second")
		go func() { waiters <- get(second.RequestID) }()
		synctest.Wait()
		next := *m.Config()
		next.Lifetimes.Idle = new(config.Lifetime(time.Hour))
		if err := m.applyConfig(m.core, &next, nil); err != nil {
			t.Fatal(err)
		}
		controlProblem(t, <-waiters, http.StatusConflict)
		time.Sleep(defaultTerminalRequestGrace)
		controlProblem(t, get(first.RequestID), http.StatusNotFound)
	})
}

func TestAgentStateRouteRemovedAndLockedStartupRequiresBootstrapCACert(t *testing.T) {
	fx := newLockedTestFixture(t)
	mgr, err := NewManager(fx.encYAML, fx.loadOptions(true), auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	// Locked startup loads the cleartext client CA into the listener pool.
	emptyPool := x509.NewCertPool()
	if mgr.AgentTLSOptions().ClientCAs().Equal(emptyPool) {
		t.Fatal("locked manager exposed an empty client CA pool")
	}

	h := mgr.AgentHandler()
	send := func(method, target string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, enrolled.Origin+target, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// /gw/v1/state was removed and returns 404 both locked and unlocked.
	if problem := controlProblem(t, send(http.MethodGet, "/gw/v1/state"), http.StatusNotFound); problem.Code != errcode.NotFound {
		t.Fatalf("GET locked /gw/v1/state: code=%q, want not_found", problem.Code)
	}

	if err := mgr.Unlock(t.Context(), config.UnlockInput{Passphrase: secret.New(fx.passphrase)}); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if problem := controlProblem(t, send(http.MethodGet, "/gw/v1/state"), http.StatusNotFound); problem.Code != errcode.NotFound {
		t.Fatalf("GET unlocked /gw/v1/state: code=%q, want not_found", problem.Code)
	}

	// Locked startup MUST fail clearly when agent-identity.ca-cert is still encrypted.
	noComment := bytes.ReplaceAll(fx.plainYAML, []byte("  # baxter-bootstrap\n"), nil)
	encryptedCACertYAML := fx.encryptYAML(t, noComment)
	if _, err := NewManager(encryptedCACertYAML, fx.loadOptions(true), auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve)); !errors.Is(err, config.ErrBootstrapCACertEncrypted) {
		t.Fatalf("NewManager with encrypted ca_cert = %v, want ErrBootstrapCACertEncrypted", err)
	}
}
