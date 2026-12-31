package credservice

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/bearer"
	"github.com/zksecurity/baxter/internal/cloudflare"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/enroll"
	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/hcloudproxy/hetznerpolicy"
	"github.com/zksecurity/baxter/internal/secret"
	cffake "github.com/zksecurity/baxter/internal/testfixture/cloudflare"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// decideToken follows the two checks the proxy makes around the policy decision.
func decideToken(t *testing.T, m *Manager, ctx context.Context, token, origin string) *TokenAuthResult {
	t.Helper()
	probe, err := m.AuthorizeToken(ctx, token, origin, nil)
	if err != nil {
		t.Fatal(err)
	}
	if probe.Decide == nil {
		t.Fatal("bearer skipped the per-request check")
	}
	if _, err := probe.ConfirmUse(ctx); err == nil {
		t.Fatal("undecided token could be used")
	}
	selected, err := probe.Decide(ctx, "GET", "/")
	if err != nil {
		t.Fatal(err)
	}
	use, err := m.AuthorizeToken(ctx, token, origin, selected)
	if err != nil {
		t.Fatal(err)
	}
	return use
}

func TestPolicyDecisionAndBearerDeadlines(t *testing.T) {
	for _, idle := range []time.Duration{30 * time.Minute, 24 * time.Hour} {
		t.Run(idle.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const task = "Read the API root."
				const rule = `request("secret.use","openai","https://api.openai.com","GET","/").`
				cfg := intentTestConfig(t, "https://policy.example")
				cfg.PolicyAgent.Idle = new(config.Lifetime(idle))
				cfg.Lifetimes.DerivedTTL = new(config.Duration(time.Hour))
				testPolicy(cfg, "auto() :- "+rule)
				client := &http.Client{Transport: policyTestResponse(policyResponse(task, "allow() :- "+rule))}
				m := newTimingManager(t, cfg, WithDeciderHTTPClient(client))
				defer m.Close()
				peer, id := enrollTestPeer(t, m)
				askPolicy(t, m, id, CreateIntentInput{Text: task})
				ctx := forwardingContext(bearer.RequestContext(httptest.NewRequest(http.MethodGet, enrolled.Origin+"/", nil)), id)
				b := controlResult[bearerOutput](t, control(m, t.Context(), peer, http.MethodPost, routeBearers,
					`{"audience":"token/openai@https://api.openai.com"}`), http.StatusOK)
				use := decideToken(t, m, ctx, b.Token, "https://api.openai.com")
				end, err := use.ConfirmUse(ctx)
				if err != nil || !end.Equal(time.Now().Add(time.Hour)) || use.DecidedCtx == nil {
					t.Fatal("expected a one-hour bearer and a separate policy decision", err)
				}
				time.Sleep(min(idle, time.Hour))
				synctest.Wait()
				if (use.Ctx.Err() != nil) != (idle > time.Hour) || (use.DecidedCtx.Err() != nil) != (idle < time.Hour) {
					t.Fatal("the earlier deadline must cancel only its own context")
				}
				if _, err := use.ConfirmUse(ctx); err == nil {
					t.Fatal("access continued after a required authorization ended")
				}
			})
		})
	}
}

func TestTimingDerivedBearerFixedDeadline(t *testing.T) {
	for _, test := range []struct {
		name, lifetime string
		want           time.Duration
	}{
		{"configured TTL", "never", time.Hour},
		{"grant deadline", "15m", 15 * time.Minute},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := testConfig()
				testPolicy(cfg, `allow() :- request("secret.use","openai","https://api.openai.com","GET","/").`)
				if test.lifetime == "15m" {
					cfg.Lifetimes.Idle = new(config.Lifetime(test.want))
				}
				ttl := config.Duration(time.Hour)
				cfg.Lifetimes.DerivedTTL = &ttl
				m, err := newTestManager(t, cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer m.Close()
				peer, identity := enrollTestPeer(t, m)
				now := time.Now()
				r := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeBearers,
					bytes.NewBufferString(`{"audience":"token/openai@https://api.openai.com"}`))
				r.TLS, r.RemoteAddr = peer.TLS, "192.0.2.1:3456"
				w := httptest.NewRecorder()
				m.AgentHandler().ServeHTTP(w, r)
				if w.Code != http.StatusOK {
					t.Fatalf("issue status %d: %s", w.Code, w.Body)
				}
				var b bearerOutput
				if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || !b.ExpiresAt.Equal(now.Add(test.want)) {
					t.Fatalf("expiry has offset %v, want %v (%v)", b.ExpiresAt.Sub(now), test.want, err)
				}
				statusPath := routeBearers + "/" + b.ID
				statusRequest := func(addr, audience string) *httptest.ResponseRecorder {
					r := httptest.NewRequest(http.MethodGet, enrolled.Origin+statusPath+"?audience="+url.QueryEscape(audience), nil)
					r.TLS, r.RemoteAddr = peer.TLS, addr
					r.Header.Set("X-Forwarded-For", "192.0.2.1")
					w := httptest.NewRecorder()
					m.AgentHandler().ServeHTTP(w, r)
					return w
				}
				const audience = "token/openai@https://api.openai.com"
				status := controlResult[map[string]time.Time](t, statusRequest("[::ffff:192.0.2.1]:12345", audience), http.StatusOK)
				if len(status) != 1 || !status["expires_at"].Equal(b.ExpiresAt) {
					t.Fatal("bearer status did not return only its expiry")
				}
				controlProblem(t, statusRequest("192.0.2.2:12345", audience), http.StatusNotFound)
				controlProblem(t, statusRequest("192.0.2.1:12345", "token/openai@https://other.example"), http.StatusNotFound)
				// The token may only be used by the normalized transport peer.
				mapped := httptest.NewRequest(http.MethodGet, enrolled.Origin+"/", nil)
				mapped.RemoteAddr = "[::ffff:192.0.2.1]:12345"
				ctx := forwardingContext(bearer.RequestContext(mapped), identity)
				mapped.RemoteAddr = "[2001:db8::1]:12345"
				mapped.Header.Set("X-Forwarded-For", "192.0.2.1")
				if _, err := m.AuthorizeToken(forwardingContext(bearer.RequestContext(mapped), identity), b.Token, "https://api.openai.com", nil); !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("different peer admitted: %v", err)
				}
				time.Sleep(test.want - time.Nanosecond)
				use := decideToken(t, m, ctx, b.Token, "https://api.openai.com")
				end, err := use.ConfirmUse(ctx)
				if err != nil || !end.Equal(b.ExpiresAt) {
					t.Fatalf("use changed the expiry: offset %v, error %v", end.Sub(now), err)
				}
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				controlProblem(t, statusRequest("192.0.2.1:12345", audience), http.StatusNotFound)
				if use.Ctx.Err() == nil {
					t.Fatal("bearer expiry did not cancel its use")
				}
				if _, err := m.AuthorizeToken(ctx, b.Token, "https://api.openai.com", nil); !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("expired bearer admitted: %v", err)
				}
			})
		})
	}
}

func TestCloudflareBearerNearSlidingExpiry(t *testing.T) {
	fake := cffake.New(t, false)
	base := time.Now().Truncate(time.Second).Add(750 * time.Millisecond)
	var advance atomic.Int64
	clock := func() time.Time { return base.Add(time.Duration(advance.Load())) }
	cfg := testConfig()
	testPolicy(cfg, `allow() :- request("cloudflare","example.com","GET","/").`)
	cfg.Lifetimes.Idle = new(config.Lifetime(15 * time.Minute))
	cfg.Cloudflare = &cloudflare.Config{
		AccountID: cffake.AccountID, APIToken: secret.New(cffake.AdminToken), EgressIPs: []string{"127.0.0.1/32"},
		Scopes: map[string]cloudflare.Scope{"dns": {PermissionGroups: []string{cffake.DNSWriteID}}},
	}
	m, err := newTestManager(t, cfg, nil, WithClock(clock), WithCloudflareOptions(
		cloudflare.WithClock(clock), cloudflare.WithBaseURL(fake.BaseURL()), cloudflare.WithUpstreamCA(fake.CAPEM),
	))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	peer, identity := enrollTestPeer(t, m)
	view := func() GrantView {
		t.Helper()
		snapshot, err := m.StatusSnapshot(t.Context())
		if err != nil || len(snapshot.Sessions) != 1 || len(snapshot.Sessions[0].Grants) != 1 {
			t.Fatalf("grant snapshot: %v", err)
		}
		return snapshot.Sessions[0].Grants[0]
	}
	b := controlResult[bearerOutput](t, control(m, t.Context(), peer, http.MethodPost, routeBearers,
		`{"audience":"cloudflare/dns@example.com"}`), http.StatusOK)
	ctx := forwardingContext(bearer.RequestContext(httptest.NewRequest(http.MethodGet, enrolled.Origin+"/", nil)), identity)
	decideToken(t, m, ctx, b.Token, fake.Server.URL)
	before := view()
	if !before.Refreshable {
		t.Fatal("expected a sliding grant")
	}
	advance.Store(int64(before.ExpiresAt.Add(-250 * time.Millisecond).Sub(base)))
	controlResult[bearerStatus](t, control(m, t.Context(), peer, http.MethodGet,
		routeBearers+"/"+b.ID+"?audience=cloudflare%2Fdns%40example.com", ""), http.StatusOK)
	if got := view(); !got.ExpiresAt.Equal(before.ExpiresAt) {
		t.Fatal("checking bearer status refreshed its backing grant")
	}
	auth := decideToken(t, m, ctx, b.Token, fake.Server.URL)
	oldValue, _, err := auth.LoadSecret(ctx)
	if err != nil {
		t.Fatalf("live bearer could not prepare a Cloudflare credential during its final second: %v", err)
	}
	if _, err := auth.ConfirmUse(ctx); err != nil {
		t.Fatal(err)
	}
	if err := auth.RecordUse(ctx); err != nil {
		t.Fatal(err)
	}
	fresh := controlResult[bearerOutput](t, control(m, t.Context(), peer, http.MethodPost, routeBearers,
		`{"audience":"cloudflare/dns@example.com"}`), http.StatusOK)
	// Advance the clock before the scheduled expiry callback has a chance
	// to run. The new bearer cannot inherit a lease with no live users.
	advance.Store(int64(b.ExpiresAt.Sub(base)))
	next := decideToken(t, m, ctx, fresh.Token, fake.Server.URL)
	newValue, _, err := next.LoadSecret(ctx)
	if err != nil || oldValue == newValue || auth.Ctx.Err() == nil {
		t.Fatal("fresh bearer inherited an expired Cloudflare lease")
	}
}

func TestProjectBearerRechecksPoliciesIndependently(t *testing.T) {
	cfg := testConfig()
	cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{"fixture": {Token: secret.New("project-fixture")}}
	m, err := newTestManager(t, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	peer, id := enrollTestPeer(t, m)
	b := controlResult[bearerOutput](t, control(m, t.Context(), peer, http.MethodPost, routeBearers, `{"audience":"hetzner/fixture"}`), http.StatusOK)
	ctx := forwardingContext(bearer.RequestContext(httptest.NewRequest(http.MethodGet, enrolled.Origin+"/", nil)), id)
	check := func(permission, path string, want bool) {
		t.Helper()
		live, err := m.AuthorizeHetznerToken(ctx, b.Token, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		req := WithRequest(ctx, "GET", path)
		_, _, ok := live.ConfirmUse(req, []grants.Pair{concPair(t, permission, "fixture")})
		if ok != want {
			t.Fatalf("%s %s: allowed %v, want %v", permission, path, ok, want)
		}
		if ok {
			if _, ok := live.FinishUse(req, true); !ok {
				t.Fatal("request lost its backing decision")
			}
		}
	}
	check("hcloud:read", "/servers", false)
	cloud := approveRules(t, m, id, `allow() :- request("hcloud","fixture","GET","/servers").`)
	check("hcloud:read", "/servers", true)
	check("hcloud:read", "/networks", false)
	check("hetzner:storage:read", "/boxes", false)
	storage := approveRules(t, m, id, `allow() :- request("storage","fixture","GET","/boxes").`)
	check("hetzner:storage:read", "/boxes", true)
	if _, err := m.DeleteIntent(t.Context(), id, cloud); err != nil {
		t.Fatal(err)
	}
	check("hcloud:read", "/servers", false)
	check("hetzner:storage:read", "/boxes", true)
	if _, err := m.DeleteIntent(t.Context(), id, storage); err != nil {
		t.Fatal(err)
	}
	check("hetzner:storage:read", "/boxes", false)
}

func TestDerivedBearerReuse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var auditBuf bytes.Buffer
		log := auditlog.New(&auditBuf, 200)
		cfg := testConfig()
		cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
			"fixture": {Token: secret.New("project-fixture")},
			"other":   {Token: secret.New("project-other")},
		}
		ttl := config.Duration(time.Hour)
		cfg.Lifetimes.DerivedTTL = &ttl
		m, err := newTestManager(t, cfg, log)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		peer, identity := enrollTestPeer(t, m)

		postBearer := func(addr, body string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeBearers, bytes.NewBufferString(body))
			r.TLS, r.RemoteAddr = peer.TLS, addr
			w := httptest.NewRecorder()
			m.AgentHandler().ServeHTTP(w, r)
			return w
		}

		// Concurrent reuse requests under >maxBearers concurrency mint once and share the bearer.
		const workers = 96
		results := make([]bearerOutput, workers)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				results[idx] = controlResult[bearerOutput](t,
					postBearer("192.0.2.1:3456", `{"audience":"token/openai@https://api.openai.com","reuse":true}`),
					http.StatusOK)
			}(i)
		}
		close(start)
		wg.Wait()
		first := results[0]
		for i := 1; i < workers; i++ {
			if results[i].ID != first.ID || results[i].Token != first.Token || !results[i].ExpiresAt.Equal(first.ExpiresAt) {
				t.Fatalf("worker %d got different bearer %q != %q", i, results[i].ID, first.ID)
			}
		}
		logs := auditBuf.String()
		type bearerAuditEvent struct {
			Msg       string `json:"msg"`
			BearerID  string `json:"bearer_id"`
			ExpiresAt string `json:"expires_at"`
		}
		parseBearerEvents := func(raw string) []bearerAuditEvent {
			t.Helper()
			var events []bearerAuditEvent
			for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
				if line == "" {
					continue
				}
				var ev bearerAuditEvent
				if err := json.Unmarshal([]byte(line), &ev); err != nil {
					t.Fatalf("decode audit line %q: %v", line, err)
				}
				if ev.Msg == "bearer_issued" || ev.Msg == "bearer_reused" {
					events = append(events, ev)
				}
			}
			return events
		}
		wantFirstExp := first.ExpiresAt.UTC().Format(time.RFC3339Nano)
		var issuedCount, reusedCount int
		for _, ev := range parseBearerEvents(logs) {
			if ev.BearerID != first.ID || ev.ExpiresAt != wantFirstExp {
				t.Fatalf("unexpected audit event %+v, want bearer_id=%q expires_at=%q", ev, first.ID, wantFirstExp)
			}
			if ev.Msg == "bearer_issued" {
				issuedCount++
			} else {
				reusedCount++
			}
		}
		if issuedCount != 1 {
			t.Fatalf("bearer_issued count = %d, want 1", issuedCount)
		}
		if reusedCount != workers-1 {
			t.Fatalf("bearer_reused count = %d, want %d", reusedCount, workers-1)
		}
		if strings.Contains(logs, first.Token) {
			t.Fatal("raw bearer token appeared in audit log")
		}

		// Different peer IP does not reuse the first peer's bearer.
		otherPeer := controlResult[bearerOutput](t,
			postBearer("192.0.2.2:3456", `{"audience":"token/openai@https://api.openai.com","reuse":true}`),
			http.StatusOK)
		if otherPeer.ID == first.ID || otherPeer.Token == first.Token {
			t.Fatal("reuse returned a bearer bound to a different peer IP")
		}

		// Reuse works even when all 64 slots are occupied by other bearers.
		for range maxBearers - 2 {
			controlResult[bearerOutput](t,
				postBearer("192.0.2.1:3456", `{"audience":"hetzner/other"}`),
				http.StatusOK)
		}
		reusedAtCap := controlResult[bearerOutput](t,
			postBearer("192.0.2.1:3456", `{"audience":"token/openai@https://api.openai.com","reuse":true}`),
			http.StatusOK)
		if reusedAtCap.ID != first.ID {
			t.Fatal("reuse at 64-bearer cap did not return existing bearer")
		}
		// A new audience still hits the 64-bearer cap.
		controlProblem(t,
			postBearer("192.0.2.1:3456", `{"audience":"hetzner/fixture","reuse":true}`),
			http.StatusTooManyRequests)

		deleteBearer := func(id string) {
			t.Helper()
			w := control(m, t.Context(), peer, http.MethodDelete, routeBearers+"/"+id, "")
			if w.Code != http.StatusNoContent {
				t.Fatalf("delete bearer %s: status %d: %s", id, w.Code, w.Body.String())
			}
		}

		// Delete one other bearer so we can test Hetzner project reuse and expiry extension.
		deleteBearer(otherPeer.ID)
		h1 := controlResult[bearerOutput](t,
			postBearer("192.0.2.1:3456", `{"audience":"hetzner/fixture","reuse":true}`),
			http.StatusOK)
		// Adding a second Hetzner grant for the same project still reuses the project
		// bearer because Hetzner authorization checks live grants per operation.
		approveRules(t, m, identity, `allow() :- request("storage","fixture","GET","/boxes").`)
		h1Again := controlResult[bearerOutput](t,
			postBearer("192.0.2.1:3456", `{"audience":"hetzner/fixture","reuse":true}`),
			http.StatusOK)
		if h1Again.ID != h1.ID || h1Again.Token != h1.Token {
			t.Fatal("Hetzner project bearer was not reused after adding another project grant")
		}
		peerReq := httptest.NewRequest(http.MethodGet, enrolled.Origin+"/", nil)
		peerReq.RemoteAddr = "192.0.2.1:3456"
		peerCtx := forwardingContext(bearer.RequestContext(peerReq), identity)
		auth, err := m.AuthorizeHetznerToken(peerCtx, h1.Token, "fixture")
		if err != nil || len(auth.Pairs) == 0 {
			t.Fatalf("missing project metadata: %v", err)
		}
		if _, _, ok := auth.ConfirmUse(WithRequest(peerCtx, "GET", "/boxes"), []grants.Pair{concPair(t, "hetzner:storage:read", "fixture")}); !ok {
			t.Fatal("approved read denied after bearer reuse")
		}

		// Advancing 55m into a 1h TTL bearer reuses the same bearer, extends its
		// expiry to a full fresh TTL, and re-arms its expiry timer.
		time.Sleep(55 * time.Minute)
		extendedAt := time.Now()
		auditOffset := auditBuf.Len()
		hExt := controlResult[bearerOutput](t,
			postBearer("192.0.2.1:3456", `{"audience":"hetzner/fixture","reuse":true}`),
			http.StatusOK)
		if hExt.ID != h1.ID || hExt.Token != h1.Token {
			t.Fatal("bearer near expiry was not reused in place")
		}
		if !hExt.ExpiresAt.Equal(extendedAt.Add(time.Hour)) {
			t.Fatalf("extended expiry = %v, want %v", hExt.ExpiresAt, extendedAt.Add(time.Hour))
		}
		extEvents := parseBearerEvents(auditBuf.String()[auditOffset:])
		wantExtExp := hExt.ExpiresAt.UTC().Format(time.RFC3339Nano)
		if len(extEvents) != 1 || extEvents[0].Msg != "bearer_reused" || extEvents[0].BearerID != h1.ID || extEvents[0].ExpiresAt != wantExtExp {
			t.Fatalf("extended reuse audit events = %+v, want single bearer_reused with bearer_id=%q expires_at=%q", extEvents, h1.ID, wantExtExp)
		}
		// Past the original 1h expiry (5m later -> 1h05m total), the extended bearer stays live.
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if _, err := m.AuthorizeHetznerToken(peerCtx, h1.Token, "fixture"); err != nil {
			t.Fatalf("extended bearer expired at original deadline: %v", err)
		}
		// At the extended deadline (50m later), the re-armed timer retires it.
		time.Sleep(50 * time.Minute)
		synctest.Wait()
		if _, err := m.AuthorizeHetznerToken(peerCtx, h1.Token, "fixture"); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("extended bearer still accepted after extended deadline: %v", err)
		}
	})
}

func TestDerivedBearerReuseFollowsIdleExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		cfg.Lifetimes.Idle = new(config.Lifetime(30 * time.Minute))
		cfg.Lifetimes.DerivedTTL = new(config.Duration(time.Hour))
		testPolicy(cfg, `allow() :- request("secret.use","openai","https://api.openai.com","GET","/").`)
		m, err := newTestManager(t, cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		peer, identity := enrollTestPeer(t, m)
		postBearer := func(addr, body string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeBearers, bytes.NewBufferString(body))
			r.TLS, r.RemoteAddr = peer.TLS, addr
			w := httptest.NewRecorder()
			m.AgentHandler().ServeHTTP(w, r)
			return w
		}
		peerReq := httptest.NewRequest(http.MethodGet, enrolled.Origin+"/", nil)
		peerReq.RemoteAddr = "192.0.2.1:3456"
		peerCtx := forwardingContext(bearer.RequestContext(peerReq), identity)
		shortStart := time.Now()
		f1 := controlResult[bearerOutput](t,
			postBearer("192.0.2.1:3456", `{"audience":"token/openai@https://api.openai.com","reuse":true}`),
			http.StatusOK)
		if !f1.ExpiresAt.Equal(shortStart.Add(30 * time.Minute)) {
			t.Fatalf("initial capped expiry = %v, want %v", f1.ExpiresAt, shortStart.Add(30*time.Minute))
		}
		// Without grant refresh, reuse at 20m stays capped at the 30m grant deadline.
		time.Sleep(20 * time.Minute)
		f2 := controlResult[bearerOutput](t,
			postBearer("192.0.2.1:3456", `{"audience":"token/openai@https://api.openai.com","reuse":true}`),
			http.StatusOK)
		if f2.ID != f1.ID || !f2.ExpiresAt.Equal(shortStart.Add(30*time.Minute)) {
			t.Fatalf("reuse exceeded grant deadline: id=%q/%q exp=%v want=%v", f2.ID, f1.ID, f2.ExpiresAt, shortStart.Add(30*time.Minute))
		}
		// Recording a use refreshes the sliding 30m grant to +50m; reuse now extends to +50m.
		tokAuth := decideToken(t, m, peerCtx, f1.Token, "https://api.openai.com")
		if err := tokAuth.RecordUse(peerCtx); err != nil {
			t.Fatalf("RecordUse: %v", err)
		}
		refreshedDeadline := time.Now().Add(30 * time.Minute)
		f3 := controlResult[bearerOutput](t,
			postBearer("192.0.2.1:3456", `{"audience":"token/openai@https://api.openai.com","reuse":true}`),
			http.StatusOK)
		if f3.ID != f1.ID || !f3.ExpiresAt.Equal(refreshedDeadline) {
			t.Fatalf("reuse after sliding grant refresh: id=%q/%q exp=%v want=%v", f3.ID, f1.ID, f3.ExpiresAt, refreshedDeadline)
		}
		// Past the original 30m deadline (15m later -> 35m total), the extended bearer stays live.
		time.Sleep(15 * time.Minute)
		synctest.Wait()
		if _, err := m.AuthorizeToken(peerCtx, f1.Token, "https://api.openai.com", nil); err != nil {
			t.Fatalf("extended forwarding bearer expired early: %v", err)
		}
		// At the refreshed 50m deadline (15m later), the re-armed timer retires it.
		time.Sleep(15 * time.Minute)
		synctest.Wait()
		if _, err := m.AuthorizeToken(peerCtx, f1.Token, "https://api.openai.com", nil); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("extended forwarding bearer still accepted after deadline: %v", err)
		}
	})
}

func TestHetznerUseKeepsIssueTimeBearerCeiling(t *testing.T) {
	for _, lifetime := range []string{"never", "30m"} {
		t.Run(lifetime, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := testConfig()
				testPolicy(cfg, `allow() :- request("hcloud","fixture","GET","/servers").`)
				if lifetime == "30m" {
					cfg.Lifetimes.Idle = new(config.Lifetime(30 * time.Minute))
				}
				cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
					"fixture": {Token: secret.New("project-fixture")},
				}
				ttl := config.Duration(time.Hour)
				cfg.Lifetimes.DerivedTTL = &ttl
				m, err := newTestManager(t, cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer m.Close()
				peer, identity := enrollTestPeer(t, m)
				pair := concPair(t, "hcloud:read", "fixture")
				start := time.Now()
				b := controlResult[bearerOutput](t, control(m, t.Context(), peer, http.MethodPost, routeBearers,
					`{"audience":"hetzner/fixture"}`), http.StatusOK)
				ctx := forwardingContext(bearer.RequestContext(httptest.NewRequest(http.MethodGet, enrolled.Origin+"/", nil)), identity)
				ctx = WithRequest(ctx, "GET", "/servers")
				use := func(want time.Time) {
					t.Helper()
					live, err := m.AuthorizeHetznerToken(ctx, b.Token, "fixture")
					if err != nil {
						t.Fatal(err)
					}
					if _, _, ok := live.ConfirmUse(ctx, []grants.Pair{pair}); !ok {
						t.Fatal("could not confirm bearer use")
					}
					if end, ok := live.FinishUse(ctx, true); !ok || !end.Equal(want) {
						t.Fatalf("accepted use deadline = %v (live=%v), want %v", end, ok, want)
					}
				}
				if lifetime == "30m" {
					time.Sleep(25 * time.Minute)
					use(start.Add(55 * time.Minute))
					time.Sleep(25 * time.Minute)
					use(start.Add(time.Hour))
				} else {
					time.Sleep(55 * time.Minute)
					use(start.Add(time.Hour))
				}
				reused := controlResult[bearerOutput](t, control(m, t.Context(), peer, http.MethodPost, routeBearers,
					`{"audience":"hetzner/fixture","reuse":true}`), http.StatusOK)
				if reused.ID != b.ID || !reused.ExpiresAt.After(start.Add(time.Hour)) {
					t.Fatalf("explicit reuse did not slide the original bearer: %+v", reused.ExpiresAt)
				}
			})
		})
	}
}

func TestHetznerUseKeepsOlderIssuingCertificateCeiling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := enrolled.Config(t, testConfig(), time.Now())
		cfg.AgentIdentity.CertLifetime = config.Duration(48 * time.Hour)
		testPolicy(cfg, `allow() :- request("hcloud","fixture","GET","/servers").`)
		cfg.Lifetimes.Idle = new(config.Lifetime(30 * time.Minute))
		cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
			"fixture": {Token: secret.New("project-fixture")},
		}
		ttl := config.Duration(time.Hour)
		cfg.Lifetimes.DerivedTTL = &ttl
		m, err := NewUnlocked(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()

		peer, identity := enrollTestPeer(t, m)
		issuingEnd := identity.principal().NotAfter()
		time.Sleep(time.Until(issuingEnd.Add(-40 * time.Minute)))
		// A bearer issued before rotation retains its original expiry.
		pair := concPair(t, "hcloud:read", "fixture")
		b := controlResult[bearerOutput](t, control(m, t.Context(), peer, http.MethodPost, routeBearers,
			`{"audience":"hetzner/fixture"}`), http.StatusOK)
		renew := httptest.NewRequest(http.MethodPost, enrolled.Origin+enroll.RouteRenew, strings.NewReader(rotationBody(t)))
		renew.TLS = peer.TLS
		w := httptest.NewRecorder()
		m.AgentHandler().ServeHTTP(w, renew)
		response := controlResult[enrollproto.RenewResponse](t, w, http.StatusOK)
		if !response.Renewed {
			t.Fatal("Baxter did not renew the certificate")
		}
		leaf := enrolled.Certificate(t, response.Certificate)
		roots := x509.NewCertPool()
		roots.AddCert(enrolled.Certificate(t, response.IssuerCert))
		chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: time.Now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		if err != nil {
			t.Fatal(err)
		}
		renewedPeer := peer.Clone(t.Context())
		renewedTLS := *peer.TLS
		renewedTLS.PeerCertificates = []*x509.Certificate{leaf}
		renewedTLS.VerifiedChains = chains
		renewedPeer.TLS = &renewedTLS
		renewedIdentity := admitTestPeer(t, m, renewedPeer)
		time.Sleep(25 * time.Minute)
		ctx := forwardingContext(bearer.RequestContext(httptest.NewRequest(http.MethodGet, enrolled.Origin+"/", nil)), renewedIdentity)
		ctx = WithRequest(ctx, "GET", "/servers")
		live, err := m.AuthorizeHetznerToken(ctx, b.Token, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, ok := live.ConfirmUse(ctx, []grants.Pair{pair}); !ok {
			t.Fatal("could not confirm bearer use")
		}
		if end, ok := live.FinishUse(ctx, true); !ok || !end.Equal(issuingEnd) {
			t.Fatalf("use after certificate renewal ended at %v (live=%v), want original certificate expiry %v", end, ok, issuingEnd)
		}
	})
}
