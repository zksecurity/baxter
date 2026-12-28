package credservice

import (
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zksecurity/baxter/internal/grants/grantval"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

const rawTestValue = "private-raw-canary"

func rawConfig() *config.Config {
	cfg := testConfig()
	cfg.Secrets["deploy"] = secretpolicy.SecretConfig{Raw: true, Value: secret.New(rawTestValue)}
	cfg.Secrets["backup"] = secretpolicy.SecretConfig{Raw: true, Value: secret.New("backup-canary")}
	return cfg
}

const deployPolicy = `allow() :- request("secret.raw","deploy").`

func allowRaw(t *testing.T, m *Manager, p *http.Request, name string) RequestPairResult {
	t.Helper()
	id := admitTestPeer(t, m, p)
	approveRules(t, m, id, fmt.Sprintf(`allow() :- request("secret.raw",%q).`, name))
	item := fmt.Sprintf(`{"secret":%q,"max_value_bytes":65536}`, name)
	redeemItems(t, m, p, item, false, 65536, http.StatusOK)
	caps, err := m.Capabilities(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range caps.LiveGrantTerms {
		if g.Permission == "token:raw" && g.Target == name {
			return g
		}
	}
	t.Fatalf("no live policy decision for %s", name)
	return RequestPairResult{}
}

func redeemItems(t *testing.T, m *Manager, p *http.Request, items string, allowMissing bool, available, status int) []rawRedeemResult {
	t.Helper()
	body := fmt.Sprintf(`{"items":[%s],"allow_missing":%t,"available_value_bytes":%d}`, items, allowMissing, available)
	r := control(m, t.Context(), p, http.MethodPost, routeRawRedeem, body)
	if status != http.StatusOK {
		if strings.Contains(r.Body.String(), rawTestValue) {
			t.Fatal("error disclosed the raw value")
		}
		controlProblem(t, r, status)
		return nil
	}
	if !r.Flushed || r.Header().Get("Content-Length") != strconv.Itoa(r.Body.Len()) {
		t.Fatal("redemption did not flush a complete length-delimited response")
	}
	return controlResult[struct {
		Results []rawRedeemResult `json:"results"`
	}](t, r, status).Results
}

func TestRawRedemptionAtomicBatchAndAliases(t *testing.T) {
	m := newConcManager(t, rawConfig())
	p, _ := enrollTestPeer(t, m)
	other, _ := enrollTestPeer(t, m)
	g := allowRaw(t, m, p, "deploy")
	unpinned := `{"secret":"deploy","max_value_bytes":1024}`
	pinned := fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":1024}`, g.GrantID)
	missing := `{"secret":"missing","max_value_bytes":1024}`
	undersized := fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":1}`, g.GrantID)

	for _, tc := range []struct {
		items        string
		allowMissing bool
		want         int
	}{
		{pinned, false, http.StatusUpgradeRequired},
		{undersized, false, http.StatusUpgradeRequired},
		{undersized + "," + missing, false, http.StatusForbidden},
		{undersized + "," + missing, true, http.StatusUpgradeRequired},
	} {
		body := fmt.Sprintf(`{"items":[%s],"allow_missing":%t,"available_value_bytes":1024}`, tc.items, tc.allowMissing)
		old := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+routeRawRedeem, strings.NewReader(body))
		old.TLS = p.TLS
		old.Header.Set("User-Agent", "gw/v0.1.0")
		out := httptest.NewRecorder()
		m.AgentHandler().ServeHTTP(out, old)
		if out.Code != tc.want || strings.Contains(out.Body.String(), rawTestValue) {
			t.Fatalf("outdated client redemption: HTTP %d %q, want %d", out.Code, out.Body, tc.want)
		}
		if tc.want == http.StatusForbidden {
			problem := controlProblem(t, out, tc.want)
			if problem.Code != errcode.GrantMissing || len(problem.Pairs) != 1 || problem.Pairs[0].Index != 1 || out.Header().Get("X-Min-Gw-Version") != "" {
				t.Fatalf("missing required grant: %#v %v", problem, out.Header())
			}
		}
	}
	redeemItems(t, m, nil, pinned, false, 1024, http.StatusUnauthorized)
	redeemItems(t, m, other, pinned, false, 1024, http.StatusForbidden)
	redeemItems(t, m, p, unpinned+","+missing, false, 1024, http.StatusForbidden)
	for _, partial := range []bool{false, true} {
		redeemItems(t, m, p, unpinned+","+pinned, partial, len(rawTestValue)*2-1, http.StatusRequestEntityTooLarge)
		redeemItems(t, m, p, unpinned+","+undersized, partial, 1024, http.StatusRequestEntityTooLarge)
	}
	for i, r := range redeemItems(t, m, p, pinned+","+missing+","+unpinned, true, len(rawTestValue)*2, http.StatusOK) {
		if r.Index != i || (i == 1 && (r.Value != nil || r.Error == nil || r.Error.Code != errcode.GrantMissing)) ||
			(i != 1 && (r.Value == nil || *r.Value != rawTestValue || r.Error != nil)) {
			t.Fatalf("wrong indexed result at %d", i)
		}
	}

	for range 3 {
		redeemItems(t, m, p, pinned, false, 1024, http.StatusOK)
	}
}

func TestRawRedeemBoundsAndConcurrentUse(t *testing.T) {
	cfg := rawConfig()
	cfg.Secrets["backup"] = secretpolicy.SecretConfig{Raw: true, Value: secret.New(strings.Repeat("\x01", secretpolicy.MaxRawValueBytes))}
	m := newConcManager(t, cfg)
	p, _ := enrollTestPeer(t, m)
	g := allowRaw(t, m, p, "backup")
	pin := fmt.Sprintf(`{"secret":"backup","grant":%q,"max_value_bytes":65536}`, g.GrantID)
	for _, bad := range []string{
		`{}`,
		`{"items":[],"available_value_bytes":0}`,
		`{"items":[{"secret":"backup","max_value_bytes":1}],"available_value_bytes":-1}`,
		`{"items":[{"secret":"backup","max_value_bytes":0}],"available_value_bytes":1}`,
		`{"items":[{"secret":"backup","max_value_bytes":1.5}],"available_value_bytes":1}`,
		`{"items":[{"secret":"backup","max_value_bytes":null}],"available_value_bytes":1}`,
		`{"items":[{"secret":"backup","max_value_bytes":1,"grant":""}],"available_value_bytes":1}`,
		`{"items":[{"secret":"backup","max_value_bytes":1,"variable":"KEY"}],"available_value_bytes":1}`,
		`{"items":[{"secret":"bxref:raw/backup","max_value_bytes":1}],"available_value_bytes":1}`,
		`{"items":[{"secret":"backup","max_value_bytes":1}],"available_value_bytes":1,"available_value_bytes":2}`,
		`{"items":[` + strings.Repeat(pin+",", 128) + pin + `],"available_value_bytes":65536}`,
	} {
		controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem, bad), http.StatusBadRequest)
	}
	controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem, strings.Repeat(" ", maxRawRequestBytes+1)), http.StatusRequestEntityTooLarge)
	redeemItems(t, m, p, strings.Join([]string{pin, pin, pin}, ","), true, 3*secretpolicy.MaxRawValueBytes, http.StatusRequestEntityTooLarge)

	const competitors = 12
	statuses := make(chan int, competitors)
	var wg sync.WaitGroup
	for range competitors {
		wg.Go(func() {
			r := control(m, t.Context(), p, http.MethodPost, routeRawRedeem, `{"items":[`+pin+`],"available_value_bytes":65536}`)
			statuses <- r.Code
		})
	}
	wg.Wait()
	close(statuses)
	n := 0
	for status := range statuses {
		switch status {
		case http.StatusOK:
			n++
		case http.StatusForbidden:
		default:
			t.Fatalf("redemption returned %d", status)
		}
	}
	if n != competitors {
		t.Fatalf("concurrent use: %d of %d permitted", n, competitors)
	}
}

func TestRawBackingReloadWithdrawsPendingAndActive(t *testing.T) {
	cfg := rawConfig()
	sec := cfg.Secrets["deploy"]
	sec.Destinations = []string{"https://api.example.com"}
	sec.Inject.Header = "Authorization: Bearer {}"
	cfg.Secrets["deploy"] = sec
	m, c := reloadTestCore(t, cfg)
	p, id := enrollTestPeer(t, m)
	g := allowRaw(t, m, p, "deploy")
	pending := propose(t, m, id, `allow() :- request("secret.use","deploy","https://api.example.com").`)
	next := *cfg
	next.Secrets = maps.Clone(next.Secrets)
	sec.Value = secret.New("new-canary")
	next.Secrets["deploy"] = sec
	if err := m.applyConfig(c, &next, nil); err != nil {
		t.Fatal(err)
	}
	assertPendingRetired(t, m, pending.RequestID)
	item := `{"secret":"deploy","max_value_bytes":64}`
	redeemItems(t, m, p, item, false, 64, http.StatusForbidden)
	redeemItems(t, m, p, fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":64}`, g.GrantID), false, 64, http.StatusForbidden)
	id = admitTestPeer(t, m, p)
	approveRules(t, m, id, deployPolicy)
	got := redeemItems(t, m, p, item, false, 64, http.StatusOK)
	if len(got) != 1 || got[0].Value == nil || *got[0].Value != "new-canary" {
		t.Fatal("a new policy could not authorize the replacement")
	}
}

func TestRawReorderDoesNotWithdrawPolicy(t *testing.T) {
	cfg := rawConfig()
	sec := cfg.Secrets["deploy"]
	sec.Destinations = []string{"https://one.example", "https://two.example"}
	cfg.Secrets["deploy"] = sec
	m, c := reloadTestCore(t, cfg)
	peer, id := enrollTestPeer(t, m)
	g := allowRaw(t, m, peer, "deploy")
	pending := propose(t, m, id, `allow() :- request("secret.use","deploy").`)
	next := *cfg
	next.Secrets = maps.Clone(next.Secrets)
	sec.Destinations = slices.Clone(sec.Destinations)
	slices.Reverse(sec.Destinations)
	next.Secrets["deploy"] = sec
	if err := m.applyConfig(c, &next, nil); err != nil {
		t.Fatal(err)
	}
	approveRequest(t, m, pending.RequestID)
	redeemItems(t, m, peer, fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":64}`, g.GrantID), false, 64, http.StatusOK)
}

func TestRawExplicitNullIsRejected(t *testing.T) {
	cfg := rawConfig()
	cfg.Secrets["null-safe"] = secretpolicy.SecretConfig{Value: secret.New("null-safe-secret"), Raw: true}
	m := newConcManager(t, cfg)
	p, _ := enrollTestPeer(t, m)
	allowRaw(t, m, p, "null-safe")
	item := `{"secret":"null-safe","max_value_bytes":128}`
	badPin := `{"secret":"null-safe","grant":null,"max_value_bytes":128}`
	for _, body := range []string{
		`{"items":[` + item + `,` + badPin + `],"available_value_bytes":256}`,
		`{"items":[` + item + `,` + badPin + `],"available_value_bytes":256,"allow_missing":true}`,
		`{"items":[` + item + `],"available_value_bytes":128,"allow_missing":null}`,
		`{"items":[` + item + `],"available_value_bytes":null}`,
		`{"items":[` + item + `,null],"available_value_bytes":128,"allow_missing":true}`,
		`{"items":[` + item + `,{"secret":"deploy","max_value_bytes":null}],"available_value_bytes":128}`,
		`{"items":[` + item + `,{"secret":null,"max_value_bytes":128}],"available_value_bytes":128}`,
	} {
		controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem, body), http.StatusBadRequest)
	}
	redeemItems(t, m, p, item, false, 128, http.StatusOK)
}

func TestRawMissingNeedAndCrossSecretPin(t *testing.T) {
	m := newConcManager(t, rawConfig())
	p, _ := enrollTestPeer(t, m)
	want := []GrantNeed{{Permission: "token:raw", Target: "backup", Ask: grantval.AskPolicy}}
	item := `{"secret":"backup","max_value_bytes":32}`

	// A valid identity with no active slot still gets indexed missing items.
	missing := redeemItems(t, m, p, item, true, 32, http.StatusOK)
	if len(missing) != 1 || missing[0].Index != 0 || missing[0].Value != nil ||
		missing[0].Error == nil || missing[0].Error.Code != errcode.GrantMissing || !slices.Equal(missing[0].Error.Need, want) {
		t.Fatal("allow_missing without a slot did not return the exact missing grant")
	}

	issued := allowRaw(t, m, p, "deploy")
	allowRaw(t, m, p, "backup")
	// The identity owns both secrets, but the ID selects deploy only.
	cross := fmt.Sprintf(`{"items":[{"secret":"backup","grant":%q,"max_value_bytes":32}],"available_value_bytes":32}`, issued.GrantID)
	r := control(m, t.Context(), p, http.MethodPost, routeRawRedeem, cross)
	problem := controlProblem(t, r, http.StatusForbidden)
	if problem.Code != errcode.GrantMissing || !slices.Equal(problem.Need, want) ||
		len(problem.Pairs) != 1 || problem.Pairs[0].Index != 0 ||
		strings.Contains(r.Body.String(), `"usage"`) || strings.Contains(r.Body.String(), `"suggestion"`) {
		t.Fatalf("cross-secret pin returned the wrong safe problem: %+v", problem)
	}
	caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), p, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if len(caps.LiveGrantTerms) != 2 {
		t.Fatal("a cross-secret pin consumed a grant")
	}
}

func TestRawInvalidUTF8AbortsPartialBatch(t *testing.T) {
	cfg := rawConfig()
	// A programmatic fixture bypasses YAML validation to exercise the runtime guard.
	cfg.Secrets["backup"] = secretpolicy.SecretConfig{Raw: true, Value: secret.New("\xff")}
	m := newConcManager(t, cfg)
	p, _ := enrollTestPeer(t, m)
	approveRules(t, m, admitTestPeer(t, m, p), `allow() :- request("secret.raw").`)
	valid := `{"secret":"deploy","max_value_bytes":32}`
	bad := `{"secret":"backup","max_value_bytes":32}`
	r := control(m, t.Context(), p, http.MethodPost, routeRawRedeem,
		`{"items":[`+valid+`,`+bad+`],"available_value_bytes":64,"allow_missing":true}`)
	if problem := controlProblem(t, r, http.StatusInternalServerError); problem.Code != errcode.InvalidRawValue ||
		strings.Contains(r.Body.String(), rawTestValue) || strings.Contains(r.Body.String(), `"value"`) {
		t.Fatal("invalid UTF-8 did not abort delivery safely")
	}
	redeemItems(t, m, p, valid, false, 32, http.StatusOK)
}

func TestRawCannotRedeemAfterWithdrawal(t *testing.T) {
	for _, mode := range []string{"release pair", "release grant", "revoke grant", "revoke identity", "cutoff", "lock", "leaf expiry"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, c := reloadTestCore(t, rawConfig())
				p, owner := enrollTestPeer(t, m)
				g := allowRaw(t, m, p, "deploy")
				pin := fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":32}`, g.GrantID)
				redeemItems(t, m, p, pin, false, 32, http.StatusOK)
				c.mu.Lock()
				sid := c.active[owner.ID()].id
				c.mu.Unlock()
				status := http.StatusForbidden
				ctx := t.Context()
				var err error
				switch mode {
				case "release pair":
					released := controlResult[releaseResult](t, control(m, ctx, p, http.MethodPost, routeRelease, `{"pairs":[{"permission":"token:raw","target":"deploy"}]}`), http.StatusOK)
					if !slices.Equal(released.ReleasedGrantIDs, []string{g.GrantID}) {
						t.Fatal("pair release did not select the grant")
					}
				case "release grant":
					released := controlResult[releaseResult](t, control(m, ctx, p, http.MethodPost, routeRelease, fmt.Sprintf(`{"grant_ids":[%q]}`, g.GrantID)), http.StatusOK)
					if !slices.Equal(released.ReleasedGrantIDs, []string{g.GrantID}) {
						t.Fatal("ID release did not select the grant")
					}
				case "revoke grant":
					err = m.RevokeGrant(ctx, sid, g.GrantID, concApprover, nil)
				case "revoke identity":
					err = m.RevokeSession(ctx, sid, concApprover, nil)
				case "cutoff":
					next := *m.Config()
					next.Clients = maps.Clone(next.Clients)
					client := next.Clients[enrolled.Client]
					client.IdentitiesNotBefore = config.NewUTCTimestamp(owner.principal().EnrolledAt())
					next.Clients[enrolled.Client] = client
					err = m.applyConfig(c, &next, nil)
				case "lock":
					m.enrollment.Lock()
					status = http.StatusServiceUnavailable
				case "leaf expiry":
					time.Sleep(time.Until(owner.principal().NotAfter()))
					status = http.StatusUnauthorized
				}
				if err != nil {
					t.Fatal(err)
				}
				redeemItems(t, m, p, pin, false, 32, status)
			})
		})
	}
}
