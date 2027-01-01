package statuspage

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

// lifetimePages serves the status pages for a config whose rule for the
// openai secret has bounds, under Baxter-wide 12h idle timeout. It
// returns the service and a signed-in GET of a page.
func lifetimePages(t *testing.T, bounds config.LifetimeBounds) (*credservice.Manager, func(string) string) {
	t.Helper()
	uiAuth := &stubUIAuth{sub: "approver-1"}
	log := auditlog.New(&bytes.Buffer{}, 50)
	cfg := testStatusConfig()
	cfg.Secrets = map[string]secretpolicy.SecretConfig{
		"openai": {
			Value:        secret.New("sk-test"),
			Destinations: []string{"https://api.openai.com"},
			Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
		},
	}
	if bounds.Idle != nil {
		cfg.Lifetimes.Idle = bounds.Idle
	}
	cfg.Lifetimes.Max = bounds.Max
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	ts, client := newStatusTLSServer(t, NewHandler(svc, uiAuth, log, "gw1"))
	cookie := signIn(t, client, ts.URL, uiAuth)
	get := func(path string) string {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.AddCookie(cookie)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}
	return svc, get
}

// TestApprovalAndHistoryPagesShowTheMaximumLifetime renders a grant under a
// rule with a 30m default and 1h maximum: the approval page says how far
// use can extend it, and the history page when it ends at the latest.
func TestApprovalAndHistoryPagesShowTheMaximumLifetime(t *testing.T) {
	svc, get := lifetimePages(t, config.LifetimeBounds{
		Idle: new(config.Lifetime(30 * time.Minute)),
		Max:  new(config.Lifetime(time.Hour)),
	})
	identity := newUIIdentity(t, svc)
	res, err := submitReview(t.Context(), svc, identity, exampleTokenPolicy, "")
	if err != nil {
		t.Fatal(err)
	}
	page := get("/approve/" + res.RequestID)
	for _, want := range []string{`class="pill">30m Idle</span>`, "1h max"} {
		if !strings.Contains(page, want) {
			t.Errorf("approval page lacks %q", want)
		}
	}

	view, err := svc.ApprovePageView(t.Context(), res.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := svc.ApproveRequest(approveCtx(t.Context(), view), res.RequestID, "approver-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	deadline := approved.ExpiresAt.Add(30 * time.Minute)
	history := approvalHistory(t, svc, get)
	want := "Expires " + displayDate(approved.ExpiresAt) + ", no later than " + displayDate(deadline)
	if !strings.Contains(history, want) {
		t.Errorf("history page lacks %q", want)
	}
}

// TestMaximumBelowTheGatewayIdleShowsAFixedGrant renders a grant under a
// rule with only a 1h maximum, below Baxter-wide 12h idle timeout: the
// grant ends 1h after approval however it is used, so both pages show it
// as fixed, not as extending on use.
func TestMaximumBelowTheGatewayIdleShowsAFixedGrant(t *testing.T) {
	svc, get := lifetimePages(t, config.LifetimeBounds{Max: new(config.Lifetime(time.Hour))})
	identity := newUIIdentity(t, svc)
	res, err := submitReview(t.Context(), svc, identity, exampleTokenPolicy, "")
	if err != nil {
		t.Fatal(err)
	}
	page := get("/approve/" + res.RequestID)
	if !strings.Contains(page, `class="pill">1h Fixed</span>`) || strings.Contains(page, "Idle</span>") || strings.Contains(page, "Extends on use") {
		t.Errorf("approval page must show a fixed 1h grant:\n%s", page)
	}
	view, err := svc.ApprovePageView(t.Context(), res.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := svc.ApproveRequest(approveCtx(t.Context(), view), res.RequestID, "approver-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	history := approvalHistory(t, svc, get)
	if !strings.Contains(history, `class="pill">1h Fixed</span>`) || strings.Contains(history, "Idle</span>") ||
		strings.Contains(history, "no later than") || !strings.Contains(history, "Expires "+displayDate(approved.ExpiresAt)) {
		t.Errorf("history page must show a fixed 1h grant:\n%s", history)
	}
}
