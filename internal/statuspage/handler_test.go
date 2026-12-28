package statuspage

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/testfixture/enrolled"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/idp"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
	"github.com/zksecurity/baxter/internal/testfixture/statusform"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

type stubUIAuth struct {
	mu            sync.Mutex
	lastState     string
	lastNonce     string
	lastChallenge string
	lastRedirect  string
	sub           string
	username      string
	groups        []string
	failExchange  bool
}

func (u *stubUIAuth) Issuer() string {
	return "https://idp.example.com"
}

func (u *stubUIAuth) LoginAuthorizeURL(_ context.Context, redirectURI, state, nonce, codeChallenge string) (string, error) {
	u.mu.Lock()
	u.lastState = state
	u.lastNonce = nonce
	u.lastChallenge = codeChallenge
	u.lastRedirect = redirectURI
	u.mu.Unlock()
	return "https://idp.example.com/authorize?client_id=gateway-gw1&scope=openid&state=" + url.QueryEscape(state), nil
}

func (u *stubUIAuth) ExchangeAndVerifyUser(_ context.Context, code, redirectURI, codeVerifier, expectedNonce string) (idp.User, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.failExchange || code == "" {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	if redirectURI != u.lastRedirect || expectedNonce != u.lastNonce {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != u.lastChallenge {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	sub := u.sub
	if sub == "" {
		sub = "approver-1"
	}
	username := u.username
	if username == "" {
		username = sub
	}
	return idp.User{Sub: sub, Username: username, Groups: append([]string(nil), u.groups...)}, nil
}

func newStatusTLSServer(t *testing.T, h http.Handler) (*httptest.Server, *http.Client) {
	t.Helper()
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)
	client := ts.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return ts, client
}

func extractCSRF(t *testing.T, htmlBody string) string {
	t.Helper()
	re := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := re.FindStringSubmatch(htmlBody)
	if len(m) != 2 {
		t.Fatalf("csrf_token not found in HTML:\n%s", htmlBody)
	}
	return m[1]
}

func approveCtx(ctx context.Context, view *credservice.ApprovePageView) context.Context {
	return credservice.WithApprovalTerms(credservice.WithRequestNonce(ctx, view.RequestNonce), view.Terms)
}

// signIn performs the real /login -> POST /login -> /login/callback flow and
// returns the verified __Host-gw_session cookie.
func signIn(t *testing.T, client *http.Client, baseURL string, auth *stubUIAuth) *http.Cookie {
	t.Helper()
	resp, err := client.Get(baseURL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /login = %d, want 200", resp.StatusCode)
	}
	if rp := resp.Header.Get("Referrer-Policy"); rp != "same-origin" {
		t.Fatalf("Referrer-Policy = %q, want same-origin", rp)
	}
	body := string(bodyBytes)
	if strings.Contains(body, "style=") || strings.Contains(body, "<script") {
		t.Fatalf("login page must not contain inline styles or scripts")
	}
	if !strings.Contains(body, `<img src="/static/icon.svg?v=`) || strings.Contains(body, "Peter van de Velde") || !strings.Contains(body, "gw1") {
		t.Fatalf("unexpected login page: %s", body)
	}
	csrf := extractCSRF(t, body)
	var loginCSRFCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == loginCSRFCookieName {
			loginCSRFCookie = c
			break
		}
	}
	if loginCSRFCookie == nil {
		t.Fatalf("missing %s cookie on GET /login", loginCSRFCookieName)
	}

	reqStart, _ := http.NewRequest(http.MethodPost, baseURL+"/login",
		strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	reqStart.AddCookie(loginCSRFCookie)
	reqStart.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqStart.Header.Set("Origin", baseURL)
	resp, err = client.Do(reqStart)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /login = %d, want 303", resp.StatusCode)
	}
	var loginTxCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == loginTxCookieName {
			loginTxCookie = c
			break
		}
	}
	if loginTxCookie == nil {
		t.Fatalf("missing %s cookie on POST /login", loginTxCookieName)
	}
	if !loginTxCookie.Secure || !loginTxCookie.HttpOnly || loginTxCookie.SameSite != http.SameSiteLaxMode || loginTxCookie.Path != "/" {
		t.Fatalf("login tx cookie attributes invalid: %+v", loginTxCookie)
	}

	auth.mu.Lock()
	state := auth.lastState
	redirectURI := auth.lastRedirect
	auth.mu.Unlock()
	if !strings.HasPrefix(redirectURI, "https://") {
		t.Fatalf("login redirect_uri must use https://, got %q", redirectURI)
	}
	reqCB, _ := http.NewRequest(http.MethodGet, baseURL+"/login/callback?state="+url.QueryEscape(state)+"&code=login-code-ok", nil)
	reqCB.AddCookie(loginTxCookie)
	resp, err = client.Do(reqCB)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("GET /login/callback = %d, want 303", resp.StatusCode)
	}

	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
			break
		}
	}
	if sessCookie == nil {
		t.Fatalf("missing %s cookie after login callback", sessionCookieName)
	}
	if !sessCookie.Secure || !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteLaxMode || sessCookie.Path != "/" {
		t.Fatalf("cookie attributes invalid: %+v", sessCookie)
	}
	return sessCookie
}

func testStatusConfig() *config.Config {
	return &config.Config{
		Database: enrolled.Database(),
		Instance: "gw1",
		Tokenize: config.TokenizeConfig{EncryptionKey: enrolled.TokenizeKey},
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:       "https://idp.example.com",
			ClientID:     "gateway-gw1",
			ClientSecret: secret.New("do-not-leak-client-secret"),
		},
		Owner: "approver-1",
		Clients: map[string]config.ClientConfig{enrolled.Client: {TokenHash: config.HashClientToken(enrolled.Token), Policy: `allow() :- request("secret.store").
allow() :- request("secret.list").
approval() :- request(_).`}},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))},
		},
		GitHub: githubpolicy.GitHubConfig{
			Token: secret.New("do-not-leak-github-token"),
		},
		Secrets: map[string]secretpolicy.SecretConfig{
			"openai": {
				Value:        secret.New("do-not-leak-openai-key"),
				Destinations: []string{"https://api.openai.com"},
				Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			},
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			"box1": {
				Host:     "box1.example.internal:22",
				HostKey:  "ssh-ed25519 AAAA",
				Accounts: map[string]sshpolicy.BoxAccountConfig{"agent": {Key: secret.New("do-not-leak-box-key")}},
			},
		},
		LoadedAt: time.Now().UTC(),
	}
}

func TestUILoginApproveSessionsLogRevokeAndLogout(t *testing.T) {
	uiAuth := &stubUIAuth{}
	log := auditlog.New(&bytes.Buffer{}, 50)
	cfg := testStatusConfig()
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer svc.Close()

	identity := newUIIdentity(t, svc)
	ownBranch := identity.BranchPrefix().String() + "work"
	res, err := submitReview(t.Context(), svc, identity, fmt.Sprintf(`allow() :- request("git.push","github.com/acme/infra",%q).
allow() :- request("gh.read","acme/private-notes").
allow() :- request("secret.use","openai","https://api.openai.com").`, ownBranch), "")
	if err != nil {
		t.Fatalf("submit policy: %v", err)
	}

	ts, client := newStatusTLSServer(t, NewHandler(svc, uiAuth, log, "gw1"))

	// 0. Removed login artwork is unavailable.
	resp, err := client.Get(ts.URL + "/static/bastion-bg.jpg")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("removed painting returned %d, want 404", resp.StatusCode)
	}

	// 1. Unauthenticated requests to /, /log, /approve/<id>, and POST /revoke/all are gated.
	for _, p := range []string{"/", "/log", "/approve/" + res.RequestID} {
		r, _ := client.Get(ts.URL + p)
		r.Body.Close()
		if r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/login") {
			t.Fatalf("unauthenticated GET %s = %d loc=%q, want 303 -> /login", p, r.StatusCode, r.Header.Get("Location"))
		}
	}
	reqUnauthPost, _ := http.NewRequest(http.MethodPost, ts.URL+"/revoke/all", nil)
	r, _ := client.Do(reqUnauthPost)
	r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST /revoke/all = %d, want 401", r.StatusCode)
	}

	// 2. Sign in via OIDC PKCE flow.
	cookie := signIn(t, client, ts.URL, uiAuth)

	doGet := func(path string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.AddCookie(cookie)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}
	doPost := func(path string, form url.Values, origin string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(form.Encode()))
		req.AddCookie(cookie)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	// 3. Sessions page MUST NOT list pending requests.
	resp, sessHTML := doGet("/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", resp.StatusCode)
	}
	if strings.Contains(sessHTML, res.RequestID) || strings.Contains(sessHTML, "Pending") {
		t.Errorf("sessions page must never list pending requests")
	}

	// 4. The review shows the exact permissions and approves directly on POST.
	resp, apHTML := doGet("/approve/" + res.RequestID)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /approve = %d, want 200", resp.StatusCode)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("missing CSP header: %q", csp)
	}
	if strings.Contains(apHTML, "style=") {
		t.Errorf("approve page must not contain inline styles")
	}
	wantScript := `<script defer src="` + countdownAssetURL + `"></script>`
	renameScript := `<script defer src="/static/rename.js?v=` + assetVersion(renameJS) + `"></script>`
	if strings.Count(strings.Replace(apHTML, renameScript, "", 1), "<script") != 1 || !strings.Contains(apHTML, wantScript) {
		t.Errorf("approve page must load only deferred countdown and rename scripts")
	}
	for _, want := range []string{"<h1>Access Request</h1>", "acme/infra", ownBranch, "api.openai.com", ">Approve</button>", ">Decline</button>"} {
		if !strings.Contains(apHTML, want) {
			t.Errorf("approve page missing %q", want)
		}
	}

	approval := statusform.Approval(t, apHTML)
	resp, _ = doPost("/approve/"+res.RequestID+"/continue", approval, "https://evil.example")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("continue with bad Origin = %d, want 403", resp.StatusCode)
	}
	resp, doneHTML := doPost("/approve/"+res.RequestID+"/continue", approval, ts.URL)
	if resp.StatusCode != http.StatusOK || !strings.Contains(doneHTML, `<h1>Access Approved</h1>`) {
		t.Fatalf("continue failed: status=%d body=%s", resp.StatusCode, doneHTML)
	}
	if strings.Contains(doneHTML, "These grants are active.") || strings.Contains(doneHTML, "Grants were created for the permissions below.") {
		t.Error("approval confirmation repeats the grant status")
	}

	// 5. Old /callback route is gone (404 when authenticated).
	respCB, _ := doGet("/callback?state=any&code=any")
	if respCB.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /callback = %d, want 404 (approval callback removed)", respCB.StatusCode)
	}

	// 6. Log page escapes agent strings and never renders them as links.
	log.Info("github_tool_call", "payload", "private-provider-target")
	log.Info("ui_logout", "sub", `<script>alert("xss")</script> https://evil.example`)
	resp, logHTML := doGet("/log")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /log = %d, want 200", resp.StatusCode)
	}
	if strings.Contains(logHTML, "private-provider-target") {
		t.Fatal("log rendered an attribute outside the allowlist")
	}
	if !strings.Contains(logHTML, "&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;") {
		t.Errorf("log page failed to HTML-escape script payload")
	}

	// 7. Sessions page shows live grant without secrets and enforces POST+CSRF+Origin on revokes.
	resp, sessHTML = doGet("/")
	if _, err := svc.AuthorizeSession(t.Context(), res.SessionID, exampleReadPair("acme/private-notes")); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", resp.StatusCode)
	}
	for _, s := range []string{cfg.IDP.ClientSecret.Reveal(), cfg.GitHub.Token.Reveal(), cfg.Secrets["openai"].Value.Reveal()} {
		if strings.Contains(sessHTML, s) {
			t.Errorf("secret %q leaked into sessions page", s)
		}
	}
	csrf := extractCSRF(t, sessHTML)
	snap, _ := svc.StatusSnapshot(context.Background())
	sid := snap.Sessions[0].ID
	gid := snap.Sessions[0].Grants[0].ID

	resp, _ = doGet("/revoke/grant")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET /revoke/grant = %d, want 405", resp.StatusCode)
	}
	form := url.Values{"csrf_token": {csrf}, "authority_id": {sid}, "grant_id": {gid}}
	resp, _ = doPost("/revoke/grant", form, "")
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("POST without Origin = %d, want 403", resp.StatusCode)
	}
	resp, _ = doPost("/revoke/grant", form, ts.URL)
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("valid POST /revoke/grant = %d, want 303", resp.StatusCode)
	}

	// 8. Logout drops the session cookie so subsequent GET / redirects to /login.
	resp, sessHTML = doGet("/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / before logout = %d, want 200", resp.StatusCode)
	}
	logoutCSRF := extractCSRF(t, sessHTML)
	resp, _ = doPost("/logout", url.Values{"csrf_token": {logoutCSRF}}, ts.URL)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("logout failed: status=%d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = doGet("/")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("after logout, old cookie still accepted: status=%d", resp.StatusCode)
	}
}

func (m *mockLockableService) PolicyHistory(context.Context, string, string) (credservice.PolicyHistory, error) {
	return m.history, nil
}

type mockLockableService struct {
	history             credservice.PolicyHistory
	locked              bool
	pass                string
	allowEmptyPass      bool
	lastUnlockInput     config.UnlockInput
	ageKey              string
	plan                *config.UnlockPlan
	statusSnapshotCalls int
	stored              []credservice.StoredSecretView
}

func (m *mockLockableService) StoredSecrets(context.Context) ([]credservice.StoredSecretView, error) {
	if m.locked {
		return nil, credservice.ErrLocked
	}
	return m.stored, nil
}

func (m *mockLockableService) IsLocked() bool                          { return m.locked }
func (m *mockLockableService) HasUnlock() bool                         { return true }
func (m *mockLockableService) UnlockPlan() *config.UnlockPlan          { return m.plan }
func (m *mockLockableService) CanAccessUI(sub string, _ []string) bool { return sub == "approver-1" }
func (m *mockLockableService) CanUnlock(sub string, _ []string) bool   { return sub == "approver-1" }
func (m *mockLockableService) CanViewSessions(sub string, _ []string) bool {
	return sub == "approver-1"
}
func (m *mockLockableService) CanRevokeAll(sub string, _ []string) bool { return sub == "approver-1" }
func (m *mockLockableService) CanApprovePair(string, []string, grants.Pair) bool {
	return false
}
func (m *mockLockableService) Unlock(_ context.Context, in config.UnlockInput) error {
	m.lastUnlockInput = in
	if !m.locked {
		return credservice.ErrAlreadyUnlocked
	}
	if (in.HasPassphrase && ((m.allowEmptyPass && in.Passphrase.IsEmpty()) || (m.pass != "" && in.Passphrase.Reveal() == m.pass))) ||
		(m.ageKey != "" && in.AgeSecretKey.Reveal() == m.ageKey) {
		m.locked = false
		return nil
	}
	return errors.New("bad unlock credential")
}
func (m *mockLockableService) StatusSnapshot(_ context.Context) (*credservice.StatusSnapshot, error) {
	m.statusSnapshotCalls++
	if m.locked {
		return nil, credservice.ErrLocked
	}
	return &credservice.StatusSnapshot{Instance: "gw1", GeneratedAt: time.Now().UTC()}, nil
}
func (m *mockLockableService) ReviewRequest(context.Context, string, string, []string) (*credservice.ApprovePageView, error) {
	return nil, credservice.ErrLocked
}
func (m *mockLockableService) ApproveRequest(context.Context, string, string, []string) (*credservice.ApproveRequestResult, error) {
	return nil, credservice.ErrLocked
}
func (m *mockLockableService) DeclineRequest(context.Context, string, string, []string) error {
	return credservice.ErrLocked
}
func (m *mockLockableService) RevokeGrant(context.Context, string, string, string, []string) error {
	return nil
}
func (m *mockLockableService) RevokeIntent(context.Context, string, string, string, []string) error {
	return nil
}
func (m *mockLockableService) RevokeSession(context.Context, string, string, []string) error {
	return nil
}
func (m *mockLockableService) RevokeIdentity(context.Context, string, string, []string) error {
	return nil
}
func (m *mockLockableService) RevokeAll(context.Context, string, []string) (int, error) {
	return 0, nil
}
func (m *mockLockableService) Close() error { return nil }

func TestUnlockPage_RequiresUILoginAndUnlocksWithAgeKey(t *testing.T) {
	svc := &mockLockableService{
		locked: true,
		pass:   "unlock-secret",
		ageKey: "AGE-SECRET-KEY-1TEST",
		plan: &config.UnlockPlan{
			Threshold: 2,
			Groups: []config.KeyGroupStatus{
				{Index: 1, Satisfied: true},
				{Index: 2, Satisfied: false},
			},
			AcceptsPassphrase: true,
			AcceptsAgeKey:     true,
		},
	}
	uiAuth := &stubUIAuth{}
	ts, client := newStatusTLSServer(t, NewHandler(svc, uiAuth, auditlog.New(&bytes.Buffer{}, 20), "gw1"))

	// While locked, unauthenticated GET / redirects to /login (login works while locked!).
	resp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("unauthenticated locked GET / = %d loc=%q, want 303 -> /login", resp.StatusCode, resp.Header.Get("Location"))
	}

	cookie := signIn(t, client, ts.URL, uiAuth)

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	req.AddCookie(cookie)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	body := string(bodyBytes)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated locked GET / = %d, want 200", resp.StatusCode)
	}
	for _, want := range []string{"Key Groups (1 of 2 Required)", "Group 1", "Ready", "Group 2", "Key Missing", `<label for="passphrase">`, `<label for="age_key">`, `class="button primary full"`} {
		if !strings.Contains(body, want) {
			t.Errorf("unlock page missing %q", want)
		}
	}
	csrf := extractCSRF(t, body)

	// Wrong passphrase stays locked.
	reqWrong, _ := http.NewRequest(http.MethodPost, ts.URL+"/unlock", strings.NewReader(url.Values{
		"csrf_token": {csrf},
		"passphrase": {"wrong"},
	}.Encode()))
	reqWrong.AddCookie(cookie)
	reqWrong.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqWrong.Header.Set("Origin", ts.URL)
	resp, _ = client.Do(reqWrong)
	wrongBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !svc.IsLocked() {
		t.Fatalf("wrong passphrase failed to stay locked: status=%d locked=%v", resp.StatusCode, svc.IsLocked())
	}
	csrf2 := extractCSRF(t, string(wrongBody))

	// Correct pasted age key unlocks and transitions to ready.
	reqAge, _ := http.NewRequest(http.MethodPost, ts.URL+"/unlock", strings.NewReader(url.Values{
		"csrf_token": {csrf2},
		"age_key":    {"AGE-SECRET-KEY-1TEST"},
	}.Encode()))
	reqAge.AddCookie(cookie)
	reqAge.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqAge.Header.Set("Origin", ts.URL)
	resp, _ = client.Do(reqAge)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || svc.IsLocked() {
		t.Fatalf("unlock via pasted age key failed: status=%d locked=%v", resp.StatusCode, svc.IsLocked())
	}

	reqReady, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	reqReady.AddCookie(cookie)
	resp, _ = client.Do(reqReady)
	readyBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(readyBody), "<h1>Active Agents</h1>") {
		t.Fatalf("expected Sessions page after unlock, got status=%d", resp.StatusCode)
	}
}

func TestSanitizeNextPath_RejectsOpenRedirects(t *testing.T) {
	cases := []struct {
		raw         string
		allowUnlock bool
		want        string
	}{
		{"", false, "/"},
		{"/", false, "/"},
		{"/log", false, "/log"},
		{"/unlock", false, "/"},
		{"/unlock", true, "/unlock"},
		{"/approve/ab234567", false, "/approve/ab234567"},
		{"/approve/deadbeef", false, "/approve/deadbeef"},
		{"/approve/" + strings.Repeat("a", 64), true, "/"},
		{"/approve/deadbeef0123", false, "/"},
		{"/approve/ABCDEFGH", true, "/"},
		{"/approve/abc0defg", true, "/"},
		{"/approve/abc1defg", true, "/"},
		{"/approve/abc8defg", true, "/"},
		{"/approve/abc9defg", true, "/"},
		{"/approve/abcdefg", true, "/"},
		{"/approve/abcdefghi", true, "/"},
		{"//evil.example", true, "/"},
		{`/\evil.example`, true, "/"},
		{"/\t/evil.example", true, "/"},
		{"/approve/ab234567?next=https://evil.example", true, "/"},
		{"/approve/ab234567#frag", true, "/"},
		{"/approve/not-hex!", true, "/"},
		{"/approve/ab234567/continue", true, "/"},
		{"https://evil.example/log", true, "/"},
		{"/login", true, "/"},
		{"/logout", true, "/"},
	}
	for _, tc := range cases {
		if got := sanitizeNextPath(tc.raw, tc.allowUnlock); got != tc.want {
			t.Errorf("sanitizeNextPath(%q, %v) = %q, want %q", tc.raw, tc.allowUnlock, got, tc.want)
		}
	}
}

func TestCSRFBindingAndLoginStateReplayProtection(t *testing.T) {
	uiAuth := &stubUIAuth{}
	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, testStatusConfig(), time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ts, client := newStatusTLSServer(t, NewHandler(svc, uiAuth, log, "gw1"))

	// 1. /unlock returns 404 when HasUnlock() == false.
	cookieA := signIn(t, client, ts.URL, uiAuth)
	cookieB := signIn(t, client, ts.URL, uiAuth)

	reqUnlockGet, _ := http.NewRequest(http.MethodGet, ts.URL+"/unlock", nil)
	reqUnlockGet.AddCookie(cookieA)
	resp, _ := client.Do(reqUnlockGet)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /unlock with HasUnlock()==false = %d, want 404", resp.StatusCode)
	}

	// 2. Unauthenticated POSTs to all protected routes return 401.
	for _, path := range []string{"/revoke/all", "/revoke/identity", "/revoke/grant", "/approve/deadbeef/continue", "/approve/deadbeef/decline", "/unlock", "/logout"} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, nil)
		r, _ := client.Do(req)
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Errorf("unauthenticated POST %s = %d, want 401", path, r.StatusCode)
		}
	}

	// 3. CSRF token bound to Session A MUST fail (403) on Session B, missing, wrong, and replayed.
	reqGetA, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	reqGetA.AddCookie(cookieA)
	respA, _ := client.Do(reqGetA)
	bodyA, _ := io.ReadAll(respA.Body)
	respA.Body.Close()
	csrfA := extractCSRF(t, string(bodyA))

	postWith := func(c *http.Cookie, tok string) int {
		form := url.Values{}
		if tok != "" {
			form.Set("csrf_token", tok)
		}
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/revoke/all", strings.NewReader(form.Encode()))
		req.AddCookie(c)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", ts.URL)
		r, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if code := postWith(cookieA, ""); code != http.StatusForbidden {
		t.Errorf("missing CSRF = %d, want 403", code)
	}
	if code := postWith(cookieA, "wrong-token"); code != http.StatusForbidden {
		t.Errorf("wrong CSRF = %d, want 403", code)
	}
	if code := postWith(cookieB, csrfA); code != http.StatusForbidden {
		t.Errorf("Session A CSRF used by Session B = %d, want 403", code)
	}
	if code := postWith(cookieA, csrfA); code != http.StatusSeeOther {
		t.Errorf("valid Session A CSRF = %d, want 303", code)
	}
	if code := postWith(cookieA, csrfA); code != http.StatusForbidden {
		t.Errorf("replayed Session A CSRF = %d, want 403", code)
	}

	// 4. Login callback is bound to the initiating browser's transaction cookie,
	// reusing state fails, and unauthorized stranger gets 403 with NO cookie.
	uiAuth.mu.Lock()
	usedLoginState := uiAuth.lastState
	uiAuth.mu.Unlock()
	respReuseNoCookie, _ := client.Get(ts.URL + "/login/callback?state=" + url.QueryEscape(usedLoginState) + "&code=ok")
	respReuseNoCookie.Body.Close()
	if respReuseNoCookie.StatusCode != http.StatusForbidden {
		t.Fatalf("login callback without tx cookie = %d, want 403", respReuseNoCookie.StatusCode)
	}

	// Start a fresh login in Browser A and verify Browser B cannot steal it.
	startLogin := func() (string, *http.Cookie) {
		respL, _ := client.Get(ts.URL + "/login")
		b, _ := io.ReadAll(respL.Body)
		respL.Body.Close()
		csrfTok := extractCSRF(t, string(b))
		var lc *http.Cookie
		for _, c := range respL.Cookies() {
			if c.Name == loginCSRFCookieName {
				lc = c
			}
		}
		reqS, _ := http.NewRequest(http.MethodPost, ts.URL+"/login", strings.NewReader(url.Values{"csrf_token": {csrfTok}}.Encode()))
		reqS.AddCookie(lc)
		reqS.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqS.Header.Set("Origin", ts.URL)
		respS, _ := client.Do(reqS)
		respS.Body.Close()
		var tx *http.Cookie
		for _, c := range respS.Cookies() {
			if c.Name == loginTxCookieName {
				tx = c
			}
		}
		if tx == nil {
			t.Fatalf("missing %s cookie", loginTxCookieName)
		}
		uiAuth.mu.Lock()
		st := uiAuth.lastState
		uiAuth.mu.Unlock()
		return st, tx
	}

	stateA, txA := startLogin()
	// Another browser with NO tx cookie gets 403 and NO session cookie.
	respNoTx, _ := client.Get(ts.URL + "/login/callback?state=" + url.QueryEscape(stateA) + "&code=ok")
	respNoTx.Body.Close()
	if respNoTx.StatusCode != http.StatusForbidden {
		t.Fatalf("callback without tx cookie = %d, want 403", respNoTx.StatusCode)
	}
	for _, c := range respNoTx.Cookies() {
		if c.Name == sessionCookieName {
			t.Fatalf("callback without tx cookie must not set session cookie")
		}
	}
	// Another browser with a DIFFERENT tx cookie gets 403 and does NOT consume stateA.
	reqWrongTx, _ := http.NewRequest(http.MethodGet, ts.URL+"/login/callback?state="+url.QueryEscape(stateA)+"&code=ok", nil)
	reqWrongTx.AddCookie(&http.Cookie{Name: loginTxCookieName, Value: "different-browser-token"})
	respWrongTx, _ := client.Do(reqWrongTx)
	respWrongTx.Body.Close()
	if respWrongTx.StatusCode != http.StatusForbidden {
		t.Fatalf("callback with wrong tx cookie = %d, want 403", respWrongTx.StatusCode)
	}
	// Original browser with txA still succeeds!
	reqOrig, _ := http.NewRequest(http.MethodGet, ts.URL+"/login/callback?state="+url.QueryEscape(stateA)+"&code=ok", nil)
	reqOrig.AddCookie(txA)
	respOrig, _ := client.Do(reqOrig)
	respOrig.Body.Close()
	if respOrig.StatusCode != http.StatusSeeOther {
		t.Fatalf("original browser callback after rejected foreign attempts = %d, want 303", respOrig.StatusCode)
	}
	// Replaying the same state + tx cookie now fails with 400 (expired/consumed).
	reqReplay, _ := http.NewRequest(http.MethodGet, ts.URL+"/login/callback?state="+url.QueryEscape(stateA)+"&code=ok", nil)
	reqReplay.AddCookie(txA)
	respReplay, _ := client.Do(reqReplay)
	respReplay.Body.Close()
	if respReplay.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed login state with tx cookie = %d, want 400", respReplay.StatusCode)
	}

	// Attempt login as stranger -> 403 "not authorized" and NO session cookie!
	strangerState, strangerTx := startLogin()
	uiAuth.mu.Lock()
	uiAuth.sub = "stranger-999"
	uiAuth.mu.Unlock()
	reqStranger, _ := http.NewRequest(http.MethodGet, ts.URL+"/login/callback?state="+url.QueryEscape(strangerState)+"&code=ok", nil)
	reqStranger.AddCookie(strangerTx)
	respStranger, _ := client.Do(reqStranger)
	strangerBody, _ := io.ReadAll(respStranger.Body)
	respStranger.Body.Close()
	if respStranger.StatusCode != http.StatusForbidden || !strings.Contains(string(strangerBody), "not authorized") {
		t.Fatalf("stranger login = %d body=%s, want 403 not authorized", respStranger.StatusCode, string(strangerBody))
	}
	for _, c := range respStranger.Cookies() {
		if c.Name == sessionCookieName {
			t.Fatalf("stranger login must NOT set %s cookie", sessionCookieName)
		}
	}
}

func TestUnlockEmptyPassphrase_InvalidCallbackNoSnapshot_LogHidesPending(t *testing.T) {
	// 1. Empty passphrase submission sets HasPassphrase=true and unlocks cleanly (#3).
	mockSvc := &mockLockableService{
		locked:         true,
		allowEmptyPass: true,
		plan:           &config.UnlockPlan{AcceptsPassphrase: true},
	}
	uiAuth := &stubUIAuth{}
	tsMock, client := newStatusTLSServer(t, NewHandler(mockSvc, uiAuth, auditlog.New(&bytes.Buffer{}, 20), "gw1"))
	cookie := signIn(t, client, tsMock.URL, uiAuth)

	reqGet, _ := http.NewRequest(http.MethodGet, tsMock.URL+"/unlock", nil)
	reqGet.AddCookie(cookie)
	resp, _ := client.Do(reqGet)
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	csrf := extractCSRF(t, string(bodyBytes))

	reqUnlock, _ := http.NewRequest(http.MethodPost, tsMock.URL+"/unlock", strings.NewReader(url.Values{
		"csrf_token": {csrf},
		"passphrase": {""},
	}.Encode()))
	reqUnlock.AddCookie(cookie)
	reqUnlock.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqUnlock.Header.Set("Origin", tsMock.URL)
	resp, _ = client.Do(reqUnlock)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || mockSvc.IsLocked() {
		t.Fatalf("empty passphrase unlock failed: status=%d locked=%v", resp.StatusCode, mockSvc.IsLocked())
	}
	if !mockSvc.lastUnlockInput.HasPassphrase || !mockSvc.lastUnlockInput.Passphrase.IsEmpty() {
		t.Fatalf("unexpected unlock input: %+v", mockSvc.lastUnlockInput)
	}

	// 2. Removed /callback route returns 404 when authenticated without touching StatusSnapshot.
	mockSvc.statusSnapshotCalls = 0
	for _, path := range []string{"/callback", "/callback?state=bogus&code=abc"} {
		reqCB, _ := http.NewRequest(http.MethodGet, tsMock.URL+path, nil)
		reqCB.AddCookie(cookie)
		respCB, _ := client.Do(reqCB)
		respCB.Body.Close()
		if respCB.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, respCB.StatusCode)
		}
	}
	if mockSvc.statusSnapshotCalls != 0 {
		t.Fatalf("removed /callback called StatusSnapshot %d times, want 0", mockSvc.statusSnapshotCalls)
	}

	// 3. Pending request details are present in off-host audit log, NOT on browser /log (#17).
	var offHostLog bytes.Buffer
	log := auditlog.New(&offHostLog, 50)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, testStatusConfig(), time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	pendReqIdentity := newUIIdentity(t, svc)
	pendReq, err := submitReview(t.Context(), svc, pendReqIdentity, `allow() :- request("gh.read","acme/secret-pending-repo").`, "")
	if err != nil {
		t.Fatal(err)
	}

	// Off-host log still records request_created with the request ID.
	if !strings.Contains(offHostLog.String(), "request_created") || !strings.Contains(offHostLog.String(), pendReq.RequestID) {
		t.Fatalf("off-host audit log missing request_created details: %s", offHostLog.String())
	}

	uiAuth2 := &stubUIAuth{}
	tsLive, _ := newStatusTLSServer(t, NewHandler(svc, uiAuth2, log, "gw1"))
	ownerCookie := signIn(t, client, tsLive.URL, uiAuth2)

	reqLog, _ := http.NewRequest(http.MethodGet, tsLive.URL+"/log", nil)
	reqLog.AddCookie(ownerCookie)
	respLog, _ := client.Do(reqLog)
	logBytes, _ := io.ReadAll(respLog.Body)
	respLog.Body.Close()
	logHTML := string(logBytes)
	if respLog.StatusCode != http.StatusOK {
		t.Fatalf("GET /log = %d, want 200", respLog.StatusCode)
	}
	for _, forbidden := range []string{"request_created", pendReq.RequestID, "acme/secret-pending-repo"} {
		if strings.Contains(logHTML, forbidden) {
			t.Errorf("browser /log leaked pending request detail %q:\n%s", forbidden, logHTML)
		}
	}
	// Non-pending events like ui_login_succeeded still appear in /log.
	if !strings.Contains(logHTML, "UI Sign-In Succeeded") {
		t.Errorf("browser /log missing expected ui_login_succeeded event:\n%s", logHTML)
	}

	// 4. Hundreds of unauthenticated POST /login attempts cannot fill a table or lock out sign-in (V2-09).
	for i := 0; i < 300; i++ {
		rL, _ := client.Get(tsLive.URL + "/login")
		bL, _ := io.ReadAll(rL.Body)
		rL.Body.Close()
		csrfTok := extractCSRF(t, string(bL))
		var lc *http.Cookie
		for _, c := range rL.Cookies() {
			if c.Name == loginCSRFCookieName {
				lc = c
			}
		}
		reqS, _ := http.NewRequest(http.MethodPost, tsLive.URL+"/login", strings.NewReader(url.Values{"csrf_token": {csrfTok}}.Encode()))
		reqS.AddCookie(lc)
		reqS.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqS.Header.Set("Origin", tsLive.URL)
		rS, _ := client.Do(reqS)
		rS.Body.Close()
		if rS.StatusCode != http.StatusSeeOther {
			t.Fatalf("POST /login #%d = %d, want 303 (login must not lock out)", i, rS.StatusCode)
		}
	}
	// Owner can still complete full sign-in immediately afterwards.
	_ = signIn(t, client, tsLive.URL, uiAuth2)
}

func TestEndToEndHTTPOIDCProviderLoginAndOwnerApproval(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: privKey}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{jose.HeaderKey("kid"): "k1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pubJWK := jose.JSONWebKey{Key: &privKey.PublicKey, KeyID: "k1", Algorithm: string(jose.ES256), Use: "sig"}

	var (
		mu        sync.Mutex
		nextSub   = "ops-user-1"
		nextGrps  = []string{"ops"}
		lastNonce string
		lastChal  string
		issuerURL string
	)
	idpSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                           issuerURL,
				"authorization_endpoint":           issuerURL + "/authorize",
				"token_endpoint":                   issuerURL + "/token",
				"jwks_uri":                         issuerURL + "/jwks",
				"code_challenge_methods_supported": []string{"S256"},
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pubJWK}})
		case "/token":
			_ = r.ParseForm()
			mu.Lock()
			chal := lastChal
			nonce := lastNonce
			sub := nextSub
			grps := append([]string(nil), nextGrps...)
			mu.Unlock()
			sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != chal {
				http.Error(w, "pkce_mismatch", http.StatusBadRequest)
				return
			}
			now := time.Now().UTC()
			tok, err := jwt.Signed(signer).Claims(map[string]any{
				"iss":    issuerURL,
				"sub":    sub,
				"aud":    "gateway-gw1",
				"exp":    now.Add(10 * time.Minute).Unix(),
				"iat":    now.Unix(),
				"nonce":  nonce,
				"groups": grps,
			}).Serialize()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "unused-opaque",
				"token_type":   "Bearer",
				"id_token":     tok,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idpSrv.Close()
	issuerURL = idpSrv.URL

	cfg := testStatusConfig()
	cfg.IDP = config.IDPConfig{
		Issuer:      issuerURL,
		ClientID:    "gateway-gw1",
		GroupsClaim: "groups",
	}
	cfg.Owner = "ops-user-1"

	oidcClient, err := idp.NewClient(idp.Config{
		Issuer:      issuerURL,
		ClientID:    "gateway-gw1",
		GroupsClaim: "groups",
		HTTPClient:  idpSrv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := oidcClient.CheckCapabilities(context.Background()); err != nil {
		t.Fatalf("CheckCapabilities: %v", err)
	}

	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(&bytes.Buffer{}, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ts, httpClient := newStatusTLSServer(t, NewHandler(svc, oidcClient, auditlog.New(&bytes.Buffer{}, 50), "gw1"))

	// Sign in through the real httptest OIDC provider.
	respLogin, err := httpClient.Get(ts.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	loginBody, _ := io.ReadAll(respLogin.Body)
	respLogin.Body.Close()
	loginCSRF := extractCSRF(t, string(loginBody))
	var loginCSRFCookie *http.Cookie
	for _, c := range respLogin.Cookies() {
		if c.Name == loginCSRFCookieName {
			loginCSRFCookie = c
		}
	}

	reqStart, _ := http.NewRequest(http.MethodPost, ts.URL+"/login", strings.NewReader(url.Values{"csrf_token": {loginCSRF}}.Encode()))
	reqStart.AddCookie(loginCSRFCookie)
	reqStart.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqStart.Header.Set("Origin", ts.URL)
	respStart, err := httpClient.Do(reqStart)
	if err != nil {
		t.Fatal(err)
	}
	respStart.Body.Close()
	if respStart.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /login = %d, want 303", respStart.StatusCode)
	}
	authLoc, err := url.Parse(respStart.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := authLoc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("nonce") == "" {
		t.Fatalf("authorize redirect missing PKCE/state/nonce: %v", authLoc)
	}
	mu.Lock()
	lastNonce = q.Get("nonce")
	lastChal = q.Get("code_challenge")
	mu.Unlock()
	var txCookie *http.Cookie
	for _, c := range respStart.Cookies() {
		if c.Name == loginTxCookieName {
			txCookie = c
		}
	}

	reqCB, _ := http.NewRequest(http.MethodGet, ts.URL+"/login/callback?state="+url.QueryEscape(q.Get("state"))+"&code=oidc-code-1", nil)
	reqCB.AddCookie(txCookie)
	respCB, err := httpClient.Do(reqCB)
	if err != nil {
		t.Fatal(err)
	}
	respCB.Body.Close()
	if respCB.StatusCode != http.StatusSeeOther {
		t.Fatalf("GET /login/callback = %d, want 303", respCB.StatusCode)
	}
	var sessCookie *http.Cookie
	for _, c := range respCB.Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatalf("missing session cookie after OIDC login")
	}

	// Replaying the same login callback state MUST fail.
	reqReplay, _ := http.NewRequest(http.MethodGet, ts.URL+"/login/callback?state="+url.QueryEscape(q.Get("state"))+"&code=oidc-code-1", nil)
	reqReplay.AddCookie(txCookie)
	respReplay, _ := httpClient.Do(reqReplay)
	respReplay.Body.Close()
	if respReplay.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed OIDC login callback = %d, want 400", respReplay.StatusCode)
	}

	// Group member "ops" can approve github:contents:read directly without another IdP redirect.
	readReqIdentity := newUIIdentity(t, svc)
	readReq, err := submitReview(t.Context(), svc, readReqIdentity, `allow() :- request("gh.read","acme/infra").`, "")
	if err != nil {
		t.Fatal(err)
	}
	reqPage, _ := http.NewRequest(http.MethodGet, ts.URL+"/approve/"+readReq.RequestID, nil)
	reqPage.AddCookie(sessCookie)
	respPage, _ := httpClient.Do(reqPage)
	pageBytes, _ := io.ReadAll(respPage.Body)
	respPage.Body.Close()
	reqApprove, _ := http.NewRequest(http.MethodPost, ts.URL+"/approve/"+readReq.RequestID+"/continue",
		strings.NewReader(statusform.Approval(t, string(pageBytes)).Encode()))
	reqApprove.AddCookie(sessCookie)
	reqApprove.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqApprove.Header.Set("Origin", ts.URL)
	respApprove, _ := httpClient.Do(reqApprove)
	approveBody, _ := io.ReadAll(respApprove.Body)
	respApprove.Body.Close()
	if respApprove.StatusCode != http.StatusOK || !strings.Contains(string(approveBody), `<h1>Access Approved</h1>`) {
		t.Fatalf("owner POST /continue = %d body=%s", respApprove.StatusCode, string(approveBody))
	}
	st, err := svc.ApprovePageView(context.Background(), readReq.RequestID)
	if err != nil || st.State != credservice.RequestApproved {
		t.Fatalf("expected RequestApproved by the owner, got st=%+v err=%v", st, err)
	}
}
func TestLoginCSRFFaviconAndReuseHardening(t *testing.T) {
	uiAuth := &stubUIAuth{}
	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, testStatusConfig(), time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	now := time.Date(2026, 12, 4, 20, 0, 0, 0, time.UTC)
	h := NewHandler(svc, uiAuth, log, "gw1")
	h.now = func() time.Time { return now }

	ts, client := newStatusTLSServer(t, h)

	// 1. Unknown unauthenticated GET paths (such as browser /favicon.ico fetches)
	// return 404 without redirecting to /login or mutating login cookies.
	for _, p := range []string{
		"/robots.txt",
		"/static/missing.css",
		"/approve/not-hex",
		"/approve/" + strings.Repeat("a", 64),
		"/approve/ABCDEFGH",
		"/approve/abc0defg",
		"/approve/abcdefg",
	} {
		resp, err := client.Get(ts.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("unauthenticated GET %s = %d, want 404", p, resp.StatusCode)
		}
		if len(resp.Cookies()) != 0 {
			t.Fatalf("unauthenticated GET %s set cookies %v, want none", p, resp.Cookies())
		}
	}

	// Browser icon fetches are served without a session and set no cookies.
	for _, p := range []string{"/favicon.ico", "/apple-touch-icon.png", "/static/icon.svg", "/static/icon-dark.svg",
		"/static/approved.svg", "/static/approved-dark.svg", "/static/declined.svg", "/static/declined-dark.svg"} {
		resp, err := client.Get(ts.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(resp.Cookies()) != 0 {
			t.Fatalf("unauthenticated GET %s = %d with cookies %v, want 200 and none", p, resp.StatusCode, resp.Cookies())
		}
	}

	// 2. Concurrent GET /login from the same browser reuses a valid server-minted
	// login CSRF cookie so opening a second tab does not break the first form.
	resp1, err := client.Get(ts.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	csrf1 := extractCSRF(t, string(body1))
	var cookie1 *http.Cookie
	for _, c := range resp1.Cookies() {
		if c.Name == loginCSRFCookieName {
			cookie1 = c
		}
	}
	if cookie1 == nil || cookie1.Value != csrf1 {
		t.Fatalf("first GET /login cookie=%v, want value %q", cookie1, csrf1)
	}

	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/login", nil)
	req2.AddCookie(cookie1)
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	csrf2 := extractCSRF(t, string(body2))
	if csrf2 != csrf1 {
		t.Fatalf("second GET /login minted %q, want reused %q", csrf2, csrf1)
	}

	// Submitting the first form with the cookie succeeds and clears the cookie.
	reqPost, _ := http.NewRequest(http.MethodPost, ts.URL+"/login",
		strings.NewReader(url.Values{"csrf_token": {csrf1}}.Encode()))
	reqPost.AddCookie(cookie1)
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.Header.Set("Origin", ts.URL)
	respPost, err := client.Do(reqPost)
	if err != nil {
		t.Fatal(err)
	}
	respPost.Body.Close()
	if respPost.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /login with reused CSRF = %d, want 303", respPost.StatusCode)
	}
	cleared := false
	for _, c := range respPost.Cookies() {
		if c.Name == loginCSRFCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("POST /login did not clear %s cookie", loginCSRFCookieName)
	}

	// 3. A forged/foreign cookie value is rejected on POST /login even when
	// echoed in the form, and replaced with a fresh token on GET /login.
	forged := &http.Cookie{Name: loginCSRFCookieName, Value: "forged-token-from-another-port"}
	reqForgedPost, _ := http.NewRequest(http.MethodPost, ts.URL+"/login",
		strings.NewReader(url.Values{"csrf_token": {forged.Value}}.Encode()))
	reqForgedPost.AddCookie(forged)
	reqForgedPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqForgedPost.Header.Set("Origin", ts.URL)
	respForgedPost, err := client.Do(reqForgedPost)
	if err != nil {
		t.Fatal(err)
	}
	respForgedPost.Body.Close()
	if respForgedPost.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /login with forged CSRF cookie = %d, want 403", respForgedPost.StatusCode)
	}

	reqForgedGet, _ := http.NewRequest(http.MethodGet, ts.URL+"/login", nil)
	reqForgedGet.AddCookie(forged)
	respForgedGet, err := client.Do(reqForgedGet)
	if err != nil {
		t.Fatal(err)
	}
	forgedBody, _ := io.ReadAll(respForgedGet.Body)
	respForgedGet.Body.Close()
	if got := extractCSRF(t, string(forgedBody)); got == forged.Value {
		t.Fatalf("GET /login reused forged cookie value %q", got)
	}

	// 4. An expired server-minted token is rejected on POST /login and rotated on GET /login.
	now = now.Add(loginStateTTL + time.Second)
	reqExpPost, _ := http.NewRequest(http.MethodPost, ts.URL+"/login",
		strings.NewReader(url.Values{"csrf_token": {csrf1}}.Encode()))
	reqExpPost.AddCookie(cookie1)
	reqExpPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqExpPost.Header.Set("Origin", ts.URL)
	respExpPost, err := client.Do(reqExpPost)
	if err != nil {
		t.Fatal(err)
	}
	respExpPost.Body.Close()
	if respExpPost.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /login with expired CSRF token = %d, want 403", respExpPost.StatusCode)
	}

	reqExpGet, _ := http.NewRequest(http.MethodGet, ts.URL+"/login", nil)
	reqExpGet.AddCookie(cookie1)
	respExpGet, err := client.Do(reqExpGet)
	if err != nil {
		t.Fatal(err)
	}
	expBody, _ := io.ReadAll(respExpGet.Body)
	respExpGet.Body.Close()
	if got := extractCSRF(t, string(expBody)); got == csrf1 {
		t.Fatalf("GET /login reused expired CSRF token")
	}
}

func TestBaseURLPinsOriginAndRedirectURI(t *testing.T) {
	uiAuth := &stubUIAuth{sub: "approver-1"}
	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, testStatusConfig(), time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	h := NewHandler(svc, uiAuth, log, "gw1", WithBaseURL("https://gw.example.internal"))

	// Fetch /login with a spoofed Host header; rendered page should use configured host.
	getReq := httptest.NewRequest(http.MethodGet, "https://evil.example/login", nil)
	getReq.Host = "evil.example"
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /login = %d, want 200", getRec.Code)
	}
	csrf := extractCSRF(t, getRec.Body.String())
	var csrfCookie *http.Cookie
	for _, c := range getRec.Result().Cookies() {
		if c.Name == loginCSRFCookieName {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatal("missing login CSRF cookie")
	}

	// Spoofed Host matching spoofed Origin MUST be rejected when base_url is configured.
	badPost := httptest.NewRequest(http.MethodPost, "https://evil.example/login",
		strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	badPost.Host = "evil.example"
	badPost.AddCookie(csrfCookie)
	badPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badPost.Header.Set("Origin", "https://evil.example")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badPost)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("POST /login with spoofed Host+Origin = %d, want 403", badRec.Code)
	}

	// Valid configured Origin succeeds even with a spoofed Host header, and
	// redirect_uri MUST be built from the configured base URL, never r.Host.
	goodPost := httptest.NewRequest(http.MethodPost, "https://evil.example/login",
		strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	goodPost.Host = "evil.example"
	goodPost.AddCookie(csrfCookie)
	goodPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	goodPost.Header.Set("Origin", "https://gw.example.internal")
	goodRec := httptest.NewRecorder()
	h.ServeHTTP(goodRec, goodPost)
	if goodRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /login with configured Origin = %d, want 303 (body=%s)", goodRec.Code, goodRec.Body.String())
	}
	uiAuth.mu.Lock()
	gotRedirect := uiAuth.lastRedirect
	uiAuth.mu.Unlock()
	if gotRedirect != "https://gw.example.internal/login/callback" {
		t.Fatalf("redirect_uri = %q, want %q", gotRedirect, "https://gw.example.internal/login/callback")
	}

	// Scoped IPv6 literal hosts must preserve %25 zone escaping in both the
	// expected Origin and the OIDC login callback URL.
	for _, tc := range []struct {
		baseURL      string
		wantOrigin   string
		wantRedirect string
		wantHost     string
	}{
		{
			baseURL:      "https://[fe80::1%25eth0]",
			wantOrigin:   "https://[fe80::1%25eth0]",
			wantRedirect: "https://[fe80::1%25eth0]/login/callback",
			wantHost:     "[fe80::1%eth0]",
		},
		{
			baseURL:      "https://[fe80::1%25eth0]:8444/",
			wantOrigin:   "https://[fe80::1%25eth0]:8444",
			wantRedirect: "https://[fe80::1%25eth0]:8444/login/callback",
			wantHost:     "[fe80::1%eth0]:8444",
		},
	} {
		t.Run("scoped_ipv6_"+tc.baseURL, func(t *testing.T) {
			scopedHandler := NewHandler(svc, uiAuth, log, "gw1", WithBaseURL(tc.baseURL))
			getScoped := httptest.NewRequest(http.MethodGet, tc.wantOrigin+"/login", nil)
			getScopedRec := httptest.NewRecorder()
			scopedHandler.ServeHTTP(getScopedRec, getScoped)
			if getScopedRec.Code != http.StatusOK {
				t.Fatalf("GET /login = %d, want 200", getScopedRec.Code)
			}
			scopedCSRF := extractCSRF(t, getScopedRec.Body.String())
			var scopedCookie *http.Cookie
			for _, c := range getScopedRec.Result().Cookies() {
				if c.Name == loginCSRFCookieName {
					scopedCookie = c
				}
			}
			if scopedCookie == nil {
				t.Fatal("missing login CSRF cookie")
			}

			postScoped := httptest.NewRequest(http.MethodPost, tc.wantOrigin+"/login",
				strings.NewReader(url.Values{"csrf_token": {scopedCSRF}}.Encode()))
			postScoped.AddCookie(scopedCookie)
			postScoped.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			postScoped.Header.Set("Origin", tc.wantOrigin)
			postScopedRec := httptest.NewRecorder()
			scopedHandler.ServeHTTP(postScopedRec, postScoped)
			if postScopedRec.Code != http.StatusSeeOther {
				t.Fatalf("POST /login = %d, want 303 (body=%s)", postScopedRec.Code, postScopedRec.Body.String())
			}

			uiAuth.mu.Lock()
			got := uiAuth.lastRedirect
			uiAuth.mu.Unlock()
			if got != tc.wantRedirect {
				t.Fatalf("redirect_uri = %q, want %q", got, tc.wantRedirect)
			}
			parsed, err := url.Parse(got)
			if err != nil {
				t.Fatalf("url.Parse(%q): %v", got, err)
			}
			if parsed.Host != tc.wantHost || parsed.Path != "/login/callback" {
				t.Fatalf("parsed redirect_uri = (host=%q path=%q), want (%q, /login/callback)", parsed.Host, parsed.Path, tc.wantHost)
			}
		})
	}

	// Non-HTTPS or non-origin WithBaseURL values must be rejected at construction.
	for _, bad := range []string{
		"",
		"http://gw.example.internal",
		"http://127.0.0.1:8444",
		"https://gw.example.internal/subpath",
		"https://gw.example.internal?x=1",
		"https://user@gw.example.internal",
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("WithBaseURL(%q) did not panic", bad)
				}
			}()
			_ = NewHandler(svc, uiAuth, log, "gw1", WithBaseURL(bad))
		}()
	}

	// Plaintext requests (r.TLS == nil) must be rejected and never emit a login callback,
	// both with and without WithBaseURL configured.
	for _, tc := range []struct {
		name   string
		h      *Handler
		origin string
	}{
		{"pinned https base with https origin on plaintext request", NewHandler(svc, uiAuth, log, "gw1", WithBaseURL("https://gw.example.internal/")), "https://gw.example.internal"},
		{"pinned https base with http origin on plaintext request", NewHandler(svc, uiAuth, log, "gw1", WithBaseURL("https://gw.example.internal")), "http://gw.example.internal"},
		{"unpinned base with http origin on plaintext request", NewHandler(svc, uiAuth, log, "gw1"), "http://gw.example.internal"},
		{"unpinned base with https origin on plaintext request", NewHandler(svc, uiAuth, log, "gw1"), "https://gw.example.internal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uiAuth.mu.Lock()
			uiAuth.lastRedirect = ""
			uiAuth.mu.Unlock()

			plainGet := httptest.NewRequest(http.MethodGet, "http://gw.example.internal/login", nil)
			plainGetRec := httptest.NewRecorder()
			tc.h.ServeHTTP(plainGetRec, plainGet)
			plainCSRF := extractCSRF(t, plainGetRec.Body.String())
			var plainCookie *http.Cookie
			for _, c := range plainGetRec.Result().Cookies() {
				if c.Name == loginCSRFCookieName {
					plainCookie = c
				}
			}
			plainPost := httptest.NewRequest(http.MethodPost, "http://gw.example.internal/login",
				strings.NewReader(url.Values{"csrf_token": {plainCSRF}}.Encode()))
			plainPost.AddCookie(plainCookie)
			plainPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			plainPost.Header.Set("Origin", tc.origin)
			plainPostRec := httptest.NewRecorder()
			tc.h.ServeHTTP(plainPostRec, plainPost)
			if plainPostRec.Code != http.StatusForbidden {
				t.Fatalf("POST /login on plaintext request = %d, want 403", plainPostRec.Code)
			}
			uiAuth.mu.Lock()
			got := uiAuth.lastRedirect
			uiAuth.mu.Unlock()
			if got != "" {
				t.Fatalf("plaintext request called LoginAuthorizeURL with %q", got)
			}
		})
	}
}

func TestFilterLogForUIAllowlist(t *testing.T) {
	entries := []auditlog.Entry{
		{Message: "intent_approved", Attrs: []auditlog.Attr{
			{Key: "session", Value: "sess_1"},
			{Key: "grant", Value: "gr_1"},
			{Key: "request", Value: "req_secret_id"},
		}},
		{Message: "request_created", Attrs: []auditlog.Attr{{Key: "request", Value: "req_1"}}},
		{Message: "request_declined", Attrs: []auditlog.Attr{{Key: "request", Value: "req_1"}}},
		{Message: "request_expired", Attrs: []auditlog.Attr{{Key: "request", Value: "req_1"}}},
		{Message: "approval_denied", Attrs: []auditlog.Attr{{Key: "request", Value: "req_1"}, {Key: "actor", Value: "bob"}}},
		{Message: "approval_decline_denied", Attrs: []auditlog.Attr{{Key: "request", Value: "req_1"}, {Key: "actor", Value: "bob"}}},
		{Message: "future_unlisted_event", Attrs: []auditlog.Attr{{Key: "request", Value: "req_2"}}},
		{Message: "session_created", Attrs: []auditlog.Attr{{Key: "session", Value: "sess_1"}}},
		{Message: "identity_authority_started", Attrs: []auditlog.Attr{{Key: "session", Value: "sess_1"}, {Key: "principal_id", Value: "identity-1"}}},
		{Message: "identity_authority_ended", Attrs: []auditlog.Attr{{Key: "session", Value: "sess_1"}, {Key: "principal_id", Value: "identity-1"}, {Key: "reason", Value: "released by identity"}}},
		{Message: "token_proxy_request", Attrs: []auditlog.Attr{{Key: "secret_name", Value: "openai"}}},
	}

	got := filterLogForUI(entries)
	if len(got) != 4 {
		t.Fatalf("filtered entries = %+v (len %d), want 4", got, len(got))
	}
	if got[0].Message != "intent_approved" || got[1].Message != "identity_authority_started" || got[2].Message != "identity_authority_ended" || got[3].Message != "token_proxy_request" {
		t.Fatalf("unexpected messages: %+v", got)
	}
	for _, a := range got[0].Attrs {
		if a.Key == "request" {
			t.Fatalf("intent_approved still leaked request attr: %+v", got[0].Attrs)
		}
	}
}

func newUIIdentityNamed(t *testing.T, svc *credservice.Manager) (credservice.Identity, string) {
	t.Helper()
	req, resp := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token)
	identity, err := svc.Admit(req)
	if err != nil {
		t.Fatal(err)
	}
	return identity, resp.Name
}

func newUIIdentity(t *testing.T, svc *credservice.Manager) credservice.Identity {
	t.Helper()
	identity, _ := newUIIdentityNamed(t, svc)
	return identity
}

func TestRawRedemptionAuditPageShowsOnlyIDs(t *testing.T) {
	log := auditlog.New(io.Discard, 10)
	log.Info("raw_redeemed", "agent_id", "bright-fern", "principal_id", "identity-raw", "grant", "gr_raw",
		"value", "private-raw-canary", "secret_name", "private-secret-name")
	request := renderTestUI(t, &reviewRenderService{}, log)
	expectPage(t, request(http.MethodGet, "/log", nil), http.StatusOK,
		[]string{"Raw Secret Redeemed", "bright-fern", "gr_raw"},
		[]string{"identity-raw", "private-raw-canary", "private-secret-name", "secret_name"})
}

func TestRevokeIdentityTransitionsThroughStatusPage(t *testing.T) {
	log := auditlog.New(io.Discard, 50)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, testStatusConfig(), time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	uiReq := renderTestUI(t, svc, log)
	agentPost := func(peer *http.Request, path, body string, want int) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, enrolled.Origin+path, strings.NewReader(body))
		req.TLS = peer.TLS
		rec := httptest.NewRecorder()
		svc.AgentHandler().ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("POST %s = %d %s, want %d", path, rec.Code, rec.Body.String(), want)
		}
		return rec.Body.String()
	}
	// Case 1: Session removed between page render and click.
	p1, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token)
	id1, err := svc.Admit(p1)
	if err != nil {
		t.Fatal(err)
	}
	tokResp1 := agentPost(p1, "/gw/v1/tokenize", `{"name":"db-one","value":"secret-one"}`, http.StatusOK)
	var tok1 struct {
		Ref string `json:"ref"`
	}
	if err := json.Unmarshal([]byte(tokResp1), &tok1); err != nil {
		t.Fatal(err)
	}
	ownID1 := strings.TrimPrefix(tok1.Ref, "bxref:stored/")
	if _, err := submitReview(t.Context(), svc, id1, `allow() :- request("gh.read","acme/widgets").`, "1h"); err != nil {
		t.Fatal(err)
	}
	page1 := uiReq(http.MethodGet, "/", nil)
	if page1.Code != http.StatusOK {
		t.Fatalf("GET / = %d", page1.Code)
	}
	csrf1 := extractCSRF(t, page1.Body.String())
	pid1 := id1.ID()

	// Release ends the session before owner clicks "End current access".
	agentPost(p1, "/gw/v1/release", `{"all":true}`, http.StatusOK)

	post1 := uiReq(http.MethodPost, "/revoke/identity", url.Values{
		"csrf_token":   {csrf1},
		"principal_id": {pid1},
	})
	if post1.Code != http.StatusSeeOther {
		t.Fatalf("POST /revoke/identity (session removed) = %d %s", post1.Code, post1.Body.String())
	}
	// Ending access ends the creator's grants on its stored secret, not
	// the secret.
	agentPost(p1, "/gw/v1/raw/redeem", `{"items":[{"stored":"`+ownID1+`","max_value_bytes":64}],"available_value_bytes":64}`, http.StatusForbidden)
	requireStored := func(id string) {
		t.Helper()
		views, err := svc.StoredSecrets(t.Context())
		if err != nil || !slices.ContainsFunc(views, func(v credservice.StoredSecretView) bool { return v.Ref == "bxref:stored/"+id && len(v.Grants) == 0 }) {
			t.Fatalf("stored secret %s gone or still granted after revoke: %+v %v", id, views, err)
		}
	}
	requireStored(ownID1)

	// Case 2: Session added between page render and click.
	p2, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token)
	id2, err := svc.Admit(p2)
	if err != nil {
		t.Fatal(err)
	}
	tokResp2 := agentPost(p2, "/gw/v1/tokenize", `{"name":"db-two","value":"secret-two"}`, http.StatusOK)
	var tok2 struct {
		Ref string `json:"ref"`
	}
	if err := json.Unmarshal([]byte(tokResp2), &tok2); err != nil {
		t.Fatal(err)
	}
	ownID2 := strings.TrimPrefix(tok2.Ref, "bxref:stored/")

	// Render page while identity has only its grants on the stored secret.
	page2 := uiReq(http.MethodGet, "/", nil)
	if page2.Code != http.StatusOK {
		t.Fatalf("GET / = %d", page2.Code)
	}
	csrf2 := extractCSRF(t, page2.Body.String())
	pid2 := id2.ID()

	// Before owner clicks, identity acquires an active grant.
	req2, err := submitReview(t.Context(), svc, id2, `allow() :- request("gh.read","acme/widgets").`, "1h")
	if err != nil {
		t.Fatal(err)
	}
	if _, live := svc.SessionLive(req2.SessionID); !live {
		t.Fatal("expected live session before click")
	}

	post2 := uiReq(http.MethodPost, "/revoke/identity", url.Values{
		"csrf_token":   {csrf2},
		"principal_id": {pid2},
	})
	if post2.Code != http.StatusSeeOther {
		t.Fatalf("POST /revoke/identity (session added) = %d %s", post2.Code, post2.Body.String())
	}
	if _, live := svc.SessionLive(req2.SessionID); live {
		t.Fatal("POST /revoke/identity left newly added session live")
	}
	agentPost(p2, "/gw/v1/raw/redeem", `{"items":[{"stored":"`+ownID2+`","max_value_bytes":64}],"available_value_bytes":64}`, http.StatusForbidden)
	requireStored(ownID2)
}

func TestSessionStorePerSubjectCapAndStoreFullProtection(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	cfg := testStatusConfig()
	svc, err := credservice.NewUnlocked(uiOnlyConfig(cfg), auditlog.New(&bytes.Buffer{}, 50))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	auth := &stubUIAuth{sub: "sub-3", username: "approver-1"}
	h := NewHandler(svc, auth, auditlog.New(&bytes.Buffer{}, 50), "test", WithBaseURL("https://ui.example.com"))
	h.now = func() time.Time { return now }
	h.maxSessionsPerSubject = 2
	h.maxSessions = 3

	login := func(at time.Time, sub, username string) (*http.Cookie, error) {
		now = at
		rec := httptest.NewRecorder()
		err := h.createSession(rec, "https://idp.example.com", idp.User{Sub: sub, Username: username})
		if err != nil {
			return nil, err
		}
		for _, c := range rec.Result().Cookies() {
			if c.Name == sessionCookieName {
				return c, nil
			}
		}
		t.Fatal("missing session cookie")
		return nil, nil
	}
	valid := func(c *http.Cookie) bool {
		req := httptest.NewRequest(http.MethodGet, "https://ui.example.com/", nil)
		req.AddCookie(c)
		_, ok := h.authenticatedSession(req)
		return ok
	}

	// Owner 2 signs in first (oldest session overall).
	owner2C1, err := login(now, "sub-2", "approver-1")
	if err != nil {
		t.Fatalf("owner2 login: %v", err)
	}

	// Owner 1 signs in repeatedly past maxSessionsPerSubject=2.
	// Only owner 1's oldest session may be evicted; owner 2's older live session stays valid.
	owner1C1, err := login(now.Add(1*time.Minute), "sub-1", "approver-1")
	if err != nil {
		t.Fatalf("owner1 login 1: %v", err)
	}
	owner1C2, err := login(now.Add(2*time.Minute), "sub-1", "approver-1")
	if err != nil {
		t.Fatalf("owner1 login 2: %v", err)
	}
	owner1C3, err := login(now.Add(3*time.Minute), "sub-1", "approver-1")
	if err != nil {
		t.Fatalf("owner1 login 3: %v", err)
	}

	h.sessMu.Lock()
	gotLen := len(h.sessions)
	h.sessMu.Unlock()
	if gotLen != 3 {
		t.Fatalf("len(sessions) = %d, want 3", gotLen)
	}
	if valid(owner1C1) {
		t.Fatal("owner 1's oldest session was not evicted at per-subject cap")
	}
	if !valid(owner2C1) {
		t.Fatal("owner 2's older live session was evicted by owner 1")
	}
	if !valid(owner1C2) || !valid(owner1C3) {
		t.Fatal("owner 1's newest sessions should remain valid")
	}

	// Store is now full (3/3: owner 2 x1, owner 1 x2).
	// Owner 3 must be rejected with errSessionCapacity (and HTTP 503 on callback)
	// without evicting owner 1 or owner 2's live sessions.
	if _, err := login(now.Add(4*time.Minute), "sub-3", "approver-1"); !errors.Is(err, errSessionCapacity) {
		t.Fatalf("owner3 login when store full: err = %v, want errSessionCapacity", err)
	}
	// Exercise the full OIDC login callback path to verify HTTP 503 response.
	now = now.Add(5 * time.Minute)
	verifierSum := sha256.Sum256([]byte("verifier"))
	auth.lastRedirect = "https://ui.example.com/login/callback"
	auth.lastNonce = "nonce"
	auth.lastChallenge = base64.RawURLEncoding.EncodeToString(verifierSum[:])
	tx, err := h.sealLoginCookie(loginCookiePayload{
		State: "state-cap", CodeVerifier: secret.New("verifier"), Nonce: "nonce",
		RedirectURI: "https://ui.example.com/login/callback", NextPath: "/",
		ExpiresUnix: now.Add(5 * time.Minute).Unix(),
		Sequence:    h.nextLoginSequence.Add(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	cbReq := httptest.NewRequest(http.MethodGet, "https://ui.example.com/login/callback?state=state-cap&code=ok", nil)
	cbReq.AddCookie(&http.Cookie{Name: loginTxCookieName, Value: tx})
	cbRec := httptest.NewRecorder()
	h.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("callback at session capacity = %d, want 503", cbRec.Code)
	}
	if !valid(owner2C1) || !valid(owner1C2) || !valid(owner1C3) {
		t.Fatal("existing owners' live sessions were disrupted when store was full")
	}

	// Owner 2 (who already holds a slot) can still sign in again when global store is full
	// by replacing only their own oldest session without touching owner 1.
	owner2C2, err := login(now.Add(6*time.Minute), "sub-2", "approver-1")
	if err != nil {
		t.Fatalf("owner2 re-login when store full: %v", err)
	}
	if valid(owner2C1) {
		t.Fatal("owner 2's old session should have been replaced")
	}
	if !valid(owner2C2) || !valid(owner1C2) || !valid(owner1C3) {
		t.Fatal("expected owner 2's new session and owner 1's sessions to remain valid")
	}

	// Once existing sessions expire, owner 3 can sign in cleanly.
	owner3C1, err := login(now.Add(h.sessionLifetime.Idle+time.Hour), "sub-3", "approver-1")
	if err != nil {
		t.Fatalf("owner3 login after expiry: %v", err)
	}
	if !valid(owner3C1) {
		t.Fatal("owner 3 session should be valid after expired entries reclaimed")
	}
}

func TestUILoginDeletesOtherSessionsWithDifferentGroups(t *testing.T) {
	cfg := testStatusConfig()
	svc, err := credservice.NewUnlocked(uiOnlyConfig(cfg), auditlog.New(&bytes.Buffer{}, 50))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	h := NewHandler(svc, &stubUIAuth{sub: "alice"}, auditlog.New(&bytes.Buffer{}, 50), "test", WithBaseURL("https://ui.example.com"))
	h.now = func() time.Time { return now }

	login := func(sub, username string, groups []string) *http.Cookie {
		t.Helper()
		rec := httptest.NewRecorder()
		if err := h.createSession(rec, "https://idp.example.com", idp.User{
			Sub: sub, Username: username, Groups: groups,
		}); err != nil {
			t.Fatalf("createSession(%s, %v): %v", username, groups, err)
		}
		return rec.Result().Cookies()[0]
	}
	valid := func(c *http.Cookie) bool {
		r := httptest.NewRequest(http.MethodGet, "https://ui.example.com/", nil)
		r.AddCookie(c)
		_, ok := h.authenticatedSession(r)
		return ok
	}

	alice1 := login("sub-alice", "approver-1", []string{"ops", "admins"})
	bob := login("sub-bob", "approver-1", []string{"ops", "admins"})

	// Re-login with identical group set (different order / duplicate) keeps prior session.
	alice2 := login("sub-alice", "approver-1", []string{"admins", "ops", "ops"})
	if !valid(alice1) || !valid(alice2) || !valid(bob) {
		t.Fatal("re-login with unchanged group set unexpectedly deleted a live session")
	}

	// Re-login with fewer groups immediately deletes Alice's stale-group sessions,
	// while keeping Alice's new session and Bob's session intact.
	alice3 := login("sub-alice", "approver-1", []string{"ops"})
	if valid(alice1) || valid(alice2) {
		t.Fatal("stale-group sessions survived re-login with fewer groups")
	}
	if !valid(alice3) {
		t.Fatal("new session after group reduction is not valid")
	}
	if !valid(bob) {
		t.Fatal("another user's session was disrupted by Alice's re-login")
	}
}

type deadlineCaptureAuth struct {
	issuer        string
	startDeadline time.Time
	startOK       bool
	cbDeadline    time.Time
	cbOK          bool
}

func (a *deadlineCaptureAuth) Issuer() string { return a.issuer }

func (a *deadlineCaptureAuth) LoginAuthorizeURL(ctx context.Context, redirectURI, state, nonce, codeChallenge string) (string, error) {
	a.startDeadline, a.startOK = ctx.Deadline()
	return a.issuer + "/authorize?state=" + url.QueryEscape(state), nil
}

func (a *deadlineCaptureAuth) ExchangeAndVerifyUser(ctx context.Context, code, redirectURI, codeVerifier, expectedNonce string) (idp.User, error) {
	a.cbDeadline, a.cbOK = ctx.Deadline()
	return idp.User{Sub: "approver-1", Username: "approver-1"}, nil
}

func TestLoginHandlersEnforceSharedAuthDeadline(t *testing.T) {
	svc, err := credservice.NewUnlocked(enrolled.Config(t, testStatusConfig(), time.Now()), auditlog.New(&bytes.Buffer{}, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	auth := &deadlineCaptureAuth{issuer: "https://idp.example.com"}
	h := NewHandler(svc, auth, auditlog.New(&bytes.Buffer{}, 50), "test", WithBaseURL("https://ui.example.com"))

	// GET /login -> obtain login CSRF cookie & token.
	getLogin := httptest.NewRequest(http.MethodGet, "https://ui.example.com/login", nil)
	wGet := httptest.NewRecorder()
	h.ServeHTTP(wGet, getLogin)
	if wGet.Code != http.StatusOK {
		t.Fatalf("GET /login = %d", wGet.Code)
	}
	var csrfCookie *http.Cookie
	for _, c := range wGet.Result().Cookies() {
		if c.Name == loginCSRFCookieName {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatal("missing login CSRF cookie")
	}

	// POST /login -> LoginAuthorizeURL must receive a deadline <= LoginAuthTimeout (< 30s WriteTimeout).
	beforeStart := time.Now()
	postLogin := httptest.NewRequest(http.MethodPost, "https://ui.example.com/login",
		strings.NewReader(url.Values{"csrf_token": {csrfCookie.Value}}.Encode()))
	postLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postLogin.Header.Set("Origin", "https://ui.example.com")
	postLogin.AddCookie(csrfCookie)
	wPost := httptest.NewRecorder()
	h.ServeHTTP(wPost, postLogin)
	if wPost.Code != http.StatusSeeOther {
		t.Fatalf("POST /login = %d: %s", wPost.Code, wPost.Body.String())
	}
	if !auth.startOK {
		t.Fatal("LoginAuthorizeURL context had no deadline")
	}
	if rem := auth.startDeadline.Sub(beforeStart); rem <= 0 || rem > LoginAuthTimeout+time.Second {
		t.Fatalf("LoginAuthorizeURL deadline offset = %v, want (0, %v]", rem, LoginAuthTimeout)
	}

	var txCookie *http.Cookie
	for _, c := range wPost.Result().Cookies() {
		if c.Name == loginTxCookieName {
			txCookie = c
		}
	}
	loc, err := url.Parse(wPost.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := loc.Query().Get("state")

	// GET /login/callback -> ExchangeAndVerifyUser must receive one shared deadline <= LoginAuthTimeout (< 30s WriteTimeout).
	beforeCB := time.Now()
	cbReq := httptest.NewRequest(http.MethodGet, "https://ui.example.com/login/callback?code=ok&state="+url.QueryEscape(state), nil)
	cbReq.AddCookie(txCookie)
	wCB := httptest.NewRecorder()
	h.ServeHTTP(wCB, cbReq)
	if wCB.Code != http.StatusSeeOther {
		t.Fatalf("GET /login/callback = %d: %s", wCB.Code, wCB.Body.String())
	}
	if !auth.cbOK {
		t.Fatal("ExchangeAndVerifyUser context had no deadline")
	}
	if rem := auth.cbDeadline.Sub(beforeCB); rem <= 0 || rem > LoginAuthTimeout+time.Second {
		t.Fatalf("ExchangeAndVerifyUser deadline offset = %v, want (0, %v]", rem, LoginAuthTimeout)
	}
}

// UI session tests need no agent enrollment or client credentials.
func uiOnlyConfig(cfg *config.Config) *config.Config { cfg.Clients = nil; return cfg }

func (m *mockLockableService) SetStoredEnabled(_ context.Context, creatorID, id string, enabled bool, actor string, groups []string) error {
	if !m.CanRevokeAll(actor, groups) {
		return credservice.ErrNotAuthorized
	}
	for i := range m.stored {
		if m.stored[i].CreatorID == creatorID && m.stored[i].Ref == "bxref:stored/"+id {
			m.stored[i].Disabled = !enabled
			return nil
		}
	}
	return credservice.ErrStoredSecretGone
}
