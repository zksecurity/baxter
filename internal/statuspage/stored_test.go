package statuspage

import (
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

const (
	storedPageValue = "StoredPageValueCanary-31f9"
	// A description is agent-supplied: printable, but anything else goes.
	storedPageDescription = `<script>alert("x")</script> & 'prod' db`
)

func storedPageService(t *testing.T) (*credservice.Manager, *http.Request, string) {
	t.Helper()
	cfg := testStatusConfig()
	cfg.Secrets = map[string]secretpolicy.SecretConfig{
		"example-service": {
			Value:        secret.New("ConfiguredPageCanary"),
			Destinations: []string{"https://api.example.com"},
			Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
		},
	}
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	peer, enrollment := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token)
	return svc, peer, enrollment.Name
}

func agentCall(t *testing.T, svc *credservice.Manager, peer *http.Request, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, enrolled.Origin+path, strings.NewReader(body))
	req.TLS = peer.TLS
	rec := httptest.NewRecorder()
	svc.AgentHandler().ServeHTTP(rec, req)
	return rec
}

func storeForPage(t *testing.T, svc *credservice.Manager, peer *http.Request, name, description string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"name": name, "value": storedPageValue, "description": description})
	rec := agentCall(t, svc, peer, http.MethodPost, "/gw/v1/tokenize", string(body))
	var out struct {
		Ref string `json:"ref"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
		t.Fatalf("tokenize = %d %s", rec.Code, rec.Body)
	}
	return out.Ref
}

// Tokenized references and unverified descriptions are visible, values and owners are not.
func TestStoredSecretsPageListsWithoutValues(t *testing.T) {
	svc, peer, storer := storedPageService(t)
	request := renderTestUI(t, svc, auditlog.New(io.Discard, 10))
	expectPage(t, request(http.MethodGet, "/secrets", nil), http.StatusOK,
		[]string{"Credentials", "example-service", "Proxy", "Tokenized", "bx tokenize"},
		[]string{"No stored secrets.", "ConfiguredPageCanary", "/secrets/delete"})

	ref := storeForPage(t, svc, peer, "pg-username", storedPageDescription)
	plain := storeForPage(t, svc, peer, "pg-password", "")

	page := request(http.MethodGet, "/secrets", nil)
	expectPage(t, page, http.StatusOK, []string{
		`aria-current="page">Credentials</a>`, "Tokenized", ref, plain, "<bdi>" + storer + "/pg-username</bdi>", "<q><bdi>" + html.EscapeString(storedPageDescription) + "</bdi></q>", "No description", "Not used yet", `action="/secrets/disable"`, `name="ref" value="` + ref + `"`,
		"example-service",
	}, []string{storedPageValue, "ConfiguredPageCanary", "bx tokenize", "<script>", ">" + storer + "<", "Delete", "/secrets/delete", ">Action<", `data-label="Action"`, "26 bytes", "can redeem"})
}

type storedViewerService struct {
	mockLockableService
}

func (s *storedViewerService) CanRevokeAll(string, []string) bool { return false }

// Viewing needs gateway:sessions, like the Agents page; without
// gateway:revoke the page has no switches and refuses changes.
func TestStoredSecretsPagePermissions(t *testing.T) {
	stored := []credservice.StoredSecretView{{
		Ref: "bxref:stored/0123456789abcdef0123456789abcdef", StoredBy: "storer", CreatorID: "sha256:x",
		CreatedAt: time.Date(2026, 12, 6, 9, 12, 0, 0, time.UTC), Size: 3,
	}}
	viewer := &storedViewerService{mockLockableService{stored: stored}}
	request := renderTestUI(t, viewer, auditlog.New(io.Discard, 10))
	expectPage(t, request(http.MethodGet, "/secrets", nil), http.StatusOK,
		[]string{stored[0].Ref, "Not used yet"}, []string{"Delete", `role="switch"`, "/secrets/disable", "/secrets/enable"})
	for _, path := range []string{"/secrets/disable", "/secrets/enable"} {
		if got := request(http.MethodPost, path, url.Values{"creator_id": {"sha256:x"}}); got.Code != http.StatusForbidden {
			t.Fatalf("%s without gateway:revoke = %d", path, got.Code)
		}
	}

	hidden := &reviewRenderService{hideSessions: true}
	if got := renderTestUI(t, hidden, auditlog.New(io.Discard, 10))(http.MethodGet, "/secrets", nil); got.Code != http.StatusForbidden {
		t.Fatalf("GET /secrets without gateway:sessions = %d", got.Code)
	}
}

func TestTokenizedCredentialToggle(t *testing.T) {
	svc, peer, _ := storedPageService(t)
	ref := storeForPage(t, svc, peer, "sample", "switch")
	request := renderTestUI(t, svc, auditlog.New(io.Discard, 10))
	views, err := svc.StoredSecrets(t.Context())
	if err != nil || len(views) != 1 {
		t.Fatal(err)
	}
	creator := views[0].CreatorID
	check := func(enabled bool, action string) url.Values {
		t.Helper()
		page := request(http.MethodGet, "/secrets", nil)
		state := "false"
		if enabled {
			state = "true"
		}
		expectPage(t, page, http.StatusOK, []string{`<h2>Tokenized</h2>`, `action="/secrets/` + action + `"`, `class="client-switch" role="switch" aria-checked="` + state + `" aria-label="Enable ` + ref + `"`}, []string{storedPageValue, "Tokenized by Agents", "Configured Secrets", "Not recorded"})
		return url.Values{"csrf_token": {extractCSRF(t, page.Body.String())}, "creator_id": {creator}, "ref": {ref}}
	}
	for _, action := range []string{"enable", "disable"} {
		path := "/secrets/" + action
		if got := request(http.MethodGet, path, nil); got.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET %s: %d", action, got.Code)
		}
		if got := request(http.MethodPost, path, url.Values{"creator_id": {creator}, "ref": {ref}}); got.Code != http.StatusForbidden {
			t.Fatalf("missing CSRF on %s: %d", action, got.Code)
		}
	}
	form := check(true, "disable")
	form.Del("ref")
	if got := request(http.MethodPost, "/secrets/disable", form); got.Code != http.StatusBadRequest {
		t.Fatalf("missing reference: %d", got.Code)
	}
	for _, tc := range []struct {
		on     bool
		action string
	}{{true, "disable"}, {false, "enable"}} {
		got := request(http.MethodPost, "/secrets/"+tc.action, check(tc.on, tc.action))
		if got.Code != http.StatusSeeOther || got.Header().Get("Location") != "/secrets" {
			t.Fatalf("%s: %d", tc.action, got.Code)
		}
	}
	check(true, "disable")
}
