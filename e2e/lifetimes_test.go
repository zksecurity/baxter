//go:build e2e

package e2e_test

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/testfixture/agekey"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// TestIntegrationLifetimeMaximum checks the idle timeout and hard deadline
// at submission, review and after approval through the real CLI and gateway.
func TestIntegrationLifetimeMaximum(t *testing.T) {
	gwBin := buildRunGW(t, t.TempDir())
	gatewayBin := buildGatewayBinary(t)
	root := t.TempDir()
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	plain := f.yaml(issuer, "gateway-enrollment", "groups", "owner", "", ca, enrolled.Token, "")
	plain = strings.Replace(plain, "lifetimes: {idle: 1h}", "lifetimes: {idle: 30m, max: 1h}", 1)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, "baxter.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)

	dir := filepath.Join(root, "agent")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	env := runTestEnv(root, f)
	gw := func(extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, dir, append(env, extra...), gwBin, args...)
	}
	if got := gw([]string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init"); got.code != 0 || got.err != "" {
		t.Fatalf("bx init: %+v", got)
	}

	review := policyPath(t, reviewPolicy)
	for _, lifetime := range []string{"2h", "never"} {
		got := gw(nil, "request", "--policy", review, "--lifetime", lifetime)
		if got.code != 1 || !strings.Contains(got.err, "invalid_lifetime") {
			t.Fatalf("excessive lifetime %s: %+v", lifetime, got)
		}
	}
	if got := gw(nil, "status", "--full"); got.code != 0 || !strings.Contains(got.out, "requests: 0\n") {
		t.Fatalf("refused request left state: %+v", got)
	}
	add := gw(nil, "request", "--policy", review)
	if add.code != 10 || !strings.Contains(add.out, "lifetime: 30m\n") || !strings.Contains(add.out, "max_lifetime: 1h\n") || !strings.Contains(add.out, "refresh: true") {
		t.Fatalf("lifetime: %+v", add)
	}
	link := extractCLIField(t, add.out, "approval_url: ")
	resp, err := ui.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(page), "30m Idle") || !strings.Contains(string(page), "1h max") {
		t.Fatal("approval page does not state both the idle and maximum lifetimes")
	}
	id := strings.TrimPrefix(link, f.uiOrigin+"/approve/")
	form := loadForm(t, ui, link, "/approve/"+id+"/continue")
	if body := submitForm(t, ui, f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
		t.Fatal("approval page did not confirm approval")
	}
	if got := gw(nil, "wait"); got.code != 0 {
		t.Fatalf("bx wait: %+v", got)
	}
	status := gw(nil, "intent", "list")
	if status.code != 0 || !strings.Contains(status.out, "max_lifetime=1h") || !strings.Contains(status.out, " deadline=") {
		t.Fatalf("bx intent list does not show the capped policy: %+v", status)
	}
	expires := extractTerm(t, status.out, "expires_at=")
	deadline := extractTerm(t, status.out, "deadline=")
	if d := deadline.Sub(expires); d != 30*time.Minute {
		t.Fatalf("deadline %v is %v after expiry %v, want 30m (1h maximum, 30m idle timeout)", deadline, d, expires)
	}
}

// extractTerm returns the RFC 3339 time after key on a gw output line.
func extractTerm(t *testing.T, out, key string) time.Time {
	t.Helper()
	_, rest, ok := strings.Cut(out, key)
	if !ok {
		t.Fatalf("output lacks %s: %q", key, out)
	}
	value, _, _ := strings.Cut(rest, " ")
	value, _, _ = strings.Cut(value, "\n")
	at, err := time.Parse(time.RFC3339, value)
	if err != nil {
		t.Fatalf("%s%s: %v", key, value, err)
	}
	return at
}
