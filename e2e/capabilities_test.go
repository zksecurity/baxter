//go:build e2e

package e2e_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/testfixture/agekey"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

func TestIntegrationCapabilitiesAndPerClientPolicy(t *testing.T) {
	root := t.TempDir()
	alphaWork := filepath.Join(root, "alpha")
	sigmaWork := filepath.Join(root, "sigma")
	otherWork := filepath.Join(root, "other")
	for _, d := range []string{alphaWork, sigmaWork, otherWork} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	_, ghOrigin := startTypedGitHub(t, pki)
	f.githubOrigin = ghOrigin
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	const (
		alphaTok = "gwc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ"
		sigmaTok = "gwc_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBQ"
		otherTok = "gwc_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCQ"
	)

	plain := f.yaml(issuer, "gateway-enrollment", "groups", "owner", "", ca, alphaTok, "")
	plain = strings.Replace(plain, "  token: ghp_enrollment_fixture", fmt.Sprintf("  token: %q", githubToken), 1)
	plain = strings.Replace(plain, "clients:\n  test-agent:", fmt.Sprintf(`clients:
  other:
    token-hash: %q
    policy: 'deny() :- request(_).'
  sigma:
    token-hash: %q
    policy: 'approval() :- request("secret.raw","raw-fixture").'
  alpha:`, config.HashClientToken(otherTok), config.HashClientToken(sigmaTok)), 1)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatalf("ParseStrict: %v\n%s", err, plain)
	}
	cfgPath := filepath.Join(root, "baxter.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)

	baseEnv := runTestEnv(root, f)
	runGW := func(workDir string, extra []string, args ...string) commandResult {
		t.Helper()
		env := append(slices.Clone(baseEnv), "BX_DIR="+filepath.Join(workDir, ".bx"))
		return runCommand(t, workDir, append(env, extra...), gwBin, args...)
	}

	// Enroll all three clients.
	if got := runGW(alphaWork, []string{"BX_CLIENT_TOKEN=" + alphaTok}, "init"); got.code != 0 || got.err != "" {
		t.Fatalf("alpha init: %+v", got)
	}
	sigmaInit := runGW(sigmaWork, []string{"BX_CLIENT_TOKEN=" + sigmaTok}, "init")
	if sigmaInit.code != 0 || sigmaInit.err != "" {
		t.Fatalf("sigma init: %+v", sigmaInit)
	}
	sigmaAgent := extractCLIField(t, sigmaInit.out, "name: ")
	if got := runGW(otherWork, []string{"BX_CLIENT_TOKEN=" + otherTok}, "init"); got.code != 0 || got.err != "" {
		t.Fatalf("other init: %+v", got)
	}

	for _, tc := range []struct {
		dir, client, rule string
		withCatalog       bool
	}{
		{alphaWork, "alpha", "baxter.catalog", true}, {sigmaWork, "sigma", "secret.raw", false}, {otherWork, "other", "deny()", false},
	} {
		got := runGW(tc.dir, nil, "caps", "--full", "--json")
		var caps struct {
			Client, Policy string
			Secrets        []json.RawMessage
		}
		if got.code != 0 || json.Unmarshal([]byte(got.out), &caps) != nil || caps.Client != tc.client || !strings.Contains(caps.Policy, tc.rule) || (len(caps.Secrets) > 0) != tc.withCatalog {
			t.Fatalf("%s: catalog or policy mismatch, exit=%d, secrets=%d, err=%s", tc.client, got.code, len(caps.Secrets), got.err)
		}
		for _, sensitive := range []string{githubToken, alphaTok, sigmaTok, otherTok, "test-only-raw-secret", "test-only-review-secret"} {
			if strings.Contains(got.out, sensitive) {
				t.Fatalf("credentials in %s catalog", tc.client)
			}
		}
	}
	req := runGW(sigmaWork, nil, "request", "--policy", policyPath(t, rawPolicy))
	if req.code != 10 {
		t.Fatalf("sigma review: %+v", req)
	}
	link := extractCLIField(t, req.out, "approval_url: ")
	html := submitForm(t, ui, f.uiOrigin, loadForm(t, ui, link, strings.TrimPrefix(link, f.uiOrigin)+"/continue"), http.StatusOK)
	if !strings.Contains(html, sigmaAgent) || !strings.Contains(html, "secret.raw") || strings.Contains(html, "test-only-raw-secret") {
		t.Fatal("raw review is incomplete or disclosed a value")
	}
	if wait := runGW(sigmaWork, nil, "wait"); wait.code != 0 {
		t.Fatalf("wait: %+v", wait)
	}
	if req := runGW(otherWork, nil, "request", "--policy", policyPath(t, rawPolicy)); req.code != 1 || strings.Contains(req.out, "approval_url") {
		t.Fatalf("client with no review permission: %+v", req)
	}
}
