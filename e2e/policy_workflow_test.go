//go:build e2e

package e2e_test

import (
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

func extractCLIField(t *testing.T, out, prefix string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if val, ok := strings.CutPrefix(line, prefix); ok {
			return strings.TrimSpace(val)
		}
	}
	t.Fatalf("missing %q in output:\n%s", prefix, out)
	return ""
}

func TestIntegrationPolicyWaitClearAndRevoke(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	plain := f.yaml(issuer, "gateway-enrollment", "groups", "owner", "", ca, enrolled.Token, "")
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

	env := runTestEnv(root, f)
	runGW := func(extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, append(slices.Clone(env), extra...), gwBin, args...)
	}

	// Enroll workspace.
	if got := runGW([]string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init"); got.code != 0 || got.err != "" {
		t.Fatalf("bx init: %+v", got)
	}

	// bx wait with no pending review says so and exits 1.
	if got := runGW(nil, "wait"); got.code != 1 || got.out != "" || !strings.Contains(got.err, "no pending review") {
		t.Fatalf("bx wait with no pending: %+v", got)
	}

	submit := func(src string) commandResult {
		t.Helper()
		got := runGW(nil, "request", "--policy", policyPath(t, src))
		if got.code != 10 || got.err != "" || !strings.Contains(got.out, "status: pending") {
			t.Fatalf("submit: %+v", got)
		}
		return got
	}
	check := func(want int, needle string, args ...string) commandResult {
		t.Helper()
		got := runGW(nil, args...)
		if got.code != want || !strings.Contains(got.out+got.err, needle) {
			t.Fatalf("bx %v: %+v, want exit %d and %q", args, got, want, needle)
		}
		return got
	}
	first := submit(reviewPolicy)
	url := extractCLIField(t, first.out, "approval_url: ")
	path := strings.TrimPrefix(url, f.uiOrigin)
	form := loadForm(t, ui, url, path+"/continue")

	// A retry shares one immutable review. A competing edit must never
	// enlarge what is approved under the old URL.
	retry := submit(reviewPolicy)
	if url != extractCLIField(t, retry.out, "approval_url: ") || extractCLIField(t, retry.out, "request_id: ") == extractCLIField(t, first.out, "request_id: ") {
		t.Fatalf("unexpected retry: %+v", retry)
	}
	check(1, "already waiting for review", "request", "--policy", policyPath(t, rawPolicy))
	if html := submitForm(t, ui, f.uiOrigin, form, http.StatusOK); !strings.Contains(html, "Access Approved") || strings.Contains(html, "raw-fixture") {
		t.Fatal("the approved policy changed")
	}
	check(0, "status: approved", "wait")
	for _, got := range []commandResult{first, retry} {
		check(0, "status: approved", "status", extractCLIField(t, got.out, "request_id: "))
	}
	id := extractCLIField(t, first.out, "intent_id: ")
	check(0, id, "intent", "list")
	check(0, "", "rm", "--all")
	check(0, id, "intent", "list")
	check(0, id, "intent", "rm", id)
	if got := check(0, "", "intent", "list"); strings.Contains(got.out, id) {
		t.Fatal("policy survived revocation")
	}

	canceled := submit(rawPolicy)
	check(0, "", "clear")
	check(1, "status: canceled", "status", extractCLIField(t, canceled.out, "request_id: "))
	declined := submit(rawPolicy)
	page := extractCLIField(t, declined.out, "approval_url: ")
	submitForm(t, ui, f.uiOrigin, loadForm(t, ui, page, strings.TrimPrefix(page, f.uiOrigin)+"/decline"), http.StatusOK)
	check(11, "status: declined", "wait")

	// Separate CLI processes can submit the same text at once. The server
	// coalesces them without losing either caller's receipt.
	results := make(chan commandResult, 2)
	file := policyPath(t, reviewPolicy)
	for range 2 {
		go func() { results <- runGW(nil, "request", "--policy", file) }()
	}
	a, b := <-results, <-results
	if a.code != 10 || b.code != 10 || extractCLIField(t, a.out, "request_id: ") == extractCLIField(t, b.out, "request_id: ") || extractCLIField(t, a.out, "approval_url: ") != extractCLIField(t, b.out, "approval_url: ") {
		t.Fatalf("concurrent policies: %+v %+v", a, b)
	}
	check(0, "", "clear")
}
