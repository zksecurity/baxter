//go:build e2e

package e2e_test

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

// TestIntegrationStoredSecrets runs bx against a SOPS-configured Baxter
// process, including restarts after human approval and deletion.
func TestIntegrationStoredSecrets(t *testing.T) {
	const (
		secretValue = "StoredE2EValueCanary 'quoted' λ"
		description = "StoredE2EDescription staging db"
	)
	gwBin := buildRunGW(t, t.TempDir())
	gatewayBin := buildGatewayBinary(t)
	root := t.TempDir()
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)

	ca := enrolled.Namespace(t, time.Now())

	const storePolicy = `allow() :- request("secret.store").
allow() :- request("secret.list").
approval() :- request("secret.redeem").
approval() :- request("secret.delete").`
	plain := f.yaml(issuer, "gateway-enrollment", "groups", "owner", storePolicy, ca, enrolled.Token, "")
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, "baxter.yaml")
	recipients := []string{testSymRecipient}
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), recipients, map[string]string{testSymRecipient: lifecyclePassphrase}))
	ui := pki.httpClient(t, "localhost")
	start := func() *gatewayProc {
		t.Helper()
		gateway := startGatewayProcess(t, gatewayBin, f, cfgPath, recipients, "")
		f.wait(t)
		ui.Jar, _ = cookiejar.New(nil)
		submitForm(t, ui, f.uiOrigin, loadForm(t, ui, f.uiOrigin+"/unlock", "/login"), http.StatusOK)
		unlock := loadForm(t, ui, f.uiOrigin+"/unlock", "/unlock")
		unlock.Fields.Set("passphrase", lifecyclePassphrase)
		submitForm(t, ui, f.uiOrigin, unlock, http.StatusOK)
		return gateway
	}
	gateway := start()
	restart := func() {
		t.Helper()
		gateway.stop()
		ui.CloseIdleConnections()
		gateway = start()
	}
	getPage := func(path string) string {
		t.Helper()
		resp, err := ui.Get(f.uiOrigin + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d", path, resp.StatusCode)
		}
		return string(body)
	}
	approve := func(addOut string) {
		t.Helper()
		link := extractCLIField(t, addOut, "approval_url: ")
		id := strings.TrimPrefix(link, f.uiOrigin+"/approve/")
		form := loadForm(t, ui, link, "/approve/"+id+"/continue")
		if body := submitForm(t, ui, f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
			t.Fatal("approval page did not confirm approval")
		}
	}

	env := runTestEnv(root, f)
	agent := func(name string) (func(stdin string, extra []string, args ...string) commandResult, string) {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		gw := func(stdin string, extra []string, args ...string) commandResult {
			t.Helper()
			return runCommandInput(t, dir, append(env, extra...), stdin, gwBin, args...)
		}
		got := gw("", []string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init")
		if got.code != 0 || got.err != "" {
			t.Fatalf("bx init %s: %+v", name, got)
		}
		return gw, extractCLIField(t, got.out, "name: ")
	}
	alpha, alphaName := agent("alpha")
	beta, _ := agent("beta")
	redeem := func(gw func(string, []string, ...string) commandResult, ref string) commandResult {
		t.Helper()
		got := gw("", []string{"SECRET=" + ref}, "run", "/bin/sh", "-c", `printf '%s' "$SECRET"`)
		if strings.Contains(got.err, secretValue) {
			t.Fatal("bx run printed the value on stderr")
		}
		return got
	}

	// Storage, discovery and redemption are independent operations.
	stored := alpha(secretValue+"\n", nil, "tokenize", "--name", "pg-username", "--description", description)
	if stored.code != 0 || stored.err != "" || !strings.HasPrefix(stored.out, "bxref:stored/") {
		t.Fatalf("bx tokenize: %+v", stored)
	}
	ref := strings.TrimSpace(stored.out)

	review := func(ref string) string {
		return policyPath(t, fmt.Sprintf(`allow() :- request("secret.redeem",%q).`, ref))
	}
	if got := redeem(alpha, ref); got.code != 4 || got.out != "" {
		t.Fatalf("storage unexpectedly authorized redemption: %+v", got)
	}
	initial := alpha("", nil, "request", "--policy", review(ref))
	if initial.code != 10 {
		t.Fatalf("initial review: %+v", initial)
	}
	approve(initial.out)
	if got := redeem(alpha, ref); got.code != 0 || got.out != secretValue {
		t.Fatalf("alpha redeem: %+v", got)
	}
	if got := alpha("", nil, "tokenize", "--list"); got.code != 0 || !strings.Contains(got.out, ref+" stored_by="+alphaName) ||
		!strings.Contains(got.out, `description: "`+description+`"`) || strings.Contains(got.out, secretValue) {
		t.Fatalf("alpha list: %+v", got)
	}

	// Without authorization the agent cannot tell whether a reference exists.
	if got := redeem(beta, ref); got.code != 4 || got.out != "" || !strings.Contains(got.err, "or no stored secret has it") {
		t.Fatalf("beta redeem without a grant: %+v", got)
	}
	if want := "bxref:stored/" + alphaName + "/pg-username"; ref != want {
		t.Fatalf("reference = %q, want %q", ref, want)
	}
	missing := "bxref:stored/" + alphaName + "/missing"
	if a, b := redeem(beta, ref), redeem(beta, missing); b.code != a.code || b.err != strings.ReplaceAll(a.err, ref, missing) {
		t.Fatalf("beta can tell a missing secret: %+v, %+v", a, b)
	}

	// A policy can name a future reference. Reviewing it does not fetch any value.
	wrong := beta("", nil, "request", "--policy", review(missing))
	if wrong.code != 10 {
		t.Fatalf("review for future reference: %+v", wrong)
	}
	if page := getPage(strings.TrimPrefix(extractCLIField(t, wrong.out, "approval_url: "), f.uiOrigin)); !strings.Contains(page, missing) || strings.Contains(page, secretValue) {
		t.Fatal("future reference not shown safely")
	}
	if got := beta("", nil, "clear"); got.code != 0 {
		t.Fatalf("bx clear: %+v", got)
	}

	// The human reviews the exact reference to be shared.
	add := beta("", nil, "request", "--policy", review(ref))
	if add.code != 10 {
		t.Fatalf("beta request: %+v", add)
	}
	page := getPage(strings.TrimPrefix(extractCLIField(t, add.out, "approval_url: "), f.uiOrigin))

	if strings.Contains(page, secretValue) {
		t.Fatal("approval leaked stored value")
	}
	for _, want := range []string{"secret.redeem", ref} {
		if !strings.Contains(page, want) {
			t.Fatalf("approval page lacks %q", want)
		}
	}
	approve(add.out)
	if got := beta("", nil, "wait"); got.code != 0 {
		t.Fatalf("beta bx wait: %+v", got)
	}
	if got := redeem(beta, ref); got.code != 0 || got.out != secretValue {
		t.Fatalf("beta redeem: %+v", got)
	}
	if got := beta("", nil, "tokenize", "--delete", ref); got.code != 1 || !strings.Contains(got.err, "bx request --policy") {
		t.Fatalf("beta delete without token:delete: %+v", got)
	}

	if got := beta("", nil, "intent", "rm", extractCLIField(t, add.out, "intent_id: ")); got.code != 0 {
		t.Fatalf("beta revoke: %+v", got)
	}
	if got := redeem(beta, ref); got.code != 4 {
		t.Fatalf("beta redeem after bx rm: %+v", got)
	}

	// The Stored Secrets page lists it without the value.
	secrets := getPage("/secrets")
	for _, want := range []string{ref, description, "Disable " + ref} {
		if !strings.Contains(secrets, want) {
			t.Fatalf("Stored Secrets page lacks %q", want)
		}
	}
	if strings.Contains(secrets, "/secrets/delete") || strings.Contains(secrets, ">Action<") {
		t.Fatal("unexpected action or deletion control")
	}
	if strings.Contains(secrets, secretValue) || strings.Contains(secrets, "StoredE2EValueCanary") {
		t.Fatal("Stored Secrets page holds the value")
	}

	// Blocking a client retires its enrollments. Use the client and CSRF
	// fields from the toggle to revoke grants while keeping alpha enrolled.
	client := loadForm(t, ui, f.uiOrigin+"/", "/clients/block")
	submitForm(t, ui, f.uiOrigin, uiForm{Action: "/revoke/client", Fields: client.Fields}, http.StatusOK)
	if got := redeem(alpha, ref); got.code != 4 || !strings.Contains(got.err, "or no stored secret has it") {
		t.Fatalf("alpha redeem after client revocation: %+v", got)
	}
	if !strings.Contains(getPage("/secrets"), ref) {
		t.Fatal("client revocation deleted the stored secret")
	}

	readd := alpha("", nil, "request", "--policy", review(ref))
	if readd.code != 10 {
		t.Fatalf("alpha re-request: %+v", readd)
	}
	approve(readd.out)
	if got := redeem(alpha, ref); got.code != 0 || got.out != secretValue {
		t.Fatalf("alpha redeem after approval: %+v", got)
	}

	// Only alpha's human approval should return after a real restart.
	restart()
	if got := redeem(alpha, ref); got.code != 0 || got.out != secretValue {
		t.Fatal("human-approved redemption failed after restart")
	}
	if got := redeem(beta, ref); got.code != 4 {
		t.Fatal("released access returned after restart")
	}
	if got := alpha("", nil, "tokenize", "--delete", ref); got.code == 0 {
		t.Fatal("creator delete access returned after restart")
	}

	// Turning off the reference ends outstanding access and hides it even
	// from its creator. A restart must not undo the administrator's choice.
	toggle := func(action string) {
		t.Helper()
		form := loadForm(t, ui, f.uiOrigin+"/secrets", "/secrets/"+action)
		if form.Fields.Get("creator_id") == "" || form.Fields.Get("csrf_token") == "" || form.Fields.Get("ref") != ref {
			t.Fatal("invalid credential switch")
		}
		submitForm(t, ui, f.uiOrigin, form, http.StatusOK)
	}
	toggle("disable")
	hidden := func() {
		t.Helper()
		if got := redeem(alpha, ref); got.code != 4 || !strings.Contains(got.err, "or no stored secret has it") {
			t.Fatal("disabled reference was accessible or revealed its state")
		}
		if got := alpha("", nil, "tokenize", "--list"); got.code != 0 || strings.Contains(got.out, ref) {
			t.Fatal("creator can see disabled credential")
		}
	}
	hidden()
	restart()
	hidden()
	toggle("enable")
	if got := redeem(alpha, ref); got.code != 0 || got.out != secretValue {
		t.Fatal("original reference unavailable after enabling")
	}
	if got := redeem(beta, ref); got.code != 4 {
		t.Fatal("enabling the credential restored a revoked approval")
	}

	// An approved agent can still use bx tokenize --delete.
	del := alpha("", nil, "request", "--policy", policyPath(t, fmt.Sprintf(`allow() :- request("secret.delete",%q).`, ref)))
	if del.code != 10 {
		t.Fatal("missing delete review")
	}
	approve(del.out)
	if got := alpha("", nil, "tokenize", "--delete", ref); got.code != 0 {
		t.Fatalf("approved deletion failed: %s", got.err)
	}
	if strings.Contains(getPage("/secrets"), ref) {
		t.Fatal("deleted credential is still listed")
	}

	restart()
	// Old approvals can never authorize a replacement value.
	if got := alpha("replacement", nil, "tokenize", "--name", "pg-username"); got.code == 0 || got.out != "" || !strings.Contains(got.err, "already used") {
		t.Fatalf("reused a deleted name or lost conflict diagnostic: %+v", got)
	}
	if got := alpha("next", nil, "tokenize", "--name=pg-password"); got.code != 0 || got.out != "bxref:stored/"+alphaName+"/pg-password\n" {
		t.Fatalf("next reference: %+v", got)
	}
	if got := redeem(alpha, ref); got.code != 4 || !strings.Contains(got.err, "or no stored secret has it") {
		t.Fatal("deleted secret returned after restart")
	}
}

// runCommandInput runs name with stdin as its standard input.
func runCommandInput(t *testing.T, dir string, env []string, stdin, name string, args ...string) commandResult {
	t.Helper()
	var out, stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), name, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, &out, &stderr
	cmd.Stdin = strings.NewReader(stdin)
	if err := cmd.Run(); err != nil && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() < 0) {
		t.Fatalf("run tool: %v", err)
	}
	return commandResult{out.String(), stderr.String(), cmd.ProcessState.ExitCode()}
}
