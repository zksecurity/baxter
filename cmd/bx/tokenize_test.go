package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/testfixture/quictest"
	"github.com/zksecurity/baxter/internal/testfixture/sshtest"

	"github.com/zksecurity/baxter/internal/agenthttp"
	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/gwclient"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/tlsutil"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

func TestTokenizeOfflineUsageAndValidation(t *testing.T) {
	emptyEnv := func(string) string { return "" }

	for _, argv := range [][]string{
		{"tokenize", "--help"},
		{"tokenize", "-h"},
		{"help", "tokenize"},
	} {
		var out, errOut bytes.Buffer
		code := runWithOptions(t.Context(), argv, cliOptions{
			getenv: emptyEnv,
			stdin:  strings.NewReader(""),
			stdout: &out,
			stderr: &errOut,
			nowFn:  time.Now,
		})
		if code != exitOK || out.Len() == 0 || errOut.Len() != 0 {
			t.Fatalf("gw %v: code=%d stdout=%q stderr=%q", argv, code, out.String(), errOut.String())
		}
		if !strings.Contains(out.String(), "--name <name>") || !strings.Contains(out.String(), "bxref:stored/<agent>/<name>") ||
			!strings.Contains(out.String(), "--description <text>") || !strings.Contains(out.String(), "--list") {
			t.Fatalf("gw %v usage output = %q", argv, out.String())
		}
	}

	hex32 := strings.Repeat("a", 32)
	usageCases := []struct {
		args  []string
		stdin string
	}{
		{[]string{"tokenize", "--unknown-RAW_SENTINEL"}, "ok"},
		{[]string{"tokenize", "--name"}, "ok"},
		{[]string{"tokenize", "--name="}, "ok"},
		{[]string{"tokenize"}, "ok"},
		{[]string{"tokenize", "--description", "no name"}, "ok"},
		{[]string{"tokenize", "--name=db-pass", "--name", "other"}, "ok"},
		{[]string{"tokenize", "--list", "--name=db-pass"}, "ok"},
		{[]string{"tokenize", "--name", "123"}, "ok"},
		{[]string{"tokenize", "--name", "other-agent/db-pass"}, "ok"},
		{[]string{"tokenize", "--name", "INVALID_RAW_SENTINEL"}, "ok"},
		{[]string{"tokenize", "positional-RAW_SENTINEL"}, "ok"},
		{[]string{"tokenize", "--all"}, "ok"},
		{[]string{"tokenize", "--delete"}, ""},
		{[]string{"tokenize", "--delete="}, ""},
		{[]string{"tokenize", "--delete", "--name", "foo", "bxref:stored/" + hex32}, ""},
		{[]string{"tokenize", "--delete", "--all", "bxref:stored/" + hex32}, ""},
		{[]string{"tokenize", "--delete", "bxref:stored/foo-" + hex32}, ""},
		{[]string{"tokenize", "--delete", "foo-" + hex32}, ""},
		// The full reference is the only handle: no bare id, no old prefix.
		{[]string{"tokenize", "--delete", hex32}, ""},
		{[]string{"tokenize", "--delete", "bxref:own/" + hex32}, ""},
		{[]string{"tokenize", "--delete", "--description", "x", "bxref:stored/" + hex32}, ""},
		{[]string{"tokenize", "--list", "bxref:stored/" + hex32}, ""},
		{[]string{"tokenize", "--list", "--delete", "--all"}, ""},
		{[]string{"tokenize", "--list", "--description", "x"}, ""},
		{[]string{"tokenize", "--description"}, "ok"},
		{[]string{"tokenize", "--description", "a", "--description", "b"}, "ok"},
		{[]string{"tokenize", "--name", "test", "--description", "line\nRAW_SENTINEL"}, "ok"},
		{[]string{"tokenize", "--name", "test", "--description", "bidi \u202e RAW_SENTINEL"}, "ok"},
		{[]string{"tokenize", "--name", "test", "--description", strings.Repeat("RAW_SENTINEL", 20)}, "ok"},
		{[]string{"tokenize", "--delete", "not-a-ref-RAW_SENTINEL"}, ""},
		{[]string{"tokenize", "--name", "db-pass"}, ""},
		{[]string{"tokenize", "--name", "db-pass"}, "\n"},
		{[]string{"tokenize", "--name", "db-pass"}, "\r\n"},
		{[]string{"tokenize", "--name", "db-pass"}, strings.Repeat("a", secretpolicy.MaxStoredValueBytes+1)},
		{[]string{"tokenize", "--name", "db-pass"}, strings.Repeat("a", secretpolicy.MaxStoredValueBytes+1) + "\n"},
		{[]string{"tokenize", "--name", "db-pass"}, strings.Repeat("a", secretpolicy.MaxStoredValueBytes) + "\n\n"},
		{[]string{"tokenize", "--name", "db-pass"}, "bad\xffutf8"},
		{[]string{"tokenize", "--name", "db-pass"}, "has\x00nul"},
	}
	for _, tc := range usageCases {
		var out, errOut bytes.Buffer
		code := runWithOptions(t.Context(), tc.args, cliOptions{
			getenv: emptyEnv,
			stdin:  strings.NewReader(tc.stdin),
			stdout: &out,
			stderr: &errOut,
			nowFn:  time.Now,
		})
		if code != exitUsage || out.Len() != 0 || errOut.Len() == 0 {
			t.Fatalf("gw %v (stdin %dB): code=%d stdout=%q stderr=%q", tc.args, len(tc.stdin), code, out.String(), errOut.String())
		}
		if strings.Contains(errOut.String(), "RAW_SENTINEL") {
			t.Fatalf("gw %v echoed raw input: %q", tc.args, errOut.String())
		}
	}
}

func TestTokenizeValidatesNameBeforeReading(t *testing.T) {
	for _, args := range [][]string{{"tokenize"}, {"tokenize", "--name", "agent/db"}, {"tokenize", "--name=1"}} {
		stdin := strings.NewReader("unread")
		var stdout, stderr bytes.Buffer
		code := runWithOptions(t.Context(), args, cliOptions{
			getenv: func(string) string { return "" }, stdin: stdin, stdout: &stdout, stderr: &stderr, nowFn: time.Now,
		})
		if code != exitUsage || stdin.Len() != len("unread") || stdout.Len() != 0 || !strings.Contains(stderr.String(), "name") {
			t.Fatalf("%v: expected name error before reading stdin, got %d %q", args, code, stderr.String())
		}
	}
}

func TestTokenizeRefusesTTYStdin(t *testing.T) {
	master, slave, err := sshtest.OpenPTY()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()

	var out, errOut bytes.Buffer
	code := runWithOptions(t.Context(), []string{"tokenize", "--name", "db-pass"}, cliOptions{
		getenv: func(string) string { return "" },
		stdin:  slave,
		stdout: &out,
		stderr: &errOut,
		nowFn:  time.Now,
	})
	if code != exitUsage || out.Len() != 0 || !strings.Contains(errOut.String(), "terminal") {
		t.Fatalf("TTY stdin: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}

func TestLaunchAndTokenizeErrorsNeverEchoRawTransportText(t *testing.T) {
	const secretCanary = "super-secret-transport-text-12345"
	rawTransport := &url.Error{Op: "Post", URL: "https://gw.example/" + secretCanary, Err: errors.New(secretCanary)}

	var stderr bytes.Buffer
	printTokenizeError(&stderr, rawTransport)
	if strings.Contains(stderr.String(), secretCanary) || !strings.Contains(stderr.String(), "could not reach Baxter") {
		t.Fatalf("printTokenizeError = %q, want fixed transport message without canary", stderr.String())
	}

	stderr.Reset()
	launchFailure(&stderr, "bx run", &exec.Error{Name: secretCanary, Err: errors.New(secretCanary)})
	if strings.Contains(stderr.String(), secretCanary) || !strings.Contains(stderr.String(), "could not execute program") {
		t.Fatalf("launchFailure = %q, want fixed exec message without canary", stderr.String())
	}
}

func TestTokenizeEndToEndRoundTripIsolationAndNoDiskOrLogLeak(t *testing.T) {
	const (
		bootstrapToken = "gwc_tokenize_e2e_bootstrap_token_0123456789___A"
		secretCanary   = "TokenizeE2ECanary-4b8e21 with 'quotes'\nand unicode λ"
		// A description with a quote and non-ASCII text, never logged.
		descriptionCanary = `DescriptionCanary "prod" λ-db password`
	)

	root := t.TempDir()
	gw := buildAWSFixtureGW(t, root)

	now := time.Now().UTC()
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	pinPath := filepath.Join(root, "server.pem")
	if err := os.WriteFile(pinPath, srvPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Database:      enrolled.Database(),
		Instance:      "tokenize-e2e",
		AgentIdentity: enrolled.Namespace(t, now),
		Clients: map[string]config.ClientConfig{
			"agent-client": {Policy: `allow() :- request("secret.store").
allow() :- request("secret.list").
allow() :- request("secret.redeem", Ref), matches(Ref,"bxref:stored/{agent}/.*").
allow() :- request("secret.delete", Ref), matches(Ref,"bxref:stored/{agent}/.*").
approval() :- request("secret.redeem").
approval() :- request("secret.delete").`, TokenHash: config.HashClientToken(bootstrapToken), MaxSessions: 4},
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))},
		},
		Owner: "alice",
	}
	cfg.Tokenize.EncryptionKey = enrolled.TokenizeKey

	var logBuf bytes.Buffer
	audit := auditlog.New(&logBuf, 128)
	mgr, err := credservice.NewUnlocked(cfg, audit)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ln := quictest.Listen(t)
	tlsCfg, err := tlsutil.AgentServerConfig(tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}, mgr.AgentTLSOptions())
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + ln.LocalAddr().String()
	quictest.Serve(t, ln, tlsCfg, agenthttp.New(mgr, audit), nil)

	workA := filepath.Join(root, "work-a")
	workB := filepath.Join(root, "work-b")
	for _, dir := range []string{workA, workB} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	baseEnv := func(dir string, extra ...string) []string {
		env := append(awsFixtureEnv(dir, "/usr/bin:/bin"),
			gwclient.EnvOrigin+"="+origin,
			gwclient.EnvServerCert+"="+pinPath,
		)
		return append(env, extra...)
	}

	runGW := func(dir string, env []string, args []string, stdin string) (string, string, exitCode) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), gw, args...)
		cmd.Dir = dir
		cmd.Env = env
		cmd.Stdin = strings.NewReader(stdin)
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		code := exitOK
		if err != nil {
			if !strings.Contains(err.Error(), "exit status") {
				t.Fatalf("exec gw %v: %v", args, err)
			}
			code = exitCode(err.(*exec.ExitError).ExitCode())
		}
		return out.String(), errOut.String(), code
	}

	// Enroll identity A and identity B.
	var ownerName string
	for _, item := range []struct {
		dir, name string
	}{{workA, "alpha"}, {workB, "beta"}} {
		out, errOut, code := runGW(item.dir, withGWDir(baseEnv(item.dir, gwclient.EnvClientToken+"="+bootstrapToken), item.dir), []string{"init"}, "")
		if code != 0 {
			t.Fatalf("bx init (%s) failed: code=%d stdout=%q stderr=%q", item.name, code, out, errOut)
		}
		if item.dir == workA {
			ownerName = initOutputName(t, out)
		}
	}

	// Identity A tokenizes a secret with a single trailing newline (like `echo $X | bx tokenize --name db-pass`):
	// exactly one trailing \n is stripped; internal newline and Unicode are preserved.
	tokOut, tokErr, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--description", descriptionCanary, "--name", "db-pass"}, secretCanary+"\n")
	if code != 0 || tokErr != "" {
		t.Fatalf("bx tokenize failed: code=%d stdout=%q stderr=%q", code, tokOut, tokErr)
	}
	ref := strings.TrimSuffix(tokOut, "\n")
	storedID, err := secretpolicy.ParseStoredRef(ref)
	if err != nil || storedID != ownerName+"/db-pass" {
		t.Fatalf("unexpected tokenize ref: %q", ref)
	}
	if strings.Contains(tokOut, secretCanary) {
		t.Fatal("bx tokenize printed the secret value")
	}

	// The same name cannot overwrite the stored value.
	if out, diagnostic, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--name", "db-pass"}, "rejected"); code != exitError || out != "" || !strings.Contains(diagnostic, "already used") || strings.Contains(diagnostic, "rejected") {
		t.Fatalf("duplicate name: code=%d, stderr=%q", code, diagnostic)
	}
	if _, _, code := runGW(workA, baseEnv(workA, "MY_SECRET=bxref:stored/db-pass/"+storedID),
		[]string{"run", "/bin/sh", "-c", "exit 0"}, ""); code != exitUsage {
		t.Fatalf("bx run with an extra path segment: code=%d, want %d", code, exitUsage)
	}

	// Creating a reference confers no extra access.
	listOut, listErr, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--list"}, "")
	for _, want := range []string{
		"stored_secrets: 1\n", "  " + ref + " stored_by=" + ownerName + " size=" + strconv.Itoa(len(secretCanary)) + " created_at=",
		"    description: " + strconv.Quote(descriptionCanary) + "\n",
	} {
		if code != 0 || listErr != "" || !strings.Contains(listOut, want) {
			t.Fatalf("bx tokenize --list lacks %q: code=%d stdout=%q stderr=%q", want, code, listOut, listErr)
		}
	}
	if strings.Contains(listOut, secretCanary) || strings.Contains(listOut, "last_used_at=") {
		t.Fatalf("bx tokenize --list: %q", listOut)
	}
	if strings.Contains(listOut, "grant_id=") {
		t.Errorf("created grants implicitly: %s", listOut)
	}
	// Identity A redeems the reference in bx run; argv ref passes through literally.
	runOut, runErr, code := runGW(workA, baseEnv(workA, "MY_SECRET="+ref),
		[]string{"run", "/bin/sh", "-c", `test "$1" = "$2" && printf '%s' "$MY_SECRET"`, "sh", ref, ref}, "")
	if code != 0 || runErr != "" || runOut != secretCanary {
		t.Fatalf("bx run round trip: code=%d stdout=%q stderr=%q", code, runOut, runErr)
	}
	if listOut, _, _ := runGW(workA, baseEnv(workA), []string{"tokenize", "--list"}, ""); !strings.Contains(listOut, " last_used_at=") {
		t.Fatalf("bx tokenize --list after a redemption: %q", listOut)
	}

	// Trailing \r\n strips one \r\n; double \n\n preserves one \n; exact 64 KiB + \r\n fits.
	for _, tc := range []struct {
		name  string
		stdin string
		want  string
	}{
		{"crlf", "crlf-secret\r\n", "crlf-secret"},
		{"double-nl", "keep-one-nl\n\n", "keep-one-nl\n"},
		{"exact-64k-crlf", strings.Repeat("Z", secretpolicy.MaxStoredValueBytes) + "\r\n", strings.Repeat("Z", secretpolicy.MaxStoredValueBytes)},
	} {
		out, errOut, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--name=" + tc.name}, tc.stdin)
		if code != 0 || errOut != "" {
			t.Fatalf("tokenize %s failed: code=%d stderr=%q", tc.name, code, errOut)
		}
		r := strings.TrimSpace(out)
		got, gotErr, code := runGW(workA, baseEnv(workA, "VAL="+r), []string{"run", "/bin/sh", "-c", `printf '%s' "$VAL"`}, "")
		if code != 0 || gotErr != "" || got != tc.want {
			t.Fatalf("round trip %s: code=%d got=%dB want=%dB stderr=%q", tc.name, code, len(got), len(tc.want), gotErr)
		}
		if _, delErr, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--delete", r}, ""); code != 0 || delErr != "" {
			t.Fatalf("delete %s (%q): code=%d stderr=%q", tc.name, r, code, delErr)
		}
	}

	// Identity A can redeem the same reference again (reusable, no budget).
	runOut2, runErr2, code := runGW(workA, baseEnv(workA, "MY_SECRET="+ref),
		[]string{"run", "/bin/sh", "-c", `printf '%s' "$MY_SECRET"`}, "")
	if code != 0 || runErr2 != "" || runOut2 != secretCanary {
		t.Fatalf("second bx run round trip: code=%d stdout=%q stderr=%q", code, runOut2, runErr2)
	}

	// Neither redeem nor delete for a different identity is automatic.
	bOut, bErr, code := runGW(workB, baseEnv(workB, "MY_SECRET="+ref),
		[]string{"run", "/bin/sh", "-c", `printf 'should-not-run'`}, "")
	if code != 4 || bOut != "" || !strings.Contains(bErr, `"MY_SECRET"`) || strings.Contains(bErr, secretCanary) ||
		!strings.Contains(bErr, "bx request --policy") {
		t.Fatalf("other identity redeem: code=%d stdout=%q stderr=%q", code, bOut, bErr)
	}
	_, bDelErr, code := runGW(workB, baseEnv(workB), []string{"tokenize", "--delete", ref}, "")
	if code != 1 || !strings.Contains(bDelErr, "you have no token:delete grant on this reference, or no stored secret has it") || !strings.Contains(bDelErr, "bx request --policy") {
		t.Fatalf("other identity delete: code=%d stderr=%q", code, bDelErr)
	}
	// B's --delete --all deletes only what B holds token:delete on: nothing.
	if _, delAllErr, code := runGW(workB, baseEnv(workB), []string{"tokenize", "--delete", "--all"}, ""); code != 0 || delAllErr != "" {
		t.Fatalf("other identity --delete --all: code=%d stderr=%q", code, delAllErr)
	}
	// B does not see A's secret in its list.
	if out, _, code := runGW(workB, baseEnv(workB), []string{"tokenize", "--list"}, ""); code != 0 || out != "stored_secrets: 0\n" {
		t.Fatalf("other identity list: code=%d stdout=%q", code, out)
	}
	if out, _, code := runGW(workA, baseEnv(workA, "MY_SECRET="+ref), []string{"run", "/bin/sh", "-c", `printf '%s' "$MY_SECRET"`}, ""); code != 0 || out != secretCanary {
		t.Fatalf("B's attempts touched A's secret: code=%d", code)
	}

	// Embedded docs topic is served.
	docsOut, docsErr, code := runGW(workA, baseEnv(workA), []string{"docs", "tokenize"}, "")
	if code != 0 || docsErr != "" || !strings.Contains(docsOut, "bxref:stored/") {
		t.Fatalf("bx docs tokenize: code=%d stderr=%q", code, docsErr)
	}

	// Check the workspaces and the enrollment namespace for plaintext.
	for _, scanRoot := range []string{workA, workB, cfg.AgentIdentity.NameStateDir} {
		err := filepath.WalkDir(scanRoot, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			if bytes.Contains(data, []byte(secretCanary)) || bytes.Contains(data, []byte("TokenizeE2ECanary")) {
				t.Errorf("secret value written to disk at %s", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	// Identity A deletes the secret; subsequent bx run fails unless BX_ALLOW_MISSING=1.
	delOut, delErr, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--delete=" + ref}, "")
	if code != 0 || delOut != "" || delErr != "" {
		t.Fatalf("bx tokenize --delete=<ref>: code=%d stdout=%q stderr=%q", code, delOut, delErr)
	}
	_, afterDelErr, code := runGW(workA, baseEnv(workA, "MY_SECRET="+ref),
		[]string{"run", "/bin/sh", "-c", `printf 'should-not-run'`}, "")
	if code != 4 || !strings.Contains(afterDelErr, `"MY_SECRET"`) || !strings.Contains(afterDelErr, "or no stored secret has it") {
		t.Fatalf("post-delete bx run: code=%d stderr=%q", code, afterDelErr)
	}
	allowOut, allowErr, code := runGW(workA, baseEnv(workA, "MY_SECRET="+ref, gwclient.EnvAllowMissing+"=1"),
		[]string{"run", "/bin/sh", "-c", `test "${MY_SECRET+set}" = "" && printf 'omitted'`}, "")
	if code != 0 || allowErr != "" || allowOut != "omitted" {
		t.Fatalf("post-delete allow_missing bx run: code=%d stdout=%q stderr=%q", code, allowOut, allowErr)
	}
	// Deleted references must disappear from the catalog.
	if statusOut, _, _ := runGW(workA, baseEnv(workA), []string{"tokenize", "--list"}, ""); strings.Contains(statusOut, ref) {
		t.Fatalf("grants on a deleted secret remain: %q", statusOut)
	}

	// Multi-ref delete continues deleting remaining refs even when an earlier ref is missing.
	refStayOut, _, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--name", "example-0"}, "second-val")
	if code != 0 {
		t.Fatalf("tokenize second failed: %d", code)
	}
	refStay := strings.TrimSpace(refStayOut)
	missingRef := "bxref:stored/" + strings.Repeat("0", 32)
	_, multiErr, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--delete", missingRef, refStay}, "")
	if code != 1 || !strings.Contains(multiErr, "or no stored secret has it") {
		t.Fatalf("multi-ref delete with missing first: code=%d stderr=%q", code, multiErr)
	}
	if _, _, code := runGW(workA, baseEnv(workA, "S="+refStay), []string{"run", "/bin/sh", "-c", "exit 0"}, ""); code != 4 {
		t.Fatalf("expected %q to be deleted despite earlier 404, got code=%d", refStay, code)
	}

	// Store two secrets and remove both with --delete --all.
	ref1Out, _, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--name", "example-1"}, "first-ephemeral")
	if code != 0 {
		t.Fatalf("tokenize first failed: %d", code)
	}
	ref2Out, _, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--name", "example-2"}, "second-ephemeral")
	if code != 0 {
		t.Fatalf("tokenize second failed: %d", code)
	}
	if _, delAllErr, code := runGW(workA, baseEnv(workA), []string{"tokenize", "--delete", "--all"}, ""); code != 0 || delAllErr != "" {
		t.Fatalf("tokenize --delete --all: code=%d stderr=%q", code, delAllErr)
	}
	for _, gone := range []string{strings.TrimSpace(ref1Out), strings.TrimSpace(ref2Out)} {
		if _, _, code := runGW(workA, baseEnv(workA, "S="+gone), []string{"run", "/bin/sh", "-c", "exit 0"}, ""); code != 4 {
			t.Fatalf("expected ref %q to be deleted by --delete --all, got code=%d", gone, code)
		}
	}

	// bx tokenize emits a safe diagnostic and never echoes the stdin secret value on failure.
	var scrubErr bytes.Buffer
	scrubCode := runWithOptions(t.Context(), []string{"tokenize", "--name", "db-pass"}, cliOptions{
		cwd:    workA,
		getenv: func(string) string { return "" },
		stdin:  strings.NewReader(secretCanary + "\n"),
		stdout: &bytes.Buffer{},
		stderr: &scrubErr,
		nowFn:  time.Now,
	})
	if scrubCode != exitError || strings.Contains(scrubErr.String(), secretCanary) || strings.TrimSpace(scrubErr.String()) == "" {
		t.Fatalf("bx tokenize error diagnostic unsafe: code=%d stderr=%q", scrubCode, scrubErr.String())
	}

	// A response can reach the client before the handler finishes logging.
	// Drain all producers before inspecting the complete audit output.
	if err := mgr.Close(); err != nil {
		t.Fatal(err)
	}
	// Baxter logs and the audit tail never hold the value or the
	// description (agent-supplied, display-only); the reference is logged
	// on purpose, with its owner.
	for _, forbidden := range []string{secretCanary, "TokenizeE2ECanary", descriptionCanary, "DescriptionCanary"} {
		if strings.Contains(logBuf.String(), forbidden) {
			t.Fatalf("Baxter log leaked %q:\n%s", forbidden, logBuf.String())
		}
	}
	for _, entry := range audit.Tail() {
		for _, attr := range entry.Attrs {
			if strings.Contains(attr.Value, "TokenizeE2ECanary") || strings.Contains(attr.Value, "DescriptionCanary") {
				t.Fatalf("audit tail leaked %q in %+v", attr.Value, entry)
			}
		}
	}
	if !strings.Contains(logBuf.String(), `"msg":"secret_stored"`) || !strings.Contains(logBuf.String(), `"ref":"`+storedID+`"`) {
		t.Fatalf("Baxter log lacks the stored secret's reference:\n%s", logBuf.String())
	}
}
