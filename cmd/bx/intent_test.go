package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/testfixture/quictest"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/gwclient"
	"github.com/zksecurity/baxter/internal/namestore"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
	"github.com/zksecurity/baxter/internal/tlsutil"
)

func TestBXIntentCLIWorkflow(t *testing.T) {
	decSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		t.Error("a submission alone should not invoke the model")
	}))
	defer decSrv.Close()

	baseNow := time.Now().UTC().Truncate(time.Second)
	dir := t.TempDir()
	nsDir := filepath.Join(dir, "ns")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := agentpki.GenerateCA("intent-cli-test CA", baseNow, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvTLSCert, srvCertPEM := quictest.Certificate(t)
	pinFile := filepath.Join(dir, "server.crt")
	if err := os.WriteFile(pinFile, srvCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	rawLn := quictest.Listen(t)
	origin := "https://" + rawLn.LocalAddr().String()
	token := enrolled.Token
	cfg := &config.Config{
		Database: enrolled.Database(),
		Instance: "gw1",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1",
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{
				Idle: new(config.Lifetime(1 * time.Hour)),
				Max:  new(config.Lifetime(8 * time.Hour)),
			},
		},
		Owner: "alice", PolicyAgent: &config.PolicyAgentConfig{Intents: true, DeciderPolicy: config.DeciderPolicy{Endpoint: decSrv.URL + "/v1/responses"}, APIKey: secret.New("fixture")},
		Clients: map[string]config.ClientConfig{
			"cli-client": {Policy: `auto() :- request("gh.read"). approval() :- request("gh.read").`, TokenHash: config.HashClientToken(token)},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir:    nsDir,
			NamespaceID:     rep.NamespaceID,
			CACert:          string(ca.CertPEM),
			CAKey:           string(ca.KeyPEM),
			CertLifetime:    config.Duration(7 * 24 * time.Hour),
			MaxIdentityAge:  config.Duration(30 * 24 * time.Hour),
			EnrollRateLimit: 100,
		},
	}

	mgr, err := credservice.NewUnlocked(
		cfg,
		auditlog.New(io.Discard, 50),
		credservice.WithGitHubRepoResolver(githubrepo.Resolve),
		credservice.WithDeciderHTTPClient(decSrv.Client()),
	)
	if err != nil {
		_ = rawLn.Close()
		t.Fatal(err)
	}
	defer mgr.Close()

	tlsCfg, err := tlsutil.AgentServerConfig(srvTLSCert, mgr.AgentTLSOptions())
	if err != nil {
		_ = rawLn.Close()
		t.Fatal(err)
	}
	quictest.Serve(t, rawLn, tlsCfg, mgr.AgentHandler(), nil)

	work := t.TempDir()
	envMap := map[string]string{
		gwclient.EnvOrigin:      origin,
		gwclient.EnvServerCert:  pinFile,
		gwclient.EnvClientToken: token,
	}
	getenv := func(k string) string { return envMap[k] }
	execBX := func(stdin io.Reader, args ...string) (exitCode, string, string) {
		var out, errBuf bytes.Buffer
		code := runWithOptions(t.Context(), args, cliOptions{
			cwd:    work,
			getenv: getenv,
			stdin:  stdin,
			stdout: &out,
			stderr: &errBuf,
		})
		return code, out.String(), errBuf.String()
	}

	// Local validation errors before network call.
	if code, _, _ := execBX(strings.NewReader(""), "intent"); code != exitUsage {
		t.Fatalf("empty stdin intent code = %d, want %d", code, exitUsage)
	}
	if code, _, errOut := execBX(strings.NewReader(strings.Repeat("x", gwclient.MaxIntentBytes+1)), "intent"); code != exitUsage || !strings.Contains(errOut, "16 KiB") {
		t.Fatalf("oversized stdin intent code=%d err=%q, want exitUsage with 16 KiB", code, errOut)
	}
	// Oversized multibyte input split across the 16 KiB boundary must report the
	// size limit rather than invalid UTF-8.
	if code, _, errOut := execBX(strings.NewReader(strings.Repeat("é", gwclient.MaxIntentBytes)), "intent"); code != exitUsage || !strings.Contains(errOut, "16 KiB") {
		t.Fatalf("oversized multibyte stdin intent code=%d err=%q, want exitUsage with 16 KiB", code, errOut)
	}
	// Hidden Unicode TAG and bidi characters must be rejected locally.
	hiddenText := "Fix tests" + string(rune(0xE0041)) + "\u202eetirw\u202c"
	if code, _, errOut := execBX(nil, "intent", hiddenText); code != exitUsage || !strings.Contains(errOut, "invisible") {
		t.Fatalf("hidden-char intent code=%d err=%q, want exitUsage with invisible error", code, errOut)
	}
	// Whitespace/blank-line padding and U+2800 braille blank must be rejected locally (M1).
	if code, _, errOut := execBX(nil, "intent", "Fix tests"+strings.Repeat("\n", 4)+"hidden"); code != exitUsage || !strings.Contains(errOut, "blank lines") {
		t.Fatalf("blank-line-padded intent code=%d err=%q, want exitUsage", code, errOut)
	}
	if code, _, errOut := execBX(nil, "intent", "Fix tests"+strings.Repeat(" ", 65)+"hidden"); code != exitUsage || !strings.Contains(errOut, "whitespace") {
		t.Fatalf("whitespace-padded intent code=%d err=%q, want exitUsage", code, errOut)
	}
	if code, _, errOut := execBX(nil, "intent", "Fix tests\u2800hidden"); code != exitUsage || !strings.Contains(errOut, "invisible") {
		t.Fatalf("braille-blank intent code=%d err=%q, want exitUsage", code, errOut)
	}

	// Enroll workspace into .bx.
	if code, _, errOut := execBX(nil, "init"); code != exitOK {
		t.Fatalf("bx init failed (%d): %s", code, errOut)
	}

	// --scope is not a valid flag (intents have no scope).
	if code, _, errOut := execBX(nil, "intent", "--scope", "acme/app", "Read acme/app files"); code != exitUsage || !strings.Contains(errOut, "invalid flags") {
		t.Fatalf("bx intent --scope: code=%d err=%q, want exitUsage", code, errOut)
	}

	// Timed approvals require a Datalog policy.
	for _, args := range [][]string{{"intent", "--lifetime", "2h", "Read acme/app"}, {"intent", "--refresh=false", "Read acme/app"}, {"request", "--intent", "-", "--lifetime", "30m"}} {
		if code, _, _ := execBX(nil, args...); code != exitUsage {
			t.Fatalf("accepted timed message %q: %d", args, code)
		}
	}
	// Submit a message with positional text.
	code, out, errOut := execBX(nil, "intent", "Read acme/app files to fix bug")
	if code != exitPending || errOut != "" {
		t.Fatalf("bx intent: code=%d out=%q err=%q", code, out, errOut)
	}
	var intentID, reqID string
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(line, "intent_id: "); ok {
			intentID = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "request_id: "); ok {
			reqID = strings.TrimSpace(v)
		}
	}
	if !strings.HasPrefix(intentID, "int_") || reqID == "" || !strings.Contains(out, "approval_url: https://ui.example.internal/approve/"+reqID) || strings.Contains(out, "refresh:") || strings.Contains(out, "lifetime:") || !strings.Contains(out, "approval_expires_at:") {
		t.Fatalf("unexpected bx intent output:\n%s", out)
	}

	// 2. Approve intent on manager while bx wait waits for decision.
	view, err := mgr.ReviewRequest(t.Context(), reqID, "alice", nil)
	if err != nil {
		t.Fatalf("ReviewRequest: %v", err)
	}
	waitDone := make(chan struct {
		code   exitCode
		out    string
		errOut string
	}, 1)
	go func() {
		c, o, e := execBX(nil, "wait")
		waitDone <- struct {
			code   exitCode
			out    string
			errOut string
		}{c, o, e}
	}()
	approveCtx := credservice.WithActorIdentity(
		credservice.WithApprovalTerms(credservice.WithRequestNonce(context.Background(), view.RequestNonce), view.Terms),
		"https://idp.example.com", "alice",
	)
	if _, err := mgr.ApproveRequest(approveCtx, reqID, "alice", nil); err != nil {
		t.Fatalf("ApproveRequest: %v", err)
	}
	waitRes := <-waitDone
	if waitRes.code != exitOK || !strings.Contains(waitRes.out, "intent_id: "+intentID) || !strings.Contains(waitRes.out, "status: approved") {
		t.Fatalf("bx wait after intent approve: %+v", waitRes)
	}

	// 3. bx intent list shows the active intent (without scope).
	code, listOut, errOut := execBX(nil, "intent", "list")
	if code != exitOK || errOut != "" || !strings.Contains(listOut, intentID) || strings.Contains(listOut, "lifetime=") || strings.Contains(listOut, "refresh=") || strings.Contains(listOut, "expires_at=") || strings.Contains(listOut, "scope=") {
		t.Fatalf("bx intent list: code=%d out=%q err=%q", code, listOut, errOut)
	}

	code, addOut, errOut := execBX(strings.NewReader(`allow() :- request("gh.read","acme/app").`), "request", "--policy", "-")
	if code != exitPending || errOut != "" || !strings.Contains(addOut, "status: pending") {
		t.Fatalf("bx request under active intent: code=%d out=%q err=%q", code, addOut, errOut)
	}

	if c, _, e := execBX(nil, "clear"); c != exitOK {
		t.Fatal(e)
	}
	// Submit another message from stdin and cancel it before approval.
	mdPlan := "Plan:\n\n| Step | Command                       |\n| ---- | ----------------------------- |\n| 1    | go test ./...                 |\n\n"
	code, stdinOut, errOut := execBX(strings.NewReader(mdPlan), "intent")
	if code != exitPending || errOut != "" || strings.Contains(stdinOut, "refresh:") {
		t.Fatalf("bx intent stdin markdown: code=%d out=%q err=%q", code, stdinOut, errOut)
	}
	var intentID2 string
	for _, line := range strings.Split(stdinOut, "\n") {
		if v, ok := strings.CutPrefix(line, "intent_id: "); ok {
			intentID2 = strings.TrimSpace(v)
		}
	}
	code, rm2Out, errOut := execBX(nil, "intent", "rm", intentID2)
	if code != exitOK || errOut != "" || !strings.Contains(rm2Out, "status: canceled") {
		t.Fatalf("bx intent rm pending: code=%d out=%q err=%q", code, rm2Out, errOut)
	}

	// 6. Revoke the active intent with bx intent rm.
	code, rmOut, errOut := execBX(nil, "intent", "rm", intentID)
	if code != exitOK || errOut != "" || !strings.Contains(rmOut, "status: revoked") {
		t.Fatalf("bx intent rm active: code=%d out=%q err=%q", code, rmOut, errOut)
	}
	code, listAfter, errOut := execBX(nil, "intent", "list")
	if code != exitOK || errOut != "" || !strings.Contains(listAfter, "no active intents") {
		t.Fatalf("bx intent list after rm: code=%d out=%q err=%q", code, listAfter, errOut)
	}

	// A policy and a supporting instruction can be reviewed together.
	planPath := filepath.Join(t.TempDir(), "plan.txt")
	if err := os.WriteFile(planPath, []byte("Read acme/app to fix this bug."), 0600); err != nil {
		t.Fatal(err)
	}
	code, both, errOut := execBX(strings.NewReader(`allow() :- request("gh.read","acme/app").`), "request", "--policy", "-", "--intent", planPath)
	if code != exitPending || !strings.Contains(both, "approval_url: ") {
		t.Fatalf("combined review: %d %q %q", code, both, errOut)
	}
	if c, _, e := execBX(nil, "clear"); c != exitOK {
		t.Fatal(e)
	}
}
func TestBXIntentNoAutoRulesNotice(t *testing.T) {
	baseNow := time.Now().UTC().Truncate(time.Second)
	dir := t.TempDir()
	srvTLSCert, srvCertPEM := quictest.Certificate(t)
	pinFile := filepath.Join(dir, "server.crt")
	if err := os.WriteFile(pinFile, srvCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// Server with NO auto rules configured for this client:
	// Capabilities reports intents=false, bx intent prints the clear no-auto notice
	// and still attempts submission (which the server rejects with permission_denied).
	rawLn := quictest.Listen(t)
	origin := "https://" + rawLn.LocalAddr().String()
	cfg := &config.Config{
		Instance: "gw1",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1",
		},
		Owner: "alice", Clients: map[string]config.ClientConfig{enrolled.Client: {Policy: `approval() :- request("gh.read").`}},
		Agent: config.AgentConfig{HTTPSOrigin: origin},
	}
	cfg = enrolled.Config(t, cfg, baseNow)
	log := auditlog.New(&bytes.Buffer{}, 100)
	mgr, err := credservice.NewUnlocked(cfg, log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		_ = rawLn.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	tlsCfg, err := tlsutil.AgentServerConfig(srvTLSCert, mgr.AgentTLSOptions())
	if err != nil {
		_ = rawLn.Close()
		t.Fatal(err)
	}
	agentHandler := mgr.AgentHandler()
	var postIntentCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gw/v1/intents" && r.Method == http.MethodPost {
			postIntentCalls.Add(1)
		}
		agentHandler.ServeHTTP(w, r)
	})
	quictest.Serve(t, rawLn, tlsCfg, mux, nil)

	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	envMap := map[string]string{
		gwclient.EnvOrigin:      origin,
		gwclient.EnvServerCert:  pinFile,
		gwclient.EnvClientToken: enrolled.Token,
	}
	getenv := func(k string) string { return envMap[k] }
	execBX := func(args ...string) (exitCode, string, string) {
		var out, errOut bytes.Buffer
		code := runWithOptions(t.Context(), args, cliOptions{
			cwd:    work,
			getenv: getenv,
			stdout: &out,
			stderr: &errOut,
		})
		return code, out.String(), errOut.String()
	}

	if code, _, errOut := execBX("init"); code != exitOK {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}
	code, out, errOut := execBX("intent", "Fix unit tests in acme/app")
	if n := postIntentCalls.Load(); n != 1 {
		t.Fatalf("POST /gw/v1/intents calls = %d, want 1 (bx intent must still submit)", n)
	}
	if code != exitError {
		t.Fatalf("bx intent without auto rules: code=%d out=%q err=%q, want exitError", code, out, errOut)
	}
	if !strings.Contains(errOut, "Approved messages are disabled for this client") || !strings.Contains(errOut, "bx caps") {
		t.Fatalf("expected clear no-auto notice mentioning bx caps on stderr, got %q", errOut)
	}
	if strings.Contains(out, "Then run: bx wait") || strings.Contains(errOut, "Then run: bx wait") {
		t.Fatalf("bx intent must not print 'Then run: bx wait' (rule 163b): out=%q err=%q", out, errOut)
	}
}
