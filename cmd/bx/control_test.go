package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode"

	"github.com/zksecurity/baxter/internal/convscope"

	"github.com/zksecurity/baxter/internal/testfixture/quictest"

	"golang.org/x/crypto/ssh"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/aws"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/credservice"
	"github.com/zksecurity/baxter/internal/enroll"
	"github.com/zksecurity/baxter/internal/enrollproto"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"

	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/gwclient"
	"github.com/zksecurity/baxter/internal/gwcompat"
	"github.com/zksecurity/baxter/internal/hcloudproxy/hetznerpolicy"
	"github.com/zksecurity/baxter/internal/namestore"
	"github.com/zksecurity/baxter/internal/requestid"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
	"github.com/zksecurity/baxter/internal/tlsutil"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

func TestGrantLineRendering(t *testing.T) {
	exp := time.Date(2026, 5, 1, 12, 30, 0, 0, time.UTC)
	emptyScope := []string{}
	scope := []string{"s3:GetObject", "s3:Put\nObject"}

	for _, tc := range []struct {
		name  string
		grant gwclient.RequestPairResult

		wantLive string
	}{
		{
			name: "empty scope and pending pair",
			grant: gwclient.RequestPairResult{
				Permission: "aws:ec2:DescribeInstances",
				Target:     "us-west-2",
				Scope:      &emptyScope,
				Lifetime:   "30m",
				Refresh:    true,
			},

			wantLive: "aws:ec2:DescribeInstances us-west-2 lifetime=30m refresh=true",
		},
		{
			name: "approved pair with grant id, scope, expiry, and scope",
			grant: gwclient.RequestPairResult{
				Outcome:    "new",
				GrantID:    "gr_123",
				Permission: "token:raw",
				Target:     "deploy-key",
				Scope:      &scope,
				Lifetime:   "1h",
				Refresh:    false,
				ExpiresAt:  &exp,
			},

			wantLive: `gr_123 token:raw deploy-key scope=s3:GetObject,s3:Put\nObject lifetime=1h refresh=false expires_at=2026-05-01T12:30:00Z`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatLiveGrantLine(tc.grant); got != tc.wantLive {
				t.Fatalf("formatLiveGrantLine = %q, want %q", got, tc.wantLive)
			}
		})
	}
}

func TestParsePositionalPairs(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []gwclient.PairInput
	}{
		{
			name: "permission with single target",
			in:   []string{"github:contents:read=owner/repo"},
			want: []gwclient.PairInput{{Permission: "github:contents:read", Target: "owner/repo"}},
		},
		{
			name: "multiple pairs with explicit equals",
			in:   []string{"github:contents:read=owner/repo1", "github:contents:read=owner/repo2@main"},
			want: []gwclient.PairInput{
				{Permission: "github:contents:read", Target: "owner/repo1"},
				{Permission: "github:contents:read", Target: "owner/repo2@main"},
			},
		},
		{
			name: "multiple targetless permissions do not collapse",
			in:   []string{"sign:commit", "ssh:prod-box:ops"},
			want: []gwclient.PairInput{
				{Permission: "sign:commit", Target: ""},
				{Permission: "ssh:prod-box:ops", Target: ""},
			},
		},
		{
			name: "hetzner label selector with equals inside target",
			in:   []string{"hcloud:write=staging[env=dev]", "hcloud:write=staging[env=prod]"},
			want: []gwclient.PairInput{
				{Permission: "hcloud:write", Target: "staging[env=dev]"},
				{Permission: "hcloud:write", Target: "staging[env=prod]"},
			},
		},
		{
			name: "mixed targetless and equals tokens map one-to-one",
			in:   []string{"aws:ec2:DescribeInstances", "bad=target", "github:contents:read="},
			want: []gwclient.PairInput{
				{Permission: "aws:ec2:DescribeInstances", Target: ""},
				{Permission: "bad", Target: "target"},
				{Permission: "github:contents:read", Target: ""},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parsePositionalPairs(tc.in)
			if err != nil {
				t.Fatalf("parsePositionalPairs(%v) unexpected error: %v", tc.in, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parsePositionalPairs(%v) = %+v, want %+v", tc.in, got, tc.want)
			}
		})
	}
}

func TestControlVerbsOfflineHelpAndUsage(t *testing.T) {
	emptyEnv := func(string) string { return "" }

	helpCases := [][]string{
		{"--help"},
		{"-h"},
		{"help"},
		{"help", "request"},
		{"help", "wait"},
		{"help", "clear"},
		{"help", "status"},
		{"help", "rm"},
		{"help", "caps"},
		{"help", "docs"},
		{"request", "--help"},
		{"request", "-h"},
		{"request", "--policy", "example.dl", "--help"},
		{"wait", "--help"},
		{"wait", "-h"},
		{"clear", "--help"},
		{"clear", "-h"},
		{"status", "--help"},
		{"status", "-h"},
		{"rm", "--help"},
		{"caps", "--help"},
		{"docs", "--help"},
	}
	for _, argv := range helpCases {
		var out, errOut bytes.Buffer
		code := run(context.Background(), argv, t.TempDir(), emptyEnv, &out, &errOut, time.Now)
		if code != exitOK {
			t.Fatalf("gw %v: exit=%d, want 0 (stderr=%q)", argv, code, errOut.String())
		}
		if out.Len() == 0 || errOut.Len() != 0 {
			t.Fatalf("gw %v: expected stdout help and empty stderr, got out=%q err=%q", argv, out.String(), errOut.String())
		}
	}

	// Verify required help copy details (single grammar, repeatable --grant,
	// status exit codes, and no leaked long-poll jargon).
	var topHelp bytes.Buffer
	_ = run(context.Background(), []string{"--help"}, t.TempDir(), emptyEnv, &topHelp, io.Discard, time.Now)
	for _, want := range []string{
		"request --policy <f> | --intent <f>",
		"wait",
		"clear",
		"rm <permission>[=<target>]... | --grant <id> [--grant <id> ...] | --all",
		"Operational, policy, or canceled-request error",
	} {
		if !strings.Contains(topHelp.String(), want) {
			t.Fatalf("bx --help missing %q:\n%s", want, topHelp.String())
		}
	}
	for _, removed := range []string{"  release ", "[--wait]"} {
		if strings.Contains(topHelp.String(), removed) {
			t.Fatalf("bx --help still lists removed command or flag %q:\n%s", removed, topHelp.String())
		}
	}

	var statusHelp bytes.Buffer
	_ = run(context.Background(), []string{"status", "--help"}, t.TempDir(), emptyEnv, &statusHelp, io.Discard, time.Now)
	for _, want := range []string{
		"exits 0 when approved, 10 when pending, 11 when declined",
		"12 when expired, and 1 when canceled or on operational error",
		"bx wait",
	} {
		if !strings.Contains(statusHelp.String(), want) {
			t.Fatalf("bx status --help missing %q:\n%s", want, statusHelp.String())
		}
	}
	for _, unwanted := range []string{"Long-poll", "long-poll", "60s", "--wait"} {
		if strings.Contains(statusHelp.String(), unwanted) {
			t.Fatalf("bx status --help leaked internal detail %q:\n%s", unwanted, statusHelp.String())
		}
	}

	var rmHelp bytes.Buffer
	_ = run(context.Background(), []string{"rm", "--help"}, t.TempDir(), emptyEnv, &rmHelp, io.Discard, time.Now)
	if !strings.Contains(rmHelp.String(), "--grant <grant_id> [--grant <grant_id> ...]") {
		t.Fatalf("bx rm --help missing repeatable --grant form:\n%s", rmHelp.String())
	}

	usageCases := [][]string{
		{"help", "unknown-RAW_SENTINEL"},
		{"request"},
		{"request", "--policy", "-", "--intent", "-"},
		{"request", "--policy="},
		{"request", "--unknown-RAW_SENTINEL"},
		{"request", "unexpected-RAW_SENTINEL"},
		{"wait", "extra-RAW_SENTINEL"},
		{"wait", "--unknown=RAW_SENTINEL"},
		{"clear", "extra-RAW_SENTINEL"},
		{"clear", "--unknown=RAW_SENTINEL"},
		{"status", "id1", "id2-RAW_SENTINEL"},
		{"status", "--unknown=RAW_SENTINEL"},
		{"rm"},
		{"rm", "--all", "github:contents:read=owner/repo-RAW_SENTINEL"},
		{"rm", "--all", "--grant", "gr_RAW_SENTINEL"},
		{"rm", "--grant", ""},
		{"rm", "--unknown=RAW_SENTINEL"},
		{"caps", "extra-RAW_SENTINEL"},
		{"caps", "--unknown=RAW_SENTINEL"},
		{"docs", "overview", "extra-RAW_SENTINEL"},
		{"docs", "--unknown=RAW_SENTINEL"},
	}
	for _, argv := range usageCases {
		var out, errOut bytes.Buffer
		code := run(context.Background(), argv, t.TempDir(), emptyEnv, &out, &errOut, time.Now)
		if code != exitUsage {
			t.Fatalf("gw %v: exit=%d, want 2 (stdout=%q stderr=%q)", argv, code, out.String(), errOut.String())
		}
		if out.Len() != 0 || errOut.Len() == 0 {
			t.Fatalf("gw %v: expected empty stdout and non-empty stderr, got out=%q err=%q", argv, out.String(), errOut.String())
		}
		if strings.Contains(errOut.String(), "RAW_SENTINEL") {
			t.Fatalf("gw %v: stderr echoed raw sentinel argument: %q", argv, errOut.String())
		}
	}
}

type cliRealGateway struct {
	t        *testing.T
	origin   string
	pinFile  string
	token    string
	approver string

	mu          sync.Mutex
	now         time.Time
	ca          *agentpki.CA
	nsDir       string
	nsID        string
	mgr         *credservice.Manager
	waitPolls   atomic.Int64
	waitGone    atomic.Bool
	capsHits    atomic.Int64
	renewHits   atomic.Int64
	onFirstWait func(reqID string)

	lastRequestBody        []byte
	overrideDocs           string
	overrideCapsRaw        []byte
	overrideRequestListRaw []byte
	overrideLogs           []byte
	overrideLogsTruncated  bool
	renewalOffline         atomic.Bool
	offlineRenewals        atomic.Int32
	locked                 atomic.Bool
}

func cliTestEd25519PEM(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func startCLIRealGateway(t *testing.T, baseNow time.Time, maxIdentityAge time.Duration) *cliRealGateway {
	t.Helper()

	dir := t.TempDir()
	nsDir := filepath.Join(dir, "ns")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatalf("namestore.Init: %v", err)
	}
	ca, err := agentpki.GenerateCA("cli-control-test CA", baseNow, 365*24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(55),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             baseNow.Add(-24 * time.Hour),
		NotAfter:              baseNow.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "pin.pem")
	if err := os.WriteFile(pinFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	srvTLSCert := tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}

	rawLn := quictest.Listen(t)
	origin := "https://" + rawLn.LocalAddr().String()
	token := "gwc_cli_control_bootstrap_secret_token________A"
	approver := "reviewer-1"

	cg := &cliRealGateway{
		t:        t,
		origin:   origin,
		pinFile:  pinFile,
		token:    token,
		approver: approver,
		now:      baseNow,
		ca:       ca,
		nsDir:    nsDir,
		nsID:     rep.NamespaceID,
	}

	cfg := &config.Config{
		Database: enrolled.Database(),
		Instance: "cli-gw",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://approve.example.internal",
		},
		Agent: config.AgentConfig{
			HTTPSOrigin: origin,
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-cli",
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))},
		},
		GitHub: githubpolicy.GitHubConfig{
			Identity: githubpolicy.GitIdentity{
				Name:  "CLI Signer",
				Email: "cli-signer@example.com",
			},
			Repos: map[string]githubpolicy.RepoPolicy{
				"example/auto-repo": {AllowedBases: []string{"main"}},
			},
		},
		Signing: sshpolicy.SigningConfig{
			Key: secret.New(cliTestEd25519PEM(t)),
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			"prod-box": {
				Host:     "prod.internal:22",
				HostKey:  "ssh-ed25519 AAAA",
				Accounts: map[string]sshpolicy.BoxAccountConfig{"ops": {Key: secret.New("k")}},
			},
		},
		AWS: aws.Config{RoleARN: "arn:aws:iam::123456789012:role/fixture"},
		Secrets: map[string]secretpolicy.SecretConfig{
			"svc-api": {
				Value:        secret.New("INTERNAL_UPSTREAM_SECRET_DO_NOT_LEAK"),
				Destinations: []string{"https://svc.example.com"},
				Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			},
		},
		Hetzner: hetznerpolicy.HetznerConfig{
			Projects: map[string]hetznerpolicy.HetznerProjectConfig{
				"staging": {Token: secret.New("HETZNER_SECRET_TOKEN_DO_NOT_LEAK"), ScopeLabelKeys: []string{"env"}},
			},
		},
		Owner: approver,
		Clients: map[string]config.ClientConfig{
			"cli-client": {Policy: `allow() :- request("baxter.catalog").
allow() :- request("gh.read","example/auto-repo").
allow() :- request("git.fetch","github.com/example/auto-repo").
allow() :- request("git.push","github.com/example/auto-repo").
allow() :- request("hcloud","staging").
allow() :- request("ssh.exec","prod-box","ops").
approval() :- request("git.push").
approval() :- request("sign.commit").
approval() :- request("baxter.logs").`,
				TokenHash: config.HashClientToken(token),
			},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir:    nsDir,
			NamespaceID:     rep.NamespaceID,
			CACert:          string(ca.CertPEM),
			CAKey:           string(ca.KeyPEM),
			CertLifetime:    config.Duration(7 * 24 * time.Hour),
			MaxIdentityAge:  config.Duration(maxIdentityAge),
			EnrollRateLimit: 100,
		},
	}

	mgr, err := credservice.NewUnlocked(
		cfg,
		auditlog.New(io.Discard, 50),
		credservice.WithClock(cg.Now),
		credservice.WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
			switch strings.ToLower(slug) {
			case "example/auto-repo":
				return 10, nil
			case "example/auto-two":
				return 11, nil
			case "example/manual-repo":
				return 20, nil
			default:
				return 0, githubpolicy.ErrRepoNotFound
			}
		}),
	)
	if err != nil {
		_ = rawLn.Close()
		t.Fatalf("NewUnlocked: %v", err)
	}
	cg.mgr = mgr

	agentOpts := mgr.AgentTLSOptions()
	agentOpts.Time = cg.Now
	tlsCfg, err := tlsutil.AgentServerConfig(srvTLSCert, agentOpts)
	if err != nil {
		_ = rawLn.Close()
		_ = mgr.Close()
		t.Fatalf("AgentServerConfig: %v", err)
	}

	agentHandler := mgr.AgentHandler()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if version, ok := strings.CutPrefix(r.UserAgent(), "bx/"); !ok || version == "" {
			t.Errorf("%s %s: unexpected User-Agent %q", r.Method, r.URL.Path, r.UserAgent())
		}
		if cg.locked.Load() {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":{"code":"locked","message":"Baxter is locked."}}`+"\n")
			return
		}
		if r.URL.Path == enroll.RouteRenew {
			cg.renewHits.Add(1)
			if cg.renewalOffline.Load() {
				cg.offlineRenewals.Add(1)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		if r.URL.Path == gwclient.RouteCapabilities && r.Method == http.MethodGet {
			cg.capsHits.Add(1)
		}
		if r.URL.Path == gwclient.RouteIntents && r.Method == http.MethodPost {
			raw, err := io.ReadAll(r.Body)
			if err == nil {
				cg.mu.Lock()
				cg.lastRequestBody = bytes.Clone(raw)
				cg.mu.Unlock()
				r.Body = io.NopCloser(bytes.NewReader(raw))
			}
		}

		cg.mu.Lock()
		docsOverride := cg.overrideDocs
		capsOverride := bytes.Clone(cg.overrideCapsRaw)
		requestListOverride := bytes.Clone(cg.overrideRequestListRaw)
		logsOverride, logsTruncated := bytes.Clone(cg.overrideLogs), cg.overrideLogsTruncated
		cg.mu.Unlock()

		if len(logsOverride) > 0 && r.URL.Path == gwclient.RouteLogs && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/x-ndjson")
			if logsTruncated {
				w.Header().Set(enrollproto.LogsTruncatedHeader, "true")
			}
			_, _ = w.Write(logsOverride)
			return
		}

		if docsOverride != "" && strings.HasPrefix(r.URL.Path, gwclient.RouteDocsPrefix) && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, docsOverride)
			return
		}
		if len(capsOverride) > 0 && r.URL.Path == gwclient.RouteCapabilities && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(capsOverride)
			return
		}

		if len(requestListOverride) > 0 && r.URL.Path == gwclient.RouteRequests && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(requestListOverride)
			return
		}

		if reqID, ok := strings.CutPrefix(r.URL.Path, gwclient.RoutePendingRequests+"/"); ok && r.URL.Query().Get("wait") != "" {
			cg.waitPolls.Add(1)
			if cg.waitGone.Load() {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusGone)
				_, _ = io.WriteString(w, `{"error":{"code":"pending_request_gone"}}`)
				return
			}
			cg.mu.Lock()
			hook := cg.onFirstWait
			cg.onFirstWait = nil
			cg.mu.Unlock()
			if hook != nil {
				go hook(reqID)
			}
		} else if reqID, ok := strings.CutPrefix(r.URL.Path, gwclient.RouteRequests+"/"); ok && r.URL.Query().Get("wait") != "" {
			cg.waitPolls.Add(1)
			cg.mu.Lock()
			hook := cg.onFirstWait
			cg.onFirstWait = nil
			cg.mu.Unlock()
			if hook != nil {
				go hook(reqID)
			}
		}

		agentHandler.ServeHTTP(w, r)
	})
	t.Cleanup(func() { _ = mgr.Close() })
	quictest.Serve(t, rawLn, tlsCfg, handler, nil)
	return cg
}

func (cg *cliRealGateway) setOnFirstWait(fn func(reqID string)) {
	cg.mu.Lock()
	cg.onFirstWait = fn
	cg.mu.Unlock()
}

func (cg *cliRealGateway) lastRecordedRequestBody() []byte {
	cg.mu.Lock()
	defer cg.mu.Unlock()
	return bytes.Clone(cg.lastRequestBody)
}

func (cg *cliRealGateway) approvePendingRequest(reqID string) error {
	ctx := context.Background()
	view, err := cg.mgr.ReviewRequest(ctx, reqID, cg.approver, nil)
	if err != nil {
		return err
	}
	_, err = cg.mgr.ApproveRequest(credservice.WithRequestNonce(credservice.WithApprovalTerms(ctx, view.Terms), view.RequestNonce), reqID, cg.approver, nil)
	return err
}

func (cg *cliRealGateway) Now() time.Time {
	cg.mu.Lock()
	defer cg.mu.Unlock()
	return cg.now
}

func (cg *cliRealGateway) Advance(d time.Duration) {
	cg.mu.Lock()
	cg.now = cg.now.Add(d)
	cg.mu.Unlock()
}

func (cg *cliRealGateway) execCLI(t *testing.T, ctx context.Context, workDir string, withBootstrapToken bool, stdin string, argv ...string) (exitCode, string, string) {
	t.Helper()
	env := map[string]string{
		gwclient.EnvOrigin:     cg.origin,
		gwclient.EnvServerCert: cg.pinFile,
		// The state directory is named: gw never searches above the
		// test's working directory for a workspace of the caller's.
		gwclient.EnvDir: filepath.Join(workDir, ".bx"),
	}
	if withBootstrapToken {
		env[gwclient.EnvClientToken] = cg.token
	}
	var stdout, stderr bytes.Buffer
	code := runWithOptions(ctx, argv, cliOptions{
		cwd:    workDir,
		getenv: func(k string) string { return env[k] },
		stdin:  strings.NewReader(stdin),
		stdout: &stdout,
		stderr: &stderr,
		nowFn:  cg.Now,
	})
	for _, secret := range []string{
		cg.token,
		"PRIVATE KEY",
		"INTERNAL_UPSTREAM_SECRET_DO_NOT_LEAK",
		"HETZNER_SECRET_TOKEN_DO_NOT_LEAK",
	} {
		if strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret) {
			t.Fatalf("gw %v leaked secret %q!\nstdout:\n%s\nstderr:\n%s", argv, secret, stdout.String(), stderr.String())
		}
	}
	return code, stdout.String(), stderr.String()
}

func TestCLIVersionCheckStopsToolLaunch(t *testing.T) {
	t.Parallel()
	gateway := startCLIRealGateway(t, time.Now(), 30*24*time.Hour)
	dir := t.TempDir()
	if code, _, stderr := gateway.execCLI(t, t.Context(), dir, true, "", "init"); code != 0 {
		t.Fatalf("enrollment failed: %s", stderr)
	}

	gw := buildOutdatedFixtureGW(t, filepath.Join(dir, "bx"))
	env := append(awsFixtureEnv(dir, "/usr/bin:/bin"),
		"BX_ORIGIN="+gateway.origin, "BX_SERVER_CERT="+gateway.pinFile, "BX_HCLOUD_PROJECT=staging")
	got := runAWSFixture(t, gw, dir, env, []string{"run", "/bin/echo", "tool started"}, "")
	want := "bx run: bx v0.1.0 is too old. Upgrade bx to " + gwcompat.Minimum + " or later.\n"
	if exitCode(got.code) != exitError || got.stdout != "" || got.stderr != want {
		t.Fatalf("got %+v, want exit %d, empty stdout and %q", got, exitError, want)
	}
}

// TestExecCLIStaysInTestWorkspace: the CLI tests run gw with BX_DIR unset,
// so gw searches upward from the working directory. A caller's empty
// private .bx above the test's directory is never enrolled: the search
// stops at the test's working directory.
func TestExecCLIStaysInTestWorkspace(t *testing.T) {
	gateway := startCLIRealGateway(t, time.Now(), 30*24*time.Hour)
	caller := t.TempDir()
	if err := os.Mkdir(filepath.Join(caller, ".bx"), 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(caller, "work")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := gateway.execCLI(t, t.Context(), dir, true, "", "init"); code != 0 {
		t.Fatalf("enrollment failed: %s", stderr)
	}
	if entries, err := os.ReadDir(filepath.Join(caller, ".bx")); err != nil || len(entries) != 0 {
		t.Fatalf("caller's .gw = %v, %v, want it untouched and empty", entries, err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".bx", "current")); err != nil {
		t.Fatalf("test workspace not enrolled: %v", err)
	}
}

const cliSignRule = `allow() :- request("sign.commit").`

func cliPolicyFile(t *testing.T, policy string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "proposal.dl")
	if err := os.WriteFile(path, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCLIRejectsInvalidPoliciesBeforeSubmission(t *testing.T) {
	cg := startCLIRealGateway(t, time.Now().UTC(), 5*24*time.Hour)
	dir := t.TempDir()
	if code, _, e := cg.execCLI(t, t.Context(), dir, true, "", "init"); code != exitOK {
		t.Fatal(e)
	}
	for _, src := range []string{"", "  ", "allow( :-", "allow().\x1b", "\xff", strings.Repeat("x", convscope.MaxPolicyBytes+1), "allow().\u202e"} {
		code, out, e := cg.execCLI(t, t.Context(), dir, false, src, "request", "--policy", "-")
		if code != exitUsage || out != "" || e == "" {
			t.Fatalf("invalid policy was not rejected locally: %d %q %q", code, out, e)
		}
	}
	if len(cg.lastRecordedRequestBody()) != 0 {
		t.Fatal("invalid policy reached the gateway")
	}
	code, out, e := cg.execCLI(t, t.Context(), dir, false, "", "status")
	if code != exitOK || !strings.Contains(out, "requests: 0") {
		t.Fatalf("status: %d %s %s", code, out, e)
	}
}
func TestCLIOutputSanitizationDocsCapsAndErrors(t *testing.T) {
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	workDir := filepath.Join(t.TempDir(), "sanitize-work")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := cg.execCLI(t, context.Background(), workDir, true, "", "init")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}

	// 1. bx docs receives Markdown containing 7-bit ANSI/OSC escapes, 8-bit C1
	// CSI/OSC sequences, bare CR, CRLF, U+2028, and BiDi override U+202E, while
	// preserving Markdown newlines and tab indentation.
	cg.mu.Lock()
	cg.overrideDocs = "# Docs Heading\r\n\tindented_code()\nLine with \x1b[31mRED\x1b[0m and \x1b]52;c;Z3djX3NlY3JldA==\x07 and \u009b32mC1CSI and \u009d0;title\u009c and \rcarriage and \u202eBIDI and \u2028LSEP\n"
	cg.mu.Unlock()

	code, docsOut, errOut := cg.execCLI(t, context.Background(), workDir, false, "", "docs")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx docs sanitized: code=%d err=%q", code, errOut)
	}
	if !strings.Contains(docsOut, "# Docs Heading\\r\n\tindented_code()\n") {
		t.Fatalf("bx docs did not preserve Markdown newlines, CRLF visibility, and tab indentation:\n%q", docsOut)
	}
	for _, bad := range []string{"\x1b", "\u009b", "\u009d", "\r", "\u202e", "\u2028"} {
		if strings.Contains(docsOut, bad) {
			t.Fatalf("bx docs retained unsafe sequence %q in:\n%q", bad, docsOut)
		}
	}
	for _, want := range []string{`\x1b[31mRED\x1b[0m`, `\u009b32mC1CSI`, `\u009d0;title\u009c`, `\rcarriage`, `\u202eBIDI`, `\u2028LSEP`} {
		if !strings.Contains(docsOut, want) {
			t.Fatalf("bx docs missing visibly escaped %q in:\n%q", want, docsOut)
		}
	}

	// 2. bx caps and bx caps --json receive operator-supplied descriptions with
	// ANSI/C1 escapes, BiDi overrides, and an unknown future Baxter field
	// (verifying forward-compatible JSON decoding + terminal-safe output).
	rawCaps := []byte(`{
		"name": "clean\u001b[31m",
		"client": "cli-client",
		"principal_id": "agent:clean",
		"future_pr11_field": {"nested": [1, 2, 3]},
		"lifetimes": {"idle": "1h", "max": "1h"},
		"permissions": [
			{
				"permission": "github:contents:read",
				"target_format": "owner/repo",
				"description": "Read repo \u001b[31mANSI\u001b[0m \u009b33mC1 \u202eBIDI"
			}
		],
		"secrets": [
			{
				"name": "svc-api",
				"destinations": ["https://svc.example.com"],
				"description": "Secret description",
				"raw_future_flag": true
			}
		],
		"live_grants": []
	}`)
	cg.mu.Lock()
	cg.overrideCapsRaw = rawCaps
	cg.mu.Unlock()

	code, capsText, errOut := cg.execCLI(t, context.Background(), workDir, false, "", "caps", "--full")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx caps --full text failed: code=%d err=%q", code, errOut)
	}
	for _, bad := range []string{"\x1b", "\u009b", "\u202e"} {
		if strings.Contains(capsText, bad) {
			t.Fatalf("bx caps text leaked %q:\n%q", bad, capsText)
		}
	}

	code, capsJSON, errOut := cg.execCLI(t, context.Background(), workDir, false, "", "caps", "--full", "--json")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx caps --json failed: code=%d err=%q", code, errOut)
	}
	var decodedCaps gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(capsJSON), &decodedCaps); err != nil {
		t.Fatalf("bx caps --json produced invalid JSON: %v\n%s", err, capsJSON)
	}
	if decodedCaps.Name != "clean\x1b[31m" {
		t.Fatalf("bx caps --json altered name: got %q, want %q", decodedCaps.Name, "clean\x1b[31m")
	}
	wantDesc := "Read repo \x1b[31mANSI\x1b[0m \u009b33mC1 \u202eBIDI"
	if len(decodedCaps.Permissions) != 1 || decodedCaps.Permissions[0].Description != wantDesc {
		t.Fatalf("bx caps --json altered description: got %+v, want %q", decodedCaps.Permissions, wantDesc)
	}

	cg.mu.Lock()
	cg.overrideCapsRaw = nil
	cg.mu.Unlock()

	// 4. Write failures on stdout (including /dev/full when available) return
	// exit 1 across all verbs and emit a recovery note on stderr whenever a
	// server mutation already committed.
	env := map[string]string{
		gwclient.EnvOrigin:     cg.origin,
		gwclient.EnvServerCert: cg.pinFile,
	}
	brokenOut := io.Writer(failingWriter{err: errors.New("simulated broken pipe")})
	if devFull, err := os.OpenFile("/dev/full", os.O_WRONLY, 0); err == nil {
		defer devFull.Close()
		brokenOut = devFull
	}

	runBrokenStdout := func(argv ...string) (exitCode, string) {
		var stderr bytes.Buffer
		c := runWithOptions(context.Background(), argv, cliOptions{
			cwd:    workDir,
			getenv: func(k string) string { return env[k] },
			stdin:  strings.NewReader(""),
			stdout: brokenOut,
			stderr: &stderr,
			nowFn:  cg.Now,
		})
		return c, stderr.String()
	}

	// Read-only verbs on broken stdout -> exit 1 with write output error.
	for _, argv := range [][]string{{"caps"}, {"caps", "--json"}, {"docs"}, {"status"}} {
		wCode, wErr := runBrokenStdout(argv...)
		if wCode != exitError || !strings.Contains(wErr, "write output") {
			t.Fatalf("gw %v on broken stdout: code=%d stderr=%q", argv, wCode, wErr)
		}
	}

	// Pending manual add on broken stdout -> exits 1 (NOT 10!) and tells the caller the request committed.
	wCode, wErr := runBrokenStdout("request", "--policy", cliPolicyFile(t, cliSignRule))
	if wCode != exitError || !strings.Contains(wErr, "was submitted on Baxter; run \"bx status\" to inspect") {
		t.Fatalf("bx request on broken stdout: code=%d stderr=%q", wCode, wErr)
	}

	// Confirm via normal bx status that the request committed, then test status <id>,
	// clear, and rm --all on broken stdout -> all exit 1 (NOT 10 or 0!).
	code, listAfterBroken, _ := cg.execCLI(t, context.Background(), workDir, false, "", "status")
	if code != exitOK || !strings.Contains(listAfterBroken, " pending ") {
		t.Fatalf("expected committed pending request in bx status, got:\n%s", listAfterBroken)
	}
	var committedPendingID string
	for _, line := range strings.Split(listAfterBroken, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && requestid.Valid(fields[0]) && fields[1] == "pending" {
			committedPendingID = fields[0]
			break
		}
	}
	if committedPendingID == "" {
		t.Fatalf("missing pending request ID in:\n%s", listAfterBroken)
	}
	if sCode, sErr := runBrokenStdout("status", committedPendingID); sCode != exitError || !strings.Contains(sErr, "write output") {
		t.Fatalf("bx status <id> on broken stdout: code=%d stderr=%q", sCode, sErr)
	}
	if cCode, cErr := runBrokenStdout("clear"); cCode != exitError || !strings.Contains(cErr, "pending request was canceled on Baxter; run \"bx status\" to inspect") {
		t.Fatalf("bx clear on broken stdout: code=%d stderr=%q", cCode, cErr)
	}
	code, listAfterClear, _ := cg.execCLI(t, context.Background(), workDir, false, "", "status")
	if code != exitOK || strings.Contains(listAfterClear, " pending ") {
		t.Fatalf("expected bx clear to have canceled pending request, got:\n%s", listAfterClear)
	}
	if rCode, rErr := runBrokenStdout("rm", "--all"); rCode != exitError || !strings.Contains(rErr, "release was committed on Baxter; run \"bx status\" to inspect") {
		t.Fatalf("bx rm --all on broken stdout: code=%d stderr=%q", rCode, rErr)
	}

}
func TestCLISubprocessPromptSignalExit(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "bx")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/bx: %v\n%s", err, string(out))
	}

	// 1. Subprocess blocked reading an open stdin pipe (`bx request --policy -`)
	// must exit promptly on both SIGINT and SIGTERM after installing NotifyContext.
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run("stdin_pipe_"+sig.String(), func(t *testing.T) {
			pr, pw, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer pw.Close()

			// Shrink pipe buffer best-effort so writing 24 KiB of spaces blocks
			// until the child's readWithContext actively drains stdin.
			shrinkTestPipeBuffer(pw)

			var stdout, stderr bytes.Buffer
			cmd := exec.Command(binPath, "request", "--policy", "-")
			cmd.Dir = t.TempDir()
			cmd.Stdin = pr
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				_ = pr.Close()
				t.Fatalf("cmd.Start: %v", err)
			}
			_ = pr.Close()

			wroteCh := make(chan error, 1)
			go func() {
				_, wErr := pw.Write(bytes.Repeat([]byte{' '}, 24<<10))
				wroteCh <- wErr
			}()
			select {
			case wErr := <-wroteCh:
				if wErr != nil {
					t.Fatalf("write to child stdin pipe failed before signal: %v (stderr=%q)", wErr, stderr.String())
				}
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatal("timed out waiting for child to drain stdin pipe")
			}

			if err := cmd.Process.Signal(sig); err != nil {
				_ = cmd.Process.Kill()
				t.Fatalf("Signal(%v): %v", sig, err)
			}

			waitCh := make(chan error, 1)
			go func() { waitCh <- cmd.Wait() }()
			select {
			case waitErr := <-waitCh:
				if waitErr == nil {
					t.Fatalf("expected non-zero exit on %v, got 0", sig)
				}
				if !strings.Contains(stderr.String(), "bx request: --policy: cannot read") {
					t.Fatalf("expected interrupted diagnostic on %v, got stderr=%q", sig, stderr.String())
				}
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatalf("bx request --policy - hung after %v with open stdin pipe", sig)
			}
		})
	}

	// 2. Subprocess blocked waiting for an exclusively-held `.bx/lock` flock
	// must exit promptly on both SIGINT and SIGTERM.
	// Use wall-clock time so certificates issued by cg are valid in child processes.
	baseNow := time.Now().UTC().Truncate(time.Second)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)
	workDir := filepath.Join(t.TempDir(), "lock-signal-work")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := cg.execCLI(t, context.Background(), workDir, true, "", "init"); code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}

	// Open the workspace the fixture enrolled, by name: never the
	// caller's BX_DIR or a workspace above the test's directory.
	ws, err := gwclient.DiscoverExisting(context.Background(), workDir, func(k string) string {
		if k == gwclient.EnvDir {
			return filepath.Join(workDir, ".bx")
		}
		return ""
	})
	if err != nil {
		t.Fatalf("DiscoverWorkspace: %v", err)
	}
	defer ws.Close()
	heldLock, err := ws.LockExclusive()
	if err != nil {
		t.Fatalf("LockExclusive: %v", err)
	}
	unlocked := false
	defer func() {
		if !unlocked {
			_ = heldLock.Unlock()
		}
	}()

	lockTarget := filepath.Join(workDir, ".bx", "lock")
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run("workspace_lock_"+sig.String(), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			cmd := exec.Command(binPath, "status")
			cmd.Dir = workDir
			cmd.Env = []string{
				"PATH=" + os.Getenv("PATH"),
				gwclient.EnvOrigin + "=" + cg.origin,
				gwclient.EnvServerCert + "=" + cg.pinFile,
			}
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatalf("cmd.Start: %v", err)
			}

			waitForOpenTargetFD(t, cmd.Process.Pid, lockTarget, 5*time.Second)

			if err := cmd.Process.Signal(sig); err != nil {
				_ = cmd.Process.Kill()
				t.Fatalf("Signal(%v): %v", sig, err)
			}

			waitCh := make(chan error, 1)
			go func() { waitCh <- cmd.Wait() }()
			select {
			case waitErr := <-waitCh:
				if waitErr == nil {
					t.Fatalf("expected non-zero exit on %v while blocked on lock, got 0", sig)
				}
				if !strings.Contains(stderr.String(), "bx status: interrupted") {
					t.Fatalf("expected interrupted diagnostic on %v, got stderr=%q", sig, stderr.String())
				}
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatalf("bx status hung on .gw/lock after %v", sig)
			}
		})
	}

	if err := heldLock.Unlock(); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	unlocked = true

	// 3. Subprocess writing to a closed stdout pipe (fd 1 -> EPIPE / SIGPIPE)
	// must NOT die from SIGPIPE; `bx request`, `bx clear`, and `bx rm --all` must
	// exit 1 and print the committed-change note and `bx status` recovery
	// instruction on stderr.
	runClosedStdoutSubprocess := func(argv ...string) (exitCode, string) {
		t.Helper()
		pr, pw, pErr := os.Pipe()
		if pErr != nil {
			t.Fatal(pErr)
		}
		// Close read end before starting so any write on fd 1 triggers SIGPIPE/EPIPE.
		_ = pr.Close()

		var stderr bytes.Buffer
		cmd := exec.Command(binPath, argv...)
		cmd.Dir = workDir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			gwclient.EnvOrigin + "=" + cg.origin,
			gwclient.EnvServerCert + "=" + cg.pinFile,
		}
		cmd.Stdout = pw
		cmd.Stderr = &stderr
		if sErr := cmd.Start(); sErr != nil {
			_ = pw.Close()
			t.Fatalf("cmd.Start(%v): %v", argv, sErr)
		}
		_ = pw.Close()

		wErr := cmd.Wait()
		var exitErr *exec.ExitError
		if !errors.As(wErr, &exitErr) {
			t.Fatalf("gw %v with closed stdout pipe: expected ExitError, got %v (stderr=%q)", argv, wErr, stderr.String())
		}
		return exitCode(exitErr.ExitCode()), stderr.String()
	}

	reqExit, reqStderr := runClosedStdoutSubprocess("request", "--policy", cliPolicyFile(t, cliSignRule))
	if reqExit != exitError || !strings.Contains(reqStderr, "was submitted on Baxter; run \"bx status\" to inspect") {
		t.Fatalf("closed-stdout bx request: exit=%d stderr=%q", reqExit, reqStderr)
	}
	code, stAfterReq, _ := cg.execCLI(t, context.Background(), workDir, false, "", "status", "--full")
	if code != exitOK || !strings.Contains(stAfterReq, " pending ") {
		t.Fatalf("expected a pending policy after closed-stdout bx request, got:\n%s", stAfterReq)
	}

	clrExit, clrStderr := runClosedStdoutSubprocess("clear")
	if clrExit != exitError || !strings.Contains(clrStderr, "pending request was canceled on Baxter; run \"bx status\" to inspect") {
		t.Fatalf("closed-stdout bx clear: exit=%d stderr=%q", clrExit, clrStderr)
	}
	code, stAfterClr, _ := cg.execCLI(t, context.Background(), workDir, false, "", "status", "--full")
	if code != exitOK || strings.Contains(stAfterClr, " pending ") {
		t.Fatalf("expected pending request canceled after closed-stdout bx clear, got:\n%s", stAfterClr)
	}

	relExit, relStderr := runClosedStdoutSubprocess("rm", "--all")
	if relExit != exitError || !strings.Contains(relStderr, "release was committed on Baxter; run \"bx status\" to inspect") {
		t.Fatalf("closed-stdout bx rm --all: exit=%d stderr=%q", relExit, relStderr)
	}
	code, stAfterRel, _ := cg.execCLI(t, context.Background(), workDir, false, "", "status", "--full")
	if code != exitOK {
		t.Fatalf("expected grants released after closed-stdout bx rm --all, got:\n%s", stAfterRel)
	}
}

func TestCLIPendingFlowsWaitRenewalAndControlOnlyWarnings(t *testing.T) {
	// Configure 5-day max_identity_age so advancing +3d triggers daily renewal
	// and enters the <=3d control-verb enrollment expiry warning window.
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 5*24*time.Hour)

	workDir := filepath.Join(t.TempDir(), "pending-work")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}

	code, _, errOut := cg.execCLI(t, context.Background(), workDir, true, "", "init")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}
	// 0. bx wait with no pending review says so and exits 1; bx clear says no pending review and exits 0.
	code, out, errOut := cg.execCLI(t, context.Background(), workDir, false, "", "wait")
	if code != exitError || out != "" || !strings.Contains(errOut, "no pending review") {
		t.Fatalf("bx wait with no pending review: code=%d out=%q err=%q", code, out, errOut)
	}

	// A retry gets its own receipt but points to the same review.
	submit := func() (string, string, string) {
		t.Helper()
		code, out, e := cg.execCLI(t, t.Context(), workDir, false, cliSignRule, "request", "--policy", "-")
		if code != exitPending || !strings.Contains(out, "status: pending") {
			t.Fatalf("request: %d %s %s", code, out, e)
		}
		return extractField(t, out, "request_id: "), extractField(t, out, "intent_id: "), extractField(t, out, "approval_url: ")
	}
	first, intent, url := submit()
	second, again, sameURL := submit()
	if first == second || url != sameURL || intent != again {
		t.Fatalf("retries: %s %s %s / %s %s %s", first, intent, url, second, again, sameURL)
	}
	var sent gwclient.CreateIntentInput
	if err := json.Unmarshal(cg.lastRecordedRequestBody(), &sent); err != nil || sent.Policy != cliSignRule || sent.Text != "" {
		t.Fatalf("review input: %+v %v", sent, err)
	}
	cg.setOnFirstWait(func(id string) {
		if !strings.HasSuffix(url, "/"+id) {
			t.Errorf("polled %q, URL %q", id, url)
		}
		if err := cg.approvePendingRequest(id); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	code, out, errOut = cg.execCLI(t, ctx, workDir, false, "", "wait")
	if code != exitOK || !strings.Contains(out, "status: approved") || !strings.Contains(out, second) {
		t.Fatalf("wait: %d %s %s", code, out, errOut)
	}
	for _, id := range []string{first, second} {
		code, out, errOut = cg.execCLI(t, ctx, workDir, false, "", "status", id)
		if code != exitOK || !strings.Contains(out, "status: approved") {
			t.Fatalf("status: %d %s %s", code, out, errOut)
		}
	}
	code, out, errOut = cg.execCLI(t, ctx, workDir, false, "", "intent", "rm", intent)
	if code != exitOK {
		t.Fatalf("revoke: %d %s %s", code, out, errOut)
	}
	id, _, _ := submit()
	code, out, errOut = cg.execCLI(t, ctx, workDir, false, "", "clear")
	if code != exitOK {
		t.Fatalf("clear: %d %s %s", code, out, errOut)
	}
	code, out, errOut = cg.execCLI(t, ctx, workDir, false, "", "status", id)
	if code != exitError || !strings.Contains(out, "status: canceled") {
		t.Fatalf("clear status: %d %s %s", code, out, errOut)
	}
	cg.Advance(3 * 24 * time.Hour)
	code, out, errOut = cg.execCLI(t, ctx, workDir, false, "", "status")
	if code != exitOK || cg.renewHits.Load() == 0 || strings.Count(errOut, "warning: enrollment expires in") != 1 {
		t.Fatalf("renewal and warning: %d %s %s", code, out, errOut)
	}
}
func TestCLIControlEnrollmentWarningFromHeader(t *testing.T) {
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	// Within the three-day enrollment warning window and before key rotation.
	cg := startCLIRealGateway(t, baseNow, 3*24*time.Hour)

	workDir := filepath.Join(t.TempDir(), "warn-hdr")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := cg.execCLI(t, t.Context(), workDir, true, "", "init"); code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}

	cg.Advance(10 * time.Minute)
	capsBefore := cg.capsHits.Load()
	renewBefore := cg.renewHits.Load()

	// The request warns from the control response header with no extra calls.
	code, out, errOut := cg.execCLI(t, t.Context(), workDir, false, cliSignRule, "request", "--policy", "-")
	if code != exitPending {
		t.Fatalf("gw request sign:commit: code=%d out=%q err=%q", code, out, errOut)
	}
	if got := strings.Count(errOut, "bx: warning: enrollment expires in"); got != 1 {
		t.Fatalf("request expected 1 enrollment expiry warning, got %d (%q)", got, errOut)
	}
	reqID := extractField(t, out, "request_id: ")

	// bx status <id> warns from the control response header with no extra calls.
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "status", reqID)
	if code != exitPending || !strings.Contains(out, "status: pending") {
		t.Fatalf("bx status <id>: code=%d out=%q err=%q", code, out, errOut)
	}
	if got := strings.Count(errOut, "bx: warning: enrollment expires in"); got != 1 {
		t.Fatalf("bx status <id> expected 1 enrollment expiry warning, got %d (%q)", got, errOut)
	}

	// gw release warns from the control response header with no extra calls.
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "rm", "--all")
	if code != exitOK {
		t.Fatalf("gw release --all: code=%d out=%q err=%q", code, out, errOut)
	}
	if got := strings.Count(errOut, "bx: warning: enrollment expires in"); got != 1 {
		t.Fatalf("gw release expected 1 enrollment expiry warning, got %d (%q)", got, errOut)
	}

	if gotCaps, gotRenew := cg.capsHits.Load()-capsBefore, cg.renewHits.Load()-renewBefore; gotCaps != 0 || gotRenew != 0 {
		t.Fatalf("expected 0 /capabilities and 0 /renew calls across request/status/release, got caps=%d renew=%d", gotCaps, gotRenew)
	}
}
func TestCLIReportsLockedGateway(t *testing.T) {
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	workDir := filepath.Join(t.TempDir(), "enrolled")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	unenrolledDir := filepath.Join(t.TempDir(), "unenrolled")
	if err := os.Mkdir(unenrolledDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Enroll a workspace and create a pending request so we can test both forms of bx status.
	if code, _, errOut := cg.execCLI(t, t.Context(), workDir, true, "", "init"); code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}
	code, reqOut, errOut := cg.execCLI(t, t.Context(), workDir, false, cliSignRule, "request", "--policy", "-")
	if code != exitPending || errOut != "" {
		t.Fatalf("bx request sign:commit: code=%d out=%q err=%q", code, reqOut, errOut)
	}
	reqID := extractField(t, reqOut, "request_id: ")

	// 1. Unlocked: bx status works normally.
	code, out, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "status")
	if code != exitOK || errOut != "" || !strings.HasPrefix(out, "name: ") {
		t.Fatalf("bx status unlocked: code=%d out=%q err=%q", code, out, errOut)
	}

	// 2. Lock Baxter: the client CA stays trusted so mTLS completes and
	// routes return HTTP 503 "locked", mapped directly to ErrGatewayLocked.
	cg.locked.Store(true)
	const lockedMsg = "the Baxter server is locked; an operator must unlock it before agents can use it\n"
	for _, args := range [][]string{{"status"}, {"status", reqID}} {
		code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", args...)
		if code != exitError || out != "" || errOut != "bx status: "+lockedMsg {
			t.Fatalf("gw %v locked: code=%d out=%q err=%q", args, code, out, errOut)
		}
	}

	// An unenrolled workspace never reaches Baxter, so it keeps its own error.
	code, out, errOut = cg.execCLI(t, t.Context(), unenrolledDir, false, "", "status")
	if code != exitError || out != "" || strings.Contains(errOut, "locked") {
		t.Fatalf("bx status locked+unenrolled: code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "caps")
	wantCapsErr := "bx caps: " + lockedMsg
	if code != exitError || out != "" || errOut != wantCapsErr {
		t.Fatalf("bx caps locked: code=%d out=%q err=%q, want code=1 out=\"\" err=%q", code, out, errOut, wantCapsErr)
	}
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "rm", "--all")
	wantRmErr := "bx rm: " + lockedMsg
	if code != exitError || out != "" || errOut != wantRmErr {
		t.Fatalf("bx rm locked: code=%d out=%q err=%q, want code=1 out=\"\" err=%q", code, out, errOut, wantRmErr)
	}
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, cliSignRule, "request", "--policy", "-")
	wantAddErr := "bx request: " + lockedMsg
	if code != exitError || out != "" || errOut != wantAddErr {
		t.Fatalf("bx request locked: code=%d out=%q err=%q, want code=1 out=\"\" err=%q", code, out, errOut, wantAddErr)
	}
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "wait")
	wantWaitErr := "bx wait: " + lockedMsg
	if code != exitError || out != "" || errOut != wantWaitErr {
		t.Fatalf("bx wait locked: code=%d out=%q err=%q, want code=1 out=\"\" err=%q", code, out, errOut, wantWaitErr)
	}
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "clear")
	wantClearErr := "bx clear: " + lockedMsg
	if code != exitError || out != "" || errOut != wantClearErr {
		t.Fatalf("bx clear locked: code=%d out=%q err=%q, want code=1 out=\"\" err=%q", code, out, errOut, wantClearErr)
	}

	// 3. Wrong server pin: prints the TLS pin error, not the lock message.
	badKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	badTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             baseNow.Add(-time.Hour),
		NotAfter:              baseNow.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	badDER, err := x509.CreateCertificate(rand.Reader, badTmpl, badTmpl, badKey.Public(), badKey)
	if err != nil {
		t.Fatal(err)
	}
	badPin := filepath.Join(t.TempDir(), "wrong-pin.pem")
	if err := os.WriteFile(badPin, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: badDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	var badOut, badErr bytes.Buffer
	code = runWithOptions(t.Context(), []string{"status"}, cliOptions{
		cwd: workDir,
		getenv: func(k string) string {
			switch k {
			case gwclient.EnvOrigin:
				return cg.origin
			case gwclient.EnvServerCert:
				return badPin
			default:
				return ""
			}
		},
		stdin:  strings.NewReader(""),
		stdout: &badOut,
		stderr: &badErr,
		nowFn:  cg.Now,
	})
	if code != exitError || badOut.Len() != 0 || strings.Contains(badErr.String(), "Baxter is locked") {
		t.Fatalf("bx status wrong pin: code=%d out=%q err=%q", code, badOut.String(), badErr.String())
	}
}
func TestCLIRequestAndReleaseRejectInvalidUTF8Target(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	workDir := t.TempDir()
	code, _, stderr := cg.execCLI(t, t.Context(), workDir, true, "", "init")
	if code != exitOK {
		t.Fatalf("bx init: code=%d stderr=%q", code, stderr)
	}

	badTarget := "example/auto-repo@work-\xff"
	code, stdout, stderr := cg.execCLI(t, t.Context(), workDir, false, badTarget, "request", "--policy", "-")
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "invalid UTF-8") {
		t.Fatalf("bx request(0xff): code=%d stdout=%q stderr=%q, want exitUsage with invalid UTF-8", code, stdout, stderr)
	}

	// Reject raw invalid UTF-8 before transmitting a release.
	code, stdout, stderr = cg.execCLI(t, t.Context(), workDir, false, "", "rm", "github:contents:write="+badTarget)
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "invalid UTF-8") {
		t.Fatalf("gw release(0xff): code=%d stdout=%q stderr=%q, want exitUsage with invalid UTF-8", code, stdout, stderr)
	}

	// Direct parsePositionalPairs returns typed gwclient.ErrInvalidUTF8.
	if _, err := parsePositionalPairs([]string{"github:contents:write=" + badTarget}); !errors.Is(err, gwclient.ErrInvalidUTF8) {
		t.Fatalf("parsePositionalPairs(0xff) = %v, want gwclient.ErrInvalidUTF8", err)
	}
}

func TestCapsPreservesZWJAndNBSPInJSONAndEscapesVisiblyInText(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	workDir := t.TempDir()
	code, _, stderr := cg.execCLI(t, t.Context(), workDir, true, "", "init")
	if code != exitOK {
		t.Fatalf("bx init: code=%d stderr=%q", code, stderr)
	}

	zwjBase := "a\u200db"
	nbspBase := "main\u00a0"
	zwjTarget := "example/auto-repo@" + zwjBase
	nbspTarget := "example/auto-repo@" + nbspBase

	cg.mu.Lock()
	cg.overrideCapsRaw = []byte(`{
		"name": "agent",
		"client": "cli-client",
		"principal_id": "agent:zwj",
		"lifetimes": {"idle": "1h", "max": "1h"},
		"repo_policies": [
			{"repo": "example/auto-repo", "allowed_bases": ["a\u200db", "main\u00a0"]}
		],
		"live_grants": [
			{"permission": "github:contents:write", "target": "example/auto-repo@a\u200db", "grant_id": "gr_1", "lifetime": "1h"},
			{"permission": "github:contents:write", "target": "example/auto-repo@main\u00a0", "grant_id": "gr_2", "lifetime": "1h"}
		]
	}`)
	cg.mu.Unlock()

	// JSON output carries exact names when decoded, with no raw control/format runes on stdout.
	code, capsJSON, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "caps", "--full", "--json")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx caps --full --json: code=%d err=%q", code, errOut)
	}
	for _, r := range capsJSON {
		if r == '\n' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			t.Fatalf("bx caps --json emitted raw control/format rune U+%04X in:\n%q", r, capsJSON)
		}
	}
	var decoded gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(capsJSON), &decoded); err != nil {
		t.Fatalf("unmarshal caps --json: %v", err)
	}
	if len(decoded.RepoPolicies) != 1 || !reflect.DeepEqual(decoded.RepoPolicies[0].AllowedBases, []string{zwjBase, nbspBase}) {
		t.Fatalf("decoded allowed_bases = %#v, want [%q %q]", decoded.RepoPolicies, zwjBase, nbspBase)
	}
	if len(decoded.LiveGrants) != 2 || decoded.LiveGrants[0].Target != zwjTarget || decoded.LiveGrants[1].Target != nbspTarget {
		t.Fatalf("decoded live_grants = %#v, want targets [%q %q]", decoded.LiveGrants, zwjTarget, nbspTarget)
	}

	// Human-readable output visibly escapes ZWJ and NBSP instead of dropping them.
	code, capsText, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "caps", "--full")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx caps text: code=%d err=%q", code, errOut)
	}
	if strings.ContainsAny(capsText, "\u200d\u00a0") {
		t.Fatalf("invisible characters in terminal output: %q", capsText)
	}
}
func TestCLIDisplayNamesAndLabelsStayDistinct(t *testing.T) {
	names := []string{
		"alphabeta",
		"alpha\u200dbeta",
		`alpha\u200dbeta`,
		"alpha\x1b[31mbeta",
	}
	assertNoRawUnsafe := func(t *testing.T, label, s string) {
		t.Helper()
		for _, r := range s {
			if r == '\n' || r == '\t' {
				continue
			}
			if !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
				t.Fatalf("%s emitted raw unsafe rune U+%04X in %q", label, r, s)
			}
		}
	}

	// Identity names in policy output.
	seenTargets := make(map[string]string, len(names))
	for _, name := range names {
		var buf bytes.Buffer
		printCapabilities(&buf, gwclient.CapabilitiesResponse{Name: name, Policy: `allow() :- request("sign.tag").`})
		out := buf.String()
		assertNoRawUnsafe(t, "printCapabilities", out)
		if prev, dup := seenTargets[out]; dup {
			t.Fatalf("printCapabilities collapsed %q and %q to %q", prev, name, out)
		}
		seenTargets[out] = name
	}
}
func TestCapabilitiesHistoryLink(t *testing.T) {
	url := "https://gateway.test/policy/" + strings.Repeat("a", 64)
	caps := gwclient.CapabilitiesResponse{HistoryURL: url, PrincipalID: "private-marker"}
	for _, print := range []func(io.Writer, gwclient.CapabilitiesResponse){printCapabilitySummary, printCapabilities} {
		var output strings.Builder
		print(&output, caps)
		if strings.Count(output.String(), "history_url: "+url+"\n") != 1 {
			t.Error("missing history URL in human-readable capabilities")
		}
	}
	for _, v := range []any{summarizeCapabilities(caps), caps} {
		b, err := json.Marshal(v)
		if err != nil || !strings.Contains(string(b), `"history_url":"`+url+`"`) {
			t.Error("missing history URL in JSON capabilities")
		}
	}
	b, err := json.Marshal(summarizeCapabilities(gwclient.CapabilitiesResponse{PrincipalID: "private-marker"}))
	if err != nil || strings.Contains(string(b), "history_url") || strings.Contains(string(b), "private-marker") {
		t.Error("unexpected summary fields when the gateway has no history URL")
	}
}

func TestCLICapsJSONPreservesRawValues(t *testing.T) {
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	workDir := filepath.Join(t.TempDir(), "caps-json")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := cg.execCLI(t, context.Background(), workDir, true, "", "init"); code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}

	orig := gwclient.CapabilitiesResponse{
		Name:        "capsjson-00000000",
		Client:      "cli-client",
		PrincipalID: "agent:capsjson",
		Lifetimes:   gwclient.LifetimesCapability{Idle: "1h", Max: "1h"},
		Permissions: []gwclient.PermissionCapability{{
			Permission:   "github:contents:read",
			TargetFormat: "owner/repo",
			Description:  "Read repo \x1b[31mANSI\x1b[0m \u202eBIDI path\\to\\file",
		}},
		Secrets: []gwclient.SecretCapability{{
			Name:        "svc-api",
			Description: `literal \u202e and backslash \x`,
		}},
		LiveGrants: []gwclient.RequestPairResult{},
	}
	raw, err := json.Marshal(orig)
	if err != nil {
		t.Fatal(err)
	}
	cg.mu.Lock()
	cg.overrideCapsRaw = raw
	cg.mu.Unlock()

	code, capsJSON, errOut := cg.execCLI(t, context.Background(), workDir, false, "", "caps", "--full", "--json")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx caps --json failed: code=%d err=%q", code, errOut)
	}
	var decoded gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(capsJSON), &decoded); err != nil {
		t.Fatalf("decode bx caps --json: %v\n%s", err, capsJSON)
	}
	if len(decoded.Permissions) != 1 || decoded.Permissions[0].Description != orig.Permissions[0].Description {
		t.Fatalf("description changed: got %q, want %q", decoded.Permissions[0].Description, orig.Permissions[0].Description)
	}
	if len(decoded.Secrets) != 1 || decoded.Secrets[0].Description != orig.Secrets[0].Description {
		t.Fatalf("secret description changed: got %q, want %q", decoded.Secrets[0].Description, orig.Secrets[0].Description)
	}
}

func TestCLIWaitReportsGone(t *testing.T) {
	cg := startCLIRealGateway(t, time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC), 30*24*time.Hour)
	workDir := t.TempDir()
	if code, _, errOut := cg.execCLI(t, t.Context(), workDir, true, "", "init"); code != exitOK {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}
	if code, _, errOut := cg.execCLI(t, t.Context(), workDir, false, cliSignRule, "request", "--policy", "-"); code != exitPending {
		t.Fatalf("bx request: code=%d err=%q", code, errOut)
	}

	cg.waitGone.Store(true)
	code, out, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "wait")
	if code != 13 || out != "" || !strings.Contains(errOut, "this pending request is no longer available") || cg.waitPolls.Load() != 1 {
		t.Fatalf("bx wait: code=%d out=%q err=%q polls=%d", code, out, errOut, cg.waitPolls.Load())
	}
}

func TestCLIWaitRequiresPendingID(t *testing.T) {
	cg := startCLIRealGateway(t, time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC), 30*24*time.Hour)
	workDir := t.TempDir()
	if code, _, errOut := cg.execCLI(t, t.Context(), workDir, true, "", "init"); code != exitOK {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}
	cg.mu.Lock()
	cg.overrideRequestListRaw = []byte(`{"requests":[{"request_id":"aaaaaaaa","status":"pending"}]}`)
	cg.mu.Unlock()

	code, out, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "wait")
	if code != exitError || out != "" || !strings.Contains(errOut, "invalid Baxter response: pending request is missing pending_id") || cg.waitPolls.Load() != 0 {
		t.Fatalf("bx wait: code=%d out=%q err=%q polls=%d", code, out, errOut, cg.waitPolls.Load())
	}
}

func TestRmInvalidUTF8NamesCurrentCommand(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"grant_id", []string{"rm", "--grant", "gr_\xff"}},
		{"pair", []string{"rm", "github:contents:write=acme/widgets@work-\xff"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := run(t.Context(), tc.args, t.TempDir(), func(string) string { return "" }, &out, &errOut, time.Now)
			want := "bx rm: " + gwclient.ErrInvalidUTF8.Error() + "\n"
			if code != exitUsage || out.Len() != 0 || errOut.String() != want {
				t.Fatalf("exit %d, stdout %q, stderr %q, want %d, empty stdout, %q", code, out.String(), errOut.String(), exitUsage, want)
			}
		})
	}
}

func TestAgentSkillResignExampleExplicitlySigns(t *testing.T) {
	contents, err := os.ReadFile(filepath.Join(skillDir, "references", "signing.md"))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(contents), "\n") {
		args := strings.Fields(line)
		if len(args) >= 3 && args[0] == "bx" && args[1] == "git" && args[2] == "commit" && slices.Contains(args[3:], "--amend") {
			if !slices.Contains(args[3:], "-S") {
				t.Fatalf("re-sign example depends on commit.gpgSign: %s", line)
			}
			return
		}
	}
	t.Fatal("agent skill is missing a re-sign example")
}

func TestStatusLeftoverStageDiagnosticsOnceAndOnMissingWorkspace(t *testing.T) {
	cg := startCLIRealGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), 30*24*time.Hour)
	workDir := t.TempDir()
	abandoned := filepath.Join(workDir, ".bx.init.deadbeef01234567")
	if err := os.Mkdir(abandoned, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(abandoned, "format"), []byte("bx-state-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(abandoned, "lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(abandoned, "gens"), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Missing workspace without bootstrap token: status fails and still
	// reports the leftover stage once.
	code, _, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "status")
	if code != exitError {
		t.Fatalf("bx status without token/workspace = %d, want %d (err=%q)", code, exitError, errOut)
	}
	if count := strings.Count(errOut, abandoned); count != 1 {
		t.Fatalf("missing-workspace status leftover warnings = %d (%q), want 1", count, errOut)
	}

	// 2. First status with bootstrap token enrolls and reports the leftover stage once (not twice).
	code, _, errOut = cg.execCLI(t, t.Context(), workDir, true, "", "status")
	if code != exitOK {
		t.Fatalf("enrolling bx status = %d, want %d (err=%q)", code, exitOK, errOut)
	}
	if count := strings.Count(errOut, abandoned); count != 1 {
		t.Fatalf("enrolling status leftover warnings = %d (%q), want 1", count, errOut)
	}

	// 3. Subsequent status on enrolled workspace reports it once and keeps it intact.
	code, _, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "status")
	if code != exitOK {
		t.Fatalf("enrolled bx status = %d, want %d (err=%q)", code, exitOK, errOut)
	}
	if count := strings.Count(errOut, abandoned); count != 1 {
		t.Fatalf("enrolled status leftover warnings = %d (%q), want 1", count, errOut)
	}
	if _, err := os.Stat(abandoned); err != nil {
		t.Fatalf("abandoned stage directory was unexpectedly removed: %v", err)
	}
}

func approvePending(t *testing.T, mgr *credservice.Manager, requestID, approver string) {
	t.Helper()
	view, err := mgr.ApprovePageView(t.Context(), requestID)
	if err != nil {
		t.Fatalf("ApprovePageView(%s): %v", requestID, err)
	}
	ctx := credservice.WithApprovalTerms(credservice.WithRequestNonce(t.Context(), view.RequestNonce), view.Terms)
	if _, err := mgr.ApproveRequest(ctx, requestID, approver, nil); err != nil {
		t.Fatalf("ApproveRequest(%s): %v", requestID, err)
	}
}

type failingWriter struct {
	err error
}

func (f failingWriter) Write([]byte) (int, error) {
	return 0, f.err
}

func extractField(t *testing.T, text, prefix string) string {
	t.Helper()
	for _, line := range strings.Split(text, "\n") {
		if val, ok := strings.CutPrefix(line, prefix); ok {
			return strings.TrimSpace(val)
		}
	}
	t.Fatalf("prefix %q not found in:\n%s", prefix, text)
	return ""
}
