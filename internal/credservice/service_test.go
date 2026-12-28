package credservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopsconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"github.com/rot256/age-plugin-sym/sym"
	"golang.org/x/crypto/ssh"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/enroll"
	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/sshgw/sshpolicy"
	"github.com/zksecurity/baxter/internal/testfixture/agekey"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/githubrepo"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

func approveCtxWithTerms(ctx context.Context, mgr interface {
	ApprovePageView(context.Context, string) (*ApprovePageView, error)
}, requestID string) context.Context {
	if view, err := mgr.ApprovePageView(ctx, requestID); err == nil {
		return WithApprovalTerms(WithRequestNonce(ctx, view.RequestNonce), view.Terms)
	}
	return ctx
}

func requestNonceCtx(ctx context.Context, mgr interface {
	ApprovePageView(context.Context, string) (*ApprovePageView, error)
}, requestID string) context.Context {
	if view, err := mgr.ApprovePageView(ctx, requestID); err == nil {
		return WithRequestNonce(ctx, view.RequestNonce)
	}
	return ctx
}

func viewApproveCtx(ctx context.Context, view *ApprovePageView) context.Context {
	return WithApprovalTerms(WithRequestNonce(ctx, view.RequestNonce), view.Terms)
}

func approveRequest(t *testing.T, mgr *Manager, requestID string) *ApproveRequestResult {
	t.Helper()
	ctx := approveCtxWithTerms(context.Background(), mgr, requestID)
	res, err := mgr.ApproveRequest(ctx, requestID, "approver-1", nil)
	if err != nil || res.Status != RequestApproved {
		t.Fatalf("ApproveRequest: res=%+v err=%v", res, err)
	}
	return res
}

// testPolicy sets the same client program exercised by enrolled agents.
func testPolicy(cfg *config.Config, program string) {
	if cfg.Clients == nil {
		cfg.Clients = map[string]config.ClientConfig{}
	}
	client := cfg.Clients[enrolled.Client]
	client.Policy = program
	cfg.Clients[enrolled.Client] = client
}

func propose(t testing.TB, mgr *Manager, id Identity, policy string) *CreateIntentResult {
	t.Helper()
	created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Policy: policy})
	if err != nil {
		t.Fatalf("proposing %s: %v", policy, err)
	}
	return created
}

func approveRules(t testing.TB, mgr *Manager, id Identity, policy string) string {
	t.Helper()
	created := propose(t, mgr, id, policy)
	ctx := approveCtxWithTerms(t.Context(), mgr, created.RequestID)
	res, err := mgr.ApproveRequest(ctx, created.RequestID, mgr.Config().Owner, nil)
	if err != nil || res.Status != RequestApproved {
		t.Fatalf("approving policy: %+v, %v", res, err)
	}
	return res.IntentID
}

func testConfig() *config.Config {
	return &config.Config{
		Instance: "gw1",
		Database: config.DatabaseConfig{EncryptionKey: secret.New(enrolled.DatabaseKey)},
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1",
		},
		Owner: "approver-1",
		Clients: map[string]config.ClientConfig{
			enrolled.Client: {TokenHash: config.HashClientToken(enrolled.Token), Policy: `approval() :- request(_).`},
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))},
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			"box1": {
				Host:     "box1.example.internal:22",
				HostKey:  "ssh-ed25519 AAAA",
				Accounts: map[string]sshpolicy.BoxAccountConfig{"agent": {Key: secret.New("key")}},
			},
		},
		Secrets: map[string]secretpolicy.SecretConfig{
			"openai": {
				Value:        secret.New("sk-test"),
				Destinations: []string{"https://api.openai.com"},
				Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			},
		},
		LoadedAt: time.Now().UTC(),
	}
}

type testSymEncryptKS struct {
	keyservice.Server
	symRecipient string
	passphrase   string
}

func (s *testSymEncryptKS) Encrypt(ctx context.Context, req *keyservice.EncryptRequest) (*keyservice.EncryptResponse, error) {
	if ak, ok := req.Key.KeyType.(*keyservice.Key_AgeKey); ok && ak.AgeKey.Recipient == s.symRecipient {
		p := sym.NewPassphrase([]byte(s.passphrase))
		defer p.Wipe()
		var buf bytes.Buffer
		aw := armor.NewWriter(&buf)
		w, err := age.Encrypt(aw, sym.NewRecipient(p))
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(req.Plaintext); err != nil {
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		if err := aw.Close(); err != nil {
			return nil, err
		}
		return &keyservice.EncryptResponse{Ciphertext: buf.Bytes()}, nil
	}
	return s.Server.Encrypt(ctx, req)
}

// lockedTestFixture is a SOPS config that needs both a file age key and a
// passphrase, so a manager loaded with a passphrase provider starts locked.
type lockedTestFixture struct {
	identityConfig *config.AgentIdentityConfig
	plainYAML      []byte
	encYAML        []byte
	policy         config.LoadPolicy
	fileIDPath     string
	fileRecipient  string
	symRecipient   string
	passphrase     string
}

func newLockedTestFixture(t *testing.T) lockedTestFixture {
	t.Helper()
	fileKey := agekey.NewX25519(t)
	const passphrase = "owner-unlock-passphrase"
	symRecipient := testSymRecipient

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sshKeyIndent := strings.ReplaceAll(strings.TrimRight(string(pem.EncodeToMemory(sshBlock)), "\n"), "\n", "\n    ")

	plainYAML := []byte(`instance: gw1
listen:
  addr: 127.0.0.1:8443
  cert: /tmp/cert.pem
  key: test-tls-key
status-page:
  addr: 127.0.0.1:8444
  cert: /tmp/status.crt
  key: /tmp/status.key
idp:
  issuer: https://idp.example.com
  client-id: gateway-gw1
clients:
  claude:
    token-hash: "` + config.HashClientToken("gwc_locked_transition_token_0123456789________A") + `"
    policy: 'approval() :- request(_).'
owner: approver-1
lifetimes:
  idle: 12h
github:
  token: ghp_test
  ssh-key: |
    ` + sshKeyIndent + `
  host-keys: ["ssh-ed25519 AAAA"]
  identity: { name: Owner, email: owner@example.com }
signing:
  key: |
    ` + sshKeyIndent + `
`)

	identityConfig := enrolled.Namespace(t, time.Now())
	plainYAML = append(plainYAML, enrolled.YAML(identityConfig)...)

	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(plainYAML)
	if err != nil {
		t.Fatal(err)
	}
	mk1, _ := sopsage.MasterKeyFromRecipient(fileKey.Recipient().String())
	mk2 := &sopsage.MasterKey{Recipient: symRecipient}
	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:               []sops.KeyGroup{{mk1}, {mk2}},
			ShamirThreshold:         2,
			UnencryptedCommentRegex: `^\s*baxter-bootstrap\s*$`,
			LastModified:            time.Now().UTC(),
			Version:                 "3.13.3",
		},
	}
	ks := keyservice.NewCustomLocalClient(&testSymEncryptKS{symRecipient: symRecipient, passphrase: passphrase})
	dk, errs := tree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{ks})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dk, cipher)
	if err != nil {
		t.Fatal(err)
	}
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(mac, dk, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	encYAML, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	fileIDPath := filepath.Join(dir, "file.agekey")
	if err := os.WriteFile(fileIDPath, []byte(fileKey.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	return lockedTestFixture{
		identityConfig: identityConfig,
		plainYAML:      plainYAML,
		encYAML:        encYAML,
		policy: config.LoadPolicy{
			AllowedKeyTypes:    []string{"age"},
			AllowedRecipients:  []string{fileKey.Recipient().String(), symRecipient},
			MinKeyGroups:       2,
			MinShamirThreshold: 2,
		},
		fileIDPath:    fileIDPath,
		fileRecipient: fileKey.Recipient().String(),
		symRecipient:  symRecipient,
		passphrase:    passphrase,
	}
}

func (f lockedTestFixture) encryptYAML(t *testing.T, plainYAML []byte) []byte {
	t.Helper()
	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(plainYAML)
	if err != nil {
		t.Fatal(err)
	}
	mk1, _ := sopsage.MasterKeyFromRecipient(f.fileRecipient)
	mk2 := &sopsage.MasterKey{Recipient: f.symRecipient}
	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:               []sops.KeyGroup{{mk1}, {mk2}},
			ShamirThreshold:         2,
			UnencryptedCommentRegex: `^\s*baxter-bootstrap\s*$`,
			LastModified:            time.Now().UTC(),
			Version:                 "3.13.3",
		},
	}
	ks := keyservice.NewCustomLocalClient(&testSymEncryptKS{symRecipient: f.symRecipient, passphrase: f.passphrase})
	dk, errs := tree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{ks})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dk, cipher)
	if err != nil {
		t.Fatal(err)
	}
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(mac, dk, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	encYAML, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatal(err)
	}
	return encYAML
}

// loadOptions returns load options with the file key, plus the passphrase
// provider when interactive is set.
func (f lockedTestFixture) loadOptions(interactive bool) config.LoadOptions {
	providers := []config.IdentityProvider{config.FileIdentityProvider{Path: f.fileIDPath}}
	if interactive {
		providers = append(providers, config.PassphraseIdentityProvider{})
	}
	return config.LoadOptions{Policy: f.policy, Providers: providers}
}

func TestLockedToReadyTransition(t *testing.T) {
	fx := newLockedTestFixture(t)
	encYAML, passphrase := fx.encYAML, fx.passphrase

	// When NO interactive provider is configured, decryption failure MUST return
	// an error immediately rather than starting locked (§12a).
	if _, err := NewManager(encYAML, fx.loadOptions(false), auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve)); err == nil {
		t.Fatalf("expected startup error when no interactive unlock provider is configured")
	}

	var unlockedCallbackCalled bool
	mgr, err := NewManager(encYAML, fx.loadOptions(true), auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve),
		WithOnUnlock(func(*config.Config) { unlockedCallbackCalled = true }),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	if !mgr.HasUnlock() {
		t.Fatalf("expected HasUnlock() == true when passphrase provider is configured")
	}

	if !mgr.IsLocked() {
		t.Fatalf("expected manager to start locked")
	}
	if _, err := mgr.Admit(nil); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked admission = %v", err)
	}
	if _, err := mgr.CreateIntent(t.Context(), Identity{}, CreateIntentInput{Policy: readPolicy}); !errors.Is(err, ErrLocked) {
		t.Fatalf("expected ErrLocked while locked, got %v", err)
	}

	if err := mgr.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New("wrong-passphrase")}); err == nil {
		t.Fatalf("wrong passphrase unexpectedly unlocked manager")
	}
	if !mgr.IsLocked() {
		t.Fatalf("manager should remain locked after wrong passphrase")
	}

	plan := mgr.UnlockPlan()
	if plan == nil || len(plan.Groups) != 2 || !plan.Groups[0].Satisfied || plan.Groups[1].Satisfied || !plan.AcceptsPassphrase {
		t.Fatalf("unexpected UnlockPlan: %+v", plan)
	}

	if err := mgr.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New(passphrase)}); err != nil {
		t.Fatalf("Unlock with correct passphrase failed: %v", err)
	}
	if mgr.IsLocked() {
		t.Fatalf("expected manager to be ready after unlock")
	}

	if !unlockedCallbackCalled {
		t.Errorf("expected onUnlock callback to be invoked")
	}
	if mgr.encryptedYAML != nil {
		t.Errorf("expected encryptedYAML to be dropped after unlock")
	}

	req, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, "gwc_locked_transition_token_0123456789________A")
	identity, err := mgr.Admit(req)
	if err != nil {
		t.Fatal(err)
	}
	res, err := mgr.CreateIntent(t.Context(), identity, CreateIntentInput{Policy: `allow() :- request("gh.read","acme/infra").`})
	if err != nil {
		t.Fatalf("policy submission after unlock failed: %v", err)
	}
	if res.ApprovalURL == "" {
		t.Fatalf("expected approve_url after unlock")
	}
}

func TestReviewOnlyByOwner(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	id := newTestIdentity(t, m)
	created := propose(t, m, id, signPolicy)
	view, err := m.ApprovePageView(t.Context(), created.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	ctx := viewApproveCtx(t.Context(), view)
	for _, actor := range []string{"", "other", "Approver-1"} {
		groups := []string{concApprover}
		if _, err := m.ReviewRequest(ctx, created.RequestID, actor, groups); !errors.Is(err, ErrNotAuthorized) {
			t.Errorf("review by %q: %v", actor, err)
		}
		if _, err := m.ApproveRequest(ctx, created.RequestID, actor, groups); !errors.Is(err, ErrNotAuthorized) {
			t.Errorf("approval by %q: %v", actor, err)
		}
		if err := m.DeclineRequest(ctx, created.RequestID, actor, groups); !errors.Is(err, ErrNotAuthorized) {
			t.Errorf("decline by %q: %v", actor, err)
		}
	}
	approveRequest(t, m, created.RequestID)
}

func TestSSHStreamAndSessionAuthorizationLifecycle(t *testing.T) {
	cfg := testConfig()
	cfg.Boxes["box1"] = sshpolicy.BoxConfig{
		Host:    "box1.example.internal:22",
		HostKey: "ssh-ed25519 AAAA",
		Accounts: map[string]sshpolicy.BoxAccountConfig{
			"agent": {Key: secret.New("box-key")},
		},
	}
	testPolicy(cfg, `allow() :- request("ssh.exec","box1","agent","uptime").`)
	mgr, err := newTestManager(t, cfg, auditlog.New(&bytes.Buffer{}, 20), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	identity := newTestIdentity(t, mgr)

	stream, err := openTestStream(t, identity)
	if err != nil {
		t.Fatal(err)
	}
	execPair, _ := grants.ParsePair("ssh:box1:agent:exec", "box1", nil)
	authExec, err := mgr.AuthorizeSession(WithCommand(t.Context(), "uptime"), stream.SessionID, execPair)
	if err != nil {
		t.Fatalf("AuthorizeSession exec: %v", err)
	}

	if err := mgr.RevokeGrant(context.Background(), stream.SessionID, authExec.GrantID, "approver-1", nil); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	select {
	case <-authExec.Done:
	default:
		t.Fatalf("expected authExec.Done channel to close on RevokeGrant")
	}

	sessDone, live := mgr.SessionLive(stream.SessionID)
	if !live {
		t.Fatalf("expected session to remain live while the SSH stream is open")
	}
	if err := mgr.RevokeSession(context.Background(), stream.SessionID, "approver-1", nil); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	select {
	case <-sessDone:
	default:
		t.Fatalf("expected session Done channel to close on RevokeSession")
	}
	if _, live := mgr.SessionLive(stream.SessionID); live {
		t.Fatalf("expected revoked session to report not live")
	}
	if _, err := openTestStream(t, identity); !errors.Is(err, ErrConfigChanged) {
		t.Fatalf("expected ErrConfigChanged for revoked authority, got %v", err)
	}
}

func TestDeclineAndRequestExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := newTimingManager(t, testConfig())
		defer mgr.Close()
		identity := newTestIdentity(t, mgr)
		declined := timingRequest(t, mgr, identity, "", nil)
		if err := mgr.DeclineRequest(requestNonceCtx(t.Context(), mgr, declined.RequestID), declined.RequestID, "approver-1", nil); err != nil {
			t.Fatal(err)
		}
		view, err := mgr.ApprovePageView(t.Context(), declined.RequestID)
		if err != nil || view.State != RequestDeclined {
			t.Fatalf("declined approval: %+v, %v", view, err)
		}

		expired := timingRequest(t, mgr, identity, "", nil)
		sleepUntil(t, expired.ExpiresAt)
		view, err = mgr.ApprovePageView(t.Context(), expired.RequestID)
		if err != nil || view.State != RequestExpired {
			t.Fatalf("expired approval: %+v, %v", view, err)
		}
	})
}

func TestRevokeGrantSessionAndAll(t *testing.T) {
	mgr := newConcManager(t, concConfig(t))
	first, second := concApprovedSession(t, mgr), concApprovedSession(t, mgr)
	ctx := t.Context()
	snapshot, err := mgr.StatusSnapshot(ctx)
	if err != nil || len(snapshot.Sessions) != 2 {
		t.Fatalf("initial snapshot: %+v, %v", snapshot, err)
	}
	if want := config.ClientSummaries(mgr.Config().Clients); len(want) == 0 || !slices.Equal(snapshot.Clients, want) {
		t.Fatalf("snapshot clients = %+v, want %+v", snapshot.Clients, want)
	}
	if err := mgr.RevokeGrant(ctx, first.id, first.grantID, concApprover, nil); err != nil {
		t.Fatal(err)
	}
	if n := concGrantCount(t, mgr, first.id); n != 2 {
		t.Fatalf("first slot has %d grants after revoking one, want 2", n)
	}
	if err := mgr.RevokeSession(ctx, first.id, concApprover, nil); err != nil {
		t.Fatal(err)
	}
	snapshot, err = mgr.StatusSnapshot(ctx)
	if err != nil || len(snapshot.Sessions) != 1 || snapshot.Sessions[0].ID != second.id {
		t.Fatalf("snapshot after targeted revoke: %+v, %v", snapshot, err)
	}
	if n, err := mgr.RevokeAll(ctx, concApprover, nil); err != nil || n != 1 {
		t.Fatalf("RevokeAll = %d, %v", n, err)
	}
	snapshot, err = mgr.StatusSnapshot(ctx)
	if err != nil || len(snapshot.Sessions) != 0 {
		t.Fatalf("snapshot after RevokeAll: %+v, %v", snapshot, err)
	}
}

func TestSweeperReclaimsExpiredRequestAndEmptySlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := newTimingManager(t, testConfig(), WithSweeperInterval(time.Minute), WithTerminalGrace(time.Minute))
		defer mgr.Close()
		start := time.Now()
		identity := newTestIdentity(t, mgr)
		req := timingRequest(t, mgr, identity, "", nil)
		sleepUntil(t, req.ExpiresAt)
		if _, live := mgr.SessionLive(req.SessionID); live {
			t.Fatal("expired request kept its slot")
		}
		if st, ok := pendingState(t, mgr, req.RequestID); !ok || st != RequestExpired {
			t.Fatalf("terminal summary missing: %s, %v", st, ok)
		}
		sleepUntil(t, start.Add(requestExpiryDuration+2*time.Minute))
		if _, ok := pendingState(t, mgr, req.RequestID); ok {
			t.Fatal("sweeper retained expired terminal summary")
		}
	})
}

func TestProxyHotPathDoesNotAcquireEnrollmentMutex(t *testing.T) {
	cfg := testConfig()
	const tok = "gwc_proxy_lockfree_token_0123456789___________A"
	cfg.Clients = map[string]config.ClientConfig{
		"agent": {TokenHash: config.HashClientToken(tok)},
	}
	cfg.AgentIdentity = enrolled.Namespace(t, time.Now())
	mgr, err := NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer mgr.Close()

	// IsAgentLocked must not take mgr.mu.
	mgr.mu.Lock()
	locked := mgr.IsAgentLocked()
	mgr.mu.Unlock()
	if locked {
		t.Fatal("IsAgentLocked() = true on unlocked manager")
	}

	req, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, tok)
	// Inside enrollment.Admit's callback, enrollment.mu is held. Calling
	// IsAgentLocked, AuthorizeToken, and AuthorizeHetznerToken must complete
	// without trying to acquire enrollment.mu (which would deadlock).
	if err := mgr.enrollment.Admit(req, func(enroll.Peer) error {
		if mgr.IsAgentLocked() {
			t.Fatal("IsAgentLocked() = true while unlocked")
		}
		if _, err := mgr.AuthorizeToken(t.Context(), "gwb_nonexistent", "https://api.example.com", nil); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("AuthorizeToken err = %v, want ErrInvalidToken", err)
		}
		if _, err := mgr.AuthorizeHetznerToken(t.Context(), "gwh_nonexistent", "staging"); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("AuthorizeHetznerToken err = %v, want ErrInvalidToken", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("enrollment.Admit: %v", err)
	}
}

// Concurrent NewUnlocked calls sharing a *config.Config input must not mutate
// cfg.Generation in place.
func TestNewUnlockedDoesNotMutateSharedConfig(t *testing.T) {
	cfg := testConfig()
	cfg.Clients = nil
	cfg.Generation = 0

	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mgr, err := NewUnlocked(cfg, auditlog.New(nil, 20))
			if err != nil {
				errs <- err
				return
			}
			defer mgr.Close()
			if got := mgr.Config().Generation; got != 1 {
				errs <- fmt.Errorf("manager Config().Generation = %d, want 1", got)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if got := cfg.Generation; got != 0 {
			errs <- fmt.Errorf("shared cfg.Generation mutated to %d, want 0", got)
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if cfg.Generation != 0 {
		t.Fatalf("shared cfg.Generation = %d after NewUnlocked, want 0", cfg.Generation)
	}
}

// Both unattended startup and interactive unlock must deliver the published
// generation-1 config snapshot to WithOnUnlock callbacks.
func TestOnUnlockReceivesPublishedGeneration(t *testing.T) {
	fx := newLockedTestFixture(t)

	t.Run("interactive_unlock", func(t *testing.T) {
		var cbCfg *config.Config
		mgr, err := NewManager(fx.encYAML, fx.loadOptions(true), auditlog.New(&bytes.Buffer{}, 50),
			WithGitHubRepoResolver(githubrepo.Resolve),
			WithOnUnlock(func(cfg *config.Config) { cbCfg = cfg }),
		)
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		defer mgr.Close()
		if err := mgr.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New(fx.passphrase)}); err != nil {
			t.Fatalf("Unlock: %v", err)
		}
		if cbCfg == nil || cbCfg.Generation != 1 {
			t.Fatalf("interactive onUnlock cfg.Generation = %v, want 1", cbCfg)
		}
		if mgr.Config().Generation != 1 {
			t.Fatalf("mgr.Config().Generation = %d, want 1", mgr.Config().Generation)
		}
	})

	t.Run("unattended_startup", func(t *testing.T) {
		opts := fx.loadOptions(true)
		opts.Passphrase = fx.passphrase
		var cbCfg *config.Config
		mgr, err := NewManager(fx.encYAML, opts, auditlog.New(&bytes.Buffer{}, 50),
			WithGitHubRepoResolver(githubrepo.Resolve),
			WithOnUnlock(func(cfg *config.Config) { cbCfg = cfg }),
		)
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		defer mgr.Close()
		if cbCfg == nil || cbCfg.Generation != 1 {
			t.Fatalf("unattended onUnlock cfg.Generation = %v, want 1", cbCfg)
		}
		if mgr.Config().Generation != 1 {
			t.Fatalf("mgr.Config().Generation = %d, want 1", mgr.Config().Generation)
		}
	})
}

type closeContextBlockingWriter struct {
	startedOnce sync.Once
	started     chan struct{}
	release     chan struct{}
}

func (w *closeContextBlockingWriter) Write(p []byte) (int, error) {
	w.startedOnce.Do(func() { close(w.started) })
	<-w.release
	return len(p), nil
}

// CloseContext must bound audit draining to the caller's context deadline and
// return an incomplete-delivery error when the deadline expires.
func TestManagerCloseContextHonorsDeadline(t *testing.T) {
	w := &closeContextBlockingWriter{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	defer close(w.release)

	cfg := testConfig()
	cfg.Clients = nil
	mgr, err := NewUnlocked(cfg, auditlog.New(w, 20))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	mgr.audit.enqueue(deferredAudit{level: auditInfo, event: "config_reloaded"})
	mgr.audit.drainAsync()
	select {
	case <-w.started:
	case <-time.After(2 * time.Second):
		t.Fatal("audit drainer did not enter writer")
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	closeErr := mgr.CloseContext(ctx)
	elapsed := time.Since(start)
	if closeErr == nil || !strings.Contains(closeErr.Error(), "audit delivery incomplete") {
		t.Fatalf("CloseContext err = %v, want audit delivery incomplete", closeErr)
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("CloseContext took %v with a 100ms context, want <= 600ms", elapsed)
	}
}
