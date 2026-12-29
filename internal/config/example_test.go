package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"golang.org/x/crypto/ssh"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/testfixture/agekey"
	"github.com/zksecurity/baxter/internal/testfixture/examplegateway"
)

func loadFilledExampleGatewayYAML(t *testing.T) []byte {
	t.Helper()
	return examplegateway.Filled(t, filepath.Join("..", ".."))
}

func indentBlock(text, prefix string) string {
	return examplegateway.Indent(text, prefix)
}

func TestExampleGatewayConfigValid(t *testing.T) {
	filled := loadFilledExampleGatewayYAML(t)

	cfg, err := ParseStrict(filled)
	if err != nil {
		t.Fatalf("ParseStrict(examples/baxter.yaml) failed: %v", err)
	}

	if cfg.Instance != "main" {
		t.Errorf("instance = %q, want main", cfg.Instance)
	}
	if cfg.Agent.HTTPSOrigin == "" {
		t.Errorf("expected agent section to be populated, got %+v", cfg.Agent)
	}
	if len(cfg.Clients) < 2 {
		t.Errorf("expected multiple example clients, got %d", len(cfg.Clients))
	}
	if cfg.Owner != "alice" {
		t.Errorf("expected an owner")
	}
	if cfg.Signing.Key.IsEmpty() {
		t.Errorf("expected signing.key to be populated")
	}
	if len(cfg.Boxes) == 0 {
		t.Errorf("expected boxes to be populated")
	}
	for name, box := range cfg.Boxes {
		if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(box.HostKey)); err != nil {
			t.Errorf("boxes.%s.host-key is not a valid SSH public key: %v", name, err)
		}
	}
	for i, hk := range cfg.GitHub.HostKeys {
		if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hk)); err != nil {
			t.Errorf("github.host-keys[%d] is not a valid SSH public key: %v", i, err)
		}
	}
	if len(cfg.Secrets) < 3 {
		t.Errorf("expected at least 3 example secrets, got %d", len(cfg.Secrets))
	}

	if !strings.Contains(cfg.ClientPolicy("codex"), "gh_read_repo") || cfg.ClientPolicy("claude") != "" {
		t.Fatal("the example should limit the configured client and leave the other denied")
	}
}
func TestExampleSOPSRulesBootstrapAndDecrypt(t *testing.T) {
	// A secret name can collide with a top-level bootstrap key.
	filled := []byte(strings.NewReplacer(
		"  example-api:\n", "  idp:\n",
		"token:use example-api", "token:use idp",
	).Replace(string(loadFilledExampleGatewayYAML(t))))

	rawSOPS, err := os.ReadFile(filepath.Join("..", "..", "examples", ".sops.yaml"))
	if err != nil {
		t.Fatalf("read examples/.sops.yaml: %v", err)
	}

	// Run the documented age-keygen command with its default options.
	generated, err := exec.Command("go", "run", "-p", "4", "filippo.io/age/cmd/age-keygen").Output()
	if err != nil {
		t.Fatalf("age-keygen: %v", err)
	}
	identities, err := parseAgeIdentities(string(generated))
	if err != nil || len(identities) != 1 {
		t.Fatalf("parse generated age identity: %v", err)
	}
	defer wipeIdentities(identities)
	recipient := identityRecipient(identities[0])
	if !strings.HasPrefix(recipient, "age1pq1") {
		t.Fatal("default age-keygen did not generate a hybrid recipient")
	}
	const passphrase = "example-test-unlock-passphrase"
	blob := agekey.ArmorWithWorkFactor(t, string(generated), passphrase, maxIdentityWorkFactor)
	filled = []byte(strings.Replace(string(filled), `  -----BEGIN AGE ENCRYPTED FILE-----
  REPLACE_ME_PASSPHRASE_ENCRYPTED_AGE_IDENTITY
  -----END AGE ENCRYPTED FILE-----`, indentBlock(blob, "  "), 1))

	const placeholder = "age1REPLACE_ME_BAXTER_AGE_PUBLIC_KEY"
	sopsYAML := strings.Replace(string(rawSOPS), placeholder, recipient, 1)
	tmpDir := t.TempDir()
	sopsConfPath := filepath.Join(tmpDir, ".sops.yaml")
	if err := os.WriteFile(sopsConfPath, []byte(sopsYAML), 0o600); err != nil {
		t.Fatalf("write temp .sops.yaml: %v", err)
	}

	rule, err := sopsconfig.LoadCreationRuleForFile(sopsConfPath, filepath.Join(tmpDir, "baxter.sops.yaml"), nil)
	if err != nil {
		t.Fatalf("LoadCreationRuleForFile(examples/.sops.yaml): %v", err)
	}
	if len(rule.KeyGroups) != 1 || len(rule.KeyGroups[0]) != 1 || rule.KeyGroups[0][0].ToString() != recipient {
		t.Fatal("expected one hybrid recipient")
	}

	// Build a SOPS tree using the exact rule from examples/.sops.yaml.
	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(filled)
	if err != nil {
		t.Fatalf("LoadPlainFile: %v", err)
	}

	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:               rule.KeyGroups,
			ShamirThreshold:         rule.ShamirThreshold,
			UnencryptedRegex:        rule.UnencryptedRegex,
			UnencryptedCommentRegex: rule.UnencryptedCommentRegex,
			EncryptedRegex:          rule.EncryptedRegex,
			LastModified:            time.Now().UTC(),
			Version:                 "3.13.3",
		},
	}

	dataKey, errs := tree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{keyservice.NewLocalClient()})
	if len(errs) > 0 {
		t.Fatalf("GenerateDataKeyWithKeyServices: %v", errs)
	}
	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dataKey, cipher)
	if err != nil {
		t.Fatalf("tree.Encrypt: %v", err)
	}
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(
		mac,
		dataKey,
		tree.Metadata.LastModified.Format(time.RFC3339),
	)
	if err != nil {
		t.Fatalf("encrypt MAC: %v", err)
	}
	encryptedYAML, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatalf("EmitEncryptedFile: %v", err)
	}

	// 1. Pre-unlock bootstrap fields must remain readable without decryption.
	bs, err := ParseBootstrapStatusPage(encryptedYAML)
	if err != nil {
		t.Fatalf("ParseBootstrapStatusPage failed on SOPS-encrypted example: %v", err)
	}
	if bs.Instance != "main" {
		t.Errorf("bootstrap instance = %q, want main", bs.Instance)
	}
	if bs.ListenAddr == "" || bs.ListenCert == "" || bs.ListenKey.IsEmpty() {
		t.Errorf("bootstrap listen fields incomplete: %+v", bs)
	}
	if bs.Addr == "" || bs.Cert == "" || bs.Key.IsEmpty() || bs.BaseURL == "" || bs.UIClientID == "" {
		t.Errorf("bootstrap status-page fields incomplete: %+v", bs)
	}
	if bs.Issuer == "" || bs.GroupsClaim == "" || bs.GroupsScope == "" || bs.UsernameClaim == "" || !bs.UsernameClaimUnique {
		t.Errorf("bootstrap idp fields incomplete: %+v", bs)
	}
	if bs.Owner != "alice" {
		t.Errorf("bootstrap owner missing")
	}
	bootstrapCA, err := ParseBootstrapClientCACert(encryptedYAML)
	if err != nil {
		t.Fatalf("ParseBootstrapClientCACert failed on SOPS-encrypted example: %v", err)
	}

	gotBlob, err := readEncryptedAgeIdentity(encryptedYAML)
	if err != nil || gotBlob != strings.TrimSpace(blob) {
		t.Fatalf("armored identity did not survive the example's SOPS rule: %v", err)
	}

	// 2. Secrets, private keys, client hashes, namespace metadata, and policies must be encrypted.
	encText := string(encryptedYAML)
	mustBeEncrypted := []string{
		"ghp_REPLACE_ME_GITHUB_TOKEN",
		"sk-REPLACE_ME_EXAMPLE_API_KEY",
		"REPLACE_ME_K8S_BEARER_TOKEN",
		"REPLACE_ME_K8S_SERVICE_ACCOUNT_TOKEN",
		"qk-REPLACE_ME_SEARCH_API_KEY",
		"REPLACE_ME_HCLOUD_STAGING_TOKEN",
		"REPLACE_ME_HCLOUD_PROD_TOKEN",
		"REPLACE_ME_HCLOUD_PROD_RO_TOKEN",
		"REPLACE_ME_CF_DNS_EXAMPLE_COM_TOKEN",
		"REPLACE_ME_CF_WORKERS_TOKEN",
		"sha256:0000000000000000000000000000000000000000000000000000000000000001",
		"BEGIN OPENSSH PRIVATE KEY",
		"BEGIN PRIVATE KEY",
		"/var/lib/baxter/names",
		"ns_0123456789abcdef0123456789abcdef",
		`gh_read_repo("acme/widgets").`,
	}
	for _, secret := range mustBeEncrypted {
		if strings.Contains(encText, secret) {
			t.Errorf("encrypted example unexpectedly contains plaintext %q", secret)
		}
	}
	// Only agent-identity.ca-cert (1 certificate) may appear in plaintext; upstream CAs stay encrypted.
	if got := strings.Count(encText, "BEGIN CERTIFICATE"); got != 1 {
		t.Errorf("encrypted example has %d plaintext certificates, want exactly 1 (agent-identity.ca-cert)", got)
	}

	opts := LoadOptions{
		Policy:     LoadPolicy{AllowedKeyTypes: []string{"age"}, AllowedRecipients: []string{recipient}},
		Passphrase: passphrase,
	}
	cfg, err := DecryptAndLoad(encryptedYAML, opts)
	if err != nil {
		t.Fatalf("decrypt example with armored identity: %v", err)
	}
	if cfg.Instance != "main" {
		t.Errorf("decrypted instance = %q, want main", cfg.Instance)
	}
	if got := agentpki.SPKIDigest(bootstrapCA.RawSubjectPublicKeyInfo); got != cfg.AgentIdentity.SPKIDigest() {
		t.Errorf("bootstrap CA SPKI = %q, want decrypted %q", got, cfg.AgentIdentity.SPKIDigest())
	}
	if got := cfg.Secrets["idp"].Value.Reveal(); got != "sk-REPLACE_ME_EXAMPLE_API_KEY" {
		t.Errorf("decrypted secret named idp = %q, want example API key", got)
	}

	// Placing # baxter-bootstrap above agent-identity: makes SOPS leave
	// ca-key, name-state-dir, and namespace-id in cleartext. That is the
	// operator's choice: every load/reload and bootstrap path accepts it.
	misplaced := strings.Replace(string(filled), "agent-identity:\n", "# baxter-bootstrap\nagent-identity:\n", 1)
	if misplaced == string(filled) {
		t.Fatal("failed to inject misplaced # baxter-bootstrap above agent-identity")
	}
	misplacedBranches, err := store.LoadPlainFile([]byte(misplaced))
	if err != nil {
		t.Fatalf("LoadPlainFile misplaced: %v", err)
	}
	misplacedTree := sops.Tree{
		Branches: misplacedBranches,
		Metadata: sops.Metadata{
			KeyGroups:               rule.KeyGroups,
			ShamirThreshold:         rule.ShamirThreshold,
			UnencryptedRegex:        rule.UnencryptedRegex,
			UnencryptedCommentRegex: rule.UnencryptedCommentRegex,
			EncryptedRegex:          rule.EncryptedRegex,
			LastModified:            time.Now().UTC(),
			Version:                 "3.13.3",
		},
	}
	misplacedKey, errs := misplacedTree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{keyservice.NewLocalClient()})
	if len(errs) > 0 {
		t.Fatalf("GenerateDataKeyWithKeyServices misplaced: %v", errs)
	}
	misplacedMAC, err := misplacedTree.Encrypt(misplacedKey, cipher)
	if err != nil {
		t.Fatalf("tree.Encrypt misplaced: %v", err)
	}
	misplacedTree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(
		misplacedMAC,
		misplacedKey,
		misplacedTree.Metadata.LastModified.Format(time.RFC3339),
	)
	if err != nil {
		t.Fatalf("encrypt MAC misplaced: %v", err)
	}
	misplacedEnc, err := store.EmitEncryptedFile(misplacedTree)
	if err != nil {
		t.Fatalf("EmitEncryptedFile misplaced: %v", err)
	}
	if !strings.Contains(string(misplacedEnc), "BEGIN PRIVATE KEY") {
		t.Fatal("expected SOPS with # baxter-bootstrap above agent-identity to leave ca-key in cleartext")
	}
	checkLoads := func(caller string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s(cleartext agent-identity) = %v, want it to load", caller, err)
		}
	}
	_, err = ParseBootstrapClientCACert(misplacedEnc)
	checkLoads("ParseBootstrapClientCACert", err)
	checkLoads("ValidateSOPSMetadata", ValidateSOPSMetadata(misplacedEnc, opts.Policy))
	_, err = DecryptAndLoad(misplacedEnc, opts)
	checkLoads("DecryptAndLoad", err)
	startupOpts, err := StartupLoadOptions(encryptedYAML, opts)
	if err != nil {
		t.Fatalf("StartupLoadOptions valid: %v", err)
	}
	_, retained, err := DecryptForReload(encryptedYAML, startupOpts)
	if err != nil {
		t.Fatalf("DecryptForReload valid: %v", err)
	}
	defer retained.Close()
	_, _, err = retained.Reload(misplacedEnc, opts)
	checkLoads("Reload", err)
}
