package credservice

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

func TestCredentialUsageIsBoundedAndSurvivesReload(t *testing.T) {
	var usage credentialUsage
	usage.configure([]cfgval.CredentialSummary{{Name: "github_token"}, {Name: "secret:old"}})
	now := time.Now().UTC()
	usage.record("github_token", now)
	usage.record("github_token", now.Add(-time.Hour))
	usage.record("secret:old", now)
	usage.record("unknown", now)
	snap := usage.snapshot()
	if len(snap) != 2 || !snap["github_token"].Equal(now) {
		t.Fatal(snap)
	}
	delete(snap, "github_token")
	usage.configure([]cfgval.CredentialSummary{{Name: "github_token"}, {Name: "box:build:agent"}})
	snap = usage.snapshot()
	if len(snap) != 2 || !snap["github_token"].Equal(now) || !snap["box:build:agent"].IsZero() {
		t.Fatal(snap)
	}
}

func TestCredentialUsageSurvivesRestart(t *testing.T) {
	cfg := enrolled.Config(t, testConfig(), time.Now())
	key, err := cfg.Database.Key()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(key)
	wantID := fmt.Sprintf("%x", digest[:8])
	const name = "secret:openai"
	m := reopenStore(t, cfg)
	c, err := m.getCore()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Minute).Add(-time.Hour)
	c.usage.record(name, at)
	c.usage.record(name, at.Add(37*time.Second))
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dbPath(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(name)) || bytes.Contains(data, key) || bytes.Contains(data, []byte(cfg.Database.EncryptionKey.Reveal())) {
		t.Fatal("database contains unencrypted usage or key material")
	}
	m = reopenStore(t, cfg)
	snap, err := m.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if snap.DatabaseKeyID != wantID {
		t.Error("wrong database key fingerprint")
	}
	if last := snap.CredentialUsage[name]; !last.Equal(at.Add(37 * time.Second)) {
		t.Errorf("wrong last use after restart: %v", last)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	secret := cfg.Secrets["openai"]
	delete(cfg.Secrets, "openai")
	m = reopenStore(t, cfg)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.Secrets["openai"] = secret
	m = reopenStore(t, cfg)
	snap, err = m.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if last, ok := snap.CredentialUsage[name]; !ok || !last.IsZero() {
		t.Error("re-added credential inherited its predecessor's usage")
	}
}
