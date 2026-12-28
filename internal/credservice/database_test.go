package credservice

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/secretbox"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/database"
	"github.com/zksecurity/baxter/internal/namestore"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

func dbPath(cfg *config.Config) string {
	return filepath.Join(cfg.AgentIdentity.NameStateDir, database.Filename)
}

func dbExec(t *testing.T, db *database.Store, stmt string, args ...any) {
	t.Helper()
	if err := db.Do(func(tx *database.Tx) error {
		_, err := tx.Exec(stmt, args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func dbBytes(t *testing.T, db *database.Store, query string) []byte {
	t.Helper()
	var data []byte
	if err := db.Do(func(tx *database.Tx) error {
		return tx.QueryRow(query).Scan(&data)
	}); err != nil {
		t.Fatal(err)
	}
	return data
}

// Exercise rollback after a change has been made, without also preventing
// independent reads or approval saves.
func blockSecretWrites(t *testing.T, c *memoryCore) func() {
	t.Helper()
	dbExec(t, c.db, `CREATE TEMP TRIGGER fail_add AFTER INSERT ON secrets BEGIN SELECT RAISE(ABORT,'write failure'); END;
                    CREATE TEMP TRIGGER fail_change AFTER UPDATE ON secrets BEGIN SELECT RAISE(ABORT,'write failure'); END;
                    CREATE TEMP TRIGGER fail_remove AFTER DELETE ON secrets BEGIN SELECT RAISE(ABORT,'write failure'); END;`)
	return func() { dbExec(t, c.db, "DROP TRIGGER fail_add; DROP TRIGGER fail_change; DROP TRIGGER fail_remove") }
}

// Recreate exactly the legacy namespace in a different test directory.
// Tests can exercise import without modifying or downgrading an existing DB.
func legacyFixture(t *testing.T, cfg *config.Config) *config.Config {
	t.Helper()
	raw, err := database.Namespace(cfg.AgentIdentity.NameStateDir, namestore.DefaultMaxSnapshotBytes)
	if err != nil {
		t.Fatal(err)
	}
	copied, identity := *cfg, *cfg.AgentIdentity
	identity.NameStateDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(identity.NameStateDir, namestore.LockFilename), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(identity.NameStateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(identity.NameStateDir, namestore.SnapshotFilename), raw, 0600); err != nil {
		t.Fatal(err)
	}
	copied.AgentIdentity = &identity
	return &copied
}

func legacySecrets(t *testing.T, cfg *config.Config, content any) {
	t.Helper()
	plain, err := json.Marshal(content)
	if err != nil {
		t.Fatal(err)
	}
	info := "baxter/tokenized/v1\x00" + cfg.Instance + "\x00" + cfg.AgentIdentity.NamespaceID
	key, err := hkdf.Key(sha256.New, []byte(cfg.Tokenize.StorageKey().Reveal()), nil, info, 32)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [24]byte
	rand.Read(nonce[:])
	data := secretbox.Seal(nonce[:], plain, &nonce, (*[32]byte)(key))
	if err := os.WriteFile(filepath.Join(cfg.AgentIdentity.NameStateDir, "tokenized.v1"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestApprovalAndHistoryCommitTogether(t *testing.T) {
	cfg := enrolled.Config(t, testConfig(), time.Now())
	m := reopenStore(t, cfg)
	peer, id := enrollTestPeer(t, m)
	pending := propose(t, m, id, readPolicy)
	ctx := approveCtxWithTerms(t.Context(), m, pending.RequestID)
	// Abort after the approval write, before the timeline can commit.
	dbExec(t, m.core.db, `CREATE TEMP TRIGGER fail_event AFTER INSERT ON policy_events BEGIN SELECT RAISE(ABORT,'no space'); END;`)
	if _, err := m.ApproveRequest(ctx, pending.RequestID, cfg.Owner, nil); !errors.Is(err, errSaveState) {
		t.Fatalf("expected save failure: %v", err)
	}
	if got, err := m.ListIntents(t.Context(), id); err != nil || len(got.Intents) != 1 || got.Intents[0].Status != RequestPending {
		t.Fatal("failed approval installed authority")
	}
	h := historyFor(t, m, id)
	if h.Sequence != 0 || len(h.Events) != 0 {
		t.Fatal("failed approval produced a revision")
	}
	if page, err := m.ReviewRequest(t.Context(), pending.RequestID, cfg.Owner, nil); err != nil || page.State != RequestPending {
		t.Fatalf("proposal not retryable: %v", err)
	}
	dbExec(t, m.core.db, "DROP TRIGGER fail_event")
	approved, err := m.ApproveRequest(ctx, pending.RequestID, cfg.Owner, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m = reopenStore(t, cfg)
	id = admitTestPeer(t, m, peer)
	h = historyFor(t, m, id)
	if len(h.Events) != 1 || !h.Events[0].Manual || h.Events[0].Revision != 1 {
		t.Fatal("missing or duplicate manual policy after retry and restart")
	}
	before := dbBytes(t, m.core.db, "SELECT state FROM policy_agents")
	if _, err := m.DeleteIntent(t.Context(), id, approved.IntentID); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, dbBytes(t, m.core.db, "SELECT state FROM policy_agents")) {
		t.Fatal("revocation not saved")
	}
	stable := historyID(cfg.AgentIdentity.NamespaceID, id.principal().Name())
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m = reopenStore(t, cfg)
	h, err = m.PolicyHistory(t.Context(), stable, cfg.Owner)
	if err != nil || len(h.Events) != 2 || h.Events[1].RelatedRevision != 1 {
		t.Fatal("revocation did not point to the original policy")
	}
	if err := m.ManageOperator(t.Context(), cfg.Owner, nil, "delete", h.Agent, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := m.PolicyHistory(t.Context(), stable, cfg.Owner); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("deleted enrollment history accessible: %v", err)
	}
	if got := string(dbBytes(t, m.core.db, "SELECT count(*) FROM policy_events")); got != "0" {
		t.Fatalf("retired events %q", got)
	}
}

func TestDamagedHistoryDoesNotRestorePartialAuthority(t *testing.T) {
	for name, damage := range map[string]string{
		"missing":     "DELETE FROM policy_events",
		"edited":      "UPDATE policy_events SET payload = zeroblob(length(payload))",
		"renumbered":  "UPDATE policy_events SET revision = revision + 1",
		"wrong owner": "UPDATE policy_agents SET name='different-name'",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := enrolled.Config(t, testConfig(), time.Now())
			m := reopenStore(t, cfg)
			_, id := enrollTestPeer(t, m)
			approveRules(t, m, id, readPolicy)
			dbExec(t, m.core.db, damage)
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				reopened, err := NewUnlocked(cfg, nil)
				if err == nil {
					reopened.Close()
					t.Fatal("a damaged timeline reactivated a human approval")
				}
				if !errors.Is(err, errHistory) {
					t.Fatalf("unexpected restart error: %v", err)
				}
			}
		})
	}
}

func TestImportLegacyApprovalsAndStoredSecrets(t *testing.T) {
	cfg := storedConfig()
	m, c := reloadTestCore(t, cfg)
	peer, id := enrollTestPeer(t, m)
	approved := approveRules(t, m, id, ownStored)
	name := id.principal().Name()
	c.mu.Lock()
	rows := c.snapshotLocked()
	digest := c.approvalDigestLocked(cfg.SourceDigest())
	c.mu.Unlock()
	if len(rows) != 1 || len(rows[0].Intents) != 1 {
		t.Fatal("bad legacy fixture")
	}
	// Legacy savedIntent had neither a policy revision nor a recorded bit.
	rows[0].Intents[0].Recorded = false
	rows[0].Intents[0].PolicyVersion = 0
	raw, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	cfg = legacyFixture(t, cfg)
	ai := cfg.AgentIdentity
	key := sha256.Sum256([]byte("baxter/approvals/v1\x00" + cfg.Instance + "\x00" + ai.NamespaceID + "\x00" + ai.CAKey))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	seal, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	data := seal.Seal(nil, nil, raw, digest[:])
	if err := os.WriteFile(filepath.Join(ai.NameStateDir, "approvals.v1"), data, 0600); err != nil {
		t.Fatal(err)
	}
	row := savedSecret{ID: name + "/2", CreatorID: id.ID(), CreatorName: name, Client: enrolled.Client, CreatedAt: time.Now().UTC(), Value: []byte(storedCanary)}
	legacySecrets(t, cfg, savedStore{Secrets: []savedSecret{row}, Numbers: map[string]uint32{name: 7}})
	for _, k := range []string{"", "wrong legacy key"} {
		wrong := *cfg
		wrong.Tokenize.EncryptionKey = secret.New(k)
		if opened, err := NewUnlocked(&wrong, nil); err == nil {
			opened.Close()
			t.Fatal("lost old tokenized data by accepting invalid key")
		}
		if _, err := os.Stat(dbPath(cfg)); !os.IsNotExist(err) {
			t.Fatal("published partial state")
		}
		for _, file := range []string{"snapshot.json", "approvals.v1", "tokenized.v1"} {
			if _, err := os.Stat(filepath.Join(ai.NameStateDir, file)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for range 2 {
		m = reopenStore(t, cfg)
		id = admitTestPeer(t, m, peer)
		if list, err := m.ListIntents(t.Context(), id); err != nil || len(list.Intents) != 1 || list.Intents[0].ID != approved {
			t.Fatal("legacy approval lost")
		}
		h := historyFor(t, m, id)
		if len(h.Events) != 1 || h.Events[0].Revision != 1 || !h.Events[0].Manual {
			t.Fatal("legacy policy omitted or duplicated")
		}
		for _, file := range []string{"snapshot.json", "approvals.v1", "tokenized.v1"} {
			if _, err := os.Stat(filepath.Join(ai.NameStateDir, file)); !os.IsNotExist(err) {
				t.Fatal("old files still present after migration")
			}
		}
		if list := listStored(t, m, peer); len(list) != 1 || list[0].Ref != "bxref:stored/"+row.ID {
			t.Fatal("stored reference changed")
		}
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		cfg.Tokenize.EncryptionKey = secret.String{}
	}
	m = reopenStore(t, cfg)
	if next, _ := storeNamedSecret(t, m, peer, "next", "new value", ""); next != name+"/next" {
		t.Fatalf("new reference after import: %q", next)
	}
	if err := m.core.db.Do(func(tx *database.Tx) error {
		var blob []byte
		if err := tx.QueryRow("SELECT payload FROM secret_counters").Scan(&blob); err != nil {
			return err
		}
		var numbers map[string]uint32
		if err := tx.Decode("secret_counters", blob, &numbers); err != nil {
			return err
		}
		if numbers[name] != 7 {
			t.Error("legacy counter changed during named creation")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	dbExec(t, m.core.db, "DELETE FROM secret_counters")
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if opened, err := NewUnlocked(cfg, nil); err == nil {
		opened.Close()
		t.Fatal("lost counter reset the reference sequence")
	}
}
