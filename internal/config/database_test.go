package config

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
)

func TestDatabaseKeyRequiredAndLegacyDigest(t *testing.T) {
	gh, _ := testSSHPrivateKeyPEM(t)
	signer, _ := testSSHPrivateKeyPEM(t)
	data := sampleConfigYAML(t, gh, signer)
	const block = "database:\n  encryption-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"
	old := bytes.Replace(data, []byte(block), nil, 1)
	if bytes.Equal(data, old) {
		t.Fatal("missing database block in fixture")
	}
	for _, bad := range []string{"", "missing-private-key-canary", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "AAECAwQ="} {
		input := old
		if bad != "" {
			input = append([]byte("database:\n  encryption-key: "+bad+"\n"), old...)
		}
		if _, err := ParseStrict(input); err == nil || !strings.Contains(err.Error(), "database.encryption-key") || bad != "" && strings.Contains(err.Error(), bad) {
			t.Fatalf("missing, invalid or exposed key validation: %v", err)
		}
	}
	cfg, err := ParseStrict(data)
	if err != nil {
		t.Fatal(err)
	}
	// Reproduce the exact rc.3 digest before adding the database block.
	library := cfg.Library.Digest()
	want := sha256.Sum256(append(library[:], old...))
	if cfg.LegacySourceDigest() != want || cfg.SourceDigest() == want {
		t.Fatal("old config cannot authenticate rc.3 approvals")
	}
	for _, edit := range [][]byte{
		bytes.Replace(data, []byte("owner: alice"), []byte("owner: bob"), 1),
		append(append([]byte{}, data...), '\n'),
	} {
		next, err := ParseStrict(edit)
		if err != nil {
			t.Fatal(err)
		}
		if next.LegacySourceDigest() == want {
			t.Fatal("other edits retained rc.3 approvals")
		}
	}
}

func TestExampleEncryptsDatabaseKey(t *testing.T) {
	k := generateTestAgeKey(t)
	plain := loadFilledExampleWithArmoredAgeIdentity(t, k, "storage-test")
	encrypted := encryptWithMetadata(t, plain, k.recipient, loadExampleBootstrapRule(t, k.recipient))
	root, err := decodeSingleMappingYAML(encrypted, "encrypted example")
	if err != nil {
		t.Fatal(err)
	}
	db := findMappingValue(root, "database")
	if db == nil {
		t.Fatal("example has no database block")
	}
	key := findMappingValue(db, "encryption-key")
	if key == nil || !isSOPSEncryptedScalar(key) {
		t.Fatal("sample SOPS rule left database key readable before unlock")
	}
}
