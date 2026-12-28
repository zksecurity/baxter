package credservice

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
)

func TestTokenizeRequiresKey(t *testing.T) {
	for _, value := range []string{"", "  \n\t", "bad key"} {
		cfg := enrolled.Config(t, storedConfig(), time.Now())
		cfg.Database.EncryptionKey = secret.New(value)
		if opened, err := NewUnlocked(cfg, nil); err == nil {
			_ = opened.Close()
			t.Fatal("missing or malformed database key allowed unlock")
		}
		if _, err := os.Stat(dbPath(cfg)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid key created a database")
		}
	}
}

func reopenStore(t *testing.T, cfg *config.Config) *Manager {
	t.Helper()
	m, err := NewUnlocked(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func TestTokenizedSnapshot(t *testing.T) {
	cfg := storedConfig()
	cfg.Tokenize.EncryptionKey = secret.New(" \n\t" + enrolled.TokenizeKey.Reveal() + " \n")
	m, c := reloadTestCore(t, cfg)
	peer, owner := enrollTestPeer(t, m)
	approveRules(t, m, owner, ownStored)
	const description = "private staging account"
	id, ref := storeSecret(t, m, peer, storedCanary, description)
	path := dbPath(cfg)
	read := func() []byte {
		data, err := os.ReadFile(path)
		if err != nil || len(data) < 40 {
			t.Fatal("missing or short encrypted snapshot")
		}
		return data
	}
	initial := read()
	before := dbBytes(t, c.db, "SELECT payload FROM secrets")
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("secret file must be private")
	}
	for _, s := range []string{"StoredSecretCanary", base64.StdEncoding.EncodeToString([]byte(storedCanary)), description, id, enrolled.DatabaseKey, enrolled.TokenizeKey.Reveal()} {
		if bytes.Contains(initial, []byte(s)) {
			t.Fatal("snapshot exposed secret material or metadata")
		}
	}
	other, _ := storeSecret(t, m, peer, "second", "")
	if rec := deleteStored(m, t.Context(), peer, other); rec.Code != http.StatusNoContent {
		t.Fatal("delete failed")
	}
	// A metadata update reseals the encrypted row with a new nonce.
	if err := m.SetStoredEnabled(t.Context(), owner.ID(), id, false, concApprover, nil); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before[:24], dbBytes(t, c.db, "SELECT payload FROM secrets")[:24]) {
		t.Fatal("reused nonce on rewrite")
	}
	if err := m.SetStoredEnabled(t.Context(), owner.ID(), id, true, concApprover, nil); err != nil {
		t.Fatal(err)
	}

	next := *cfg
	next.Database.EncryptionKey = secret.New(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{27}, 32)))
	if err := m.applyConfig(c, &next, nil); !errors.Is(err, errReloadRestartRequired) {
		t.Fatal("changing the key on reload must leave the running store alone")
	}
	if redeemStored(t, m, peer, id) != storedCanary {
		t.Fatal("rejected reload changed the stored value")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	saved := read()
	refuse := func(reason string, cfg *config.Config) {
		t.Helper()
		if opened, err := NewUnlocked(cfg, nil); err == nil {
			_ = opened.Close()
			t.Fatal("unexpected success with " + reason)
		}
	}
	refuse("wrong key", &next)
	next = *cfg
	next.Instance += "-other"
	refuse("another instance", &next)
	next = *cfg
	next.Database.EncryptionKey = secret.String{}
	refuse("missing key", &next)
	if !bytes.Equal(saved, read()) {
		t.Fatal("failed opens changed the database")
	}

	setFile := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	damaged := reopenStore(t, cfg)
	dbExec(t, damaged.core.db, "UPDATE secrets SET payload=zeroblob(length(payload))")
	if err := damaged.Close(); err != nil {
		t.Fatal(err)
	}
	refuse("corrupt ciphertext", cfg)
	setFile(saved)
	damaged = reopenStore(t, cfg)
	// Drop only the reservation of a deleted credential, leaving every active row intact.
	dbExec(t, damaged.core.db, "DELETE FROM stored_names WHERE ref NOT IN (SELECT ref FROM secrets)")
	if err := damaged.Close(); err != nil {
		t.Fatal(err)
	}
	refuse("missing reservation for a deleted credential", cfg)
	setFile(saved[:20])
	refuse("truncated file", cfg)
	setFile(saved)
	cfg.Tokenize.EncryptionKey = secret.String{} // Only the importer uses this key.
	testPolicy(cfg, storageRules)
	restored := reopenStore(t, cfg)
	view := listStored(t, restored, peer)
	if len(view) != 1 || view[0].Ref != ref.Ref || view[0].Description != description {
		t.Fatal("config edits lost secrets or restored a deleted reference")
	}
}

func TestTokenizedStoreWriteFailures(t *testing.T) {
	cfg := storedConfig()
	m, c := reloadTestCore(t, cfg)
	peer, owner := enrollTestPeer(t, m)
	id, _ := storeSecret(t, m, peer, storedCanary, "")
	reader, _ := enrollTestPeer(t, m)
	approveRules(t, m, owner, ownStored)
	redeemStored(t, m, peer, id)
	approveStored(t, m, reader, "redeem", id)
	path := dbPath(cfg)
	resume := blockSecretWrites(t, c)
	if err := m.SetStoredEnabled(t.Context(), owner.ID(), id, false, concApprover, nil); err == nil {
		t.Fatal("disabled credential without persisting the change")
	}
	create := control(m, t.Context(), peer, http.MethodPost, routeTokenize, `{"name":"failed","value":"failed creation"}`)
	all := control(m, t.Context(), peer, http.MethodDelete, routeTokenize, "")
	for _, r := range []*httptest.ResponseRecorder{create, deleteStored(m, t.Context(), peer, id), all} {
		if p := controlProblem(t, r, http.StatusServiceUnavailable); p.Code != errcode.TokenizeUnavailable || strings.Contains(p.Message, path) {
			t.Fatal("unsafe or unclear storage error")
		}
	}
	if n, err := m.DeleteStoredSecrets(t.Context(), owner.ID(), "", concApprover, nil); n != 0 || err == nil {
		t.Fatal("failed batch deletion reported success")
	}
	if len(listStored(t, m, peer)) != 1 || len(storedGrantTerms(t, m, peer)) != 2 || redeemStored(t, m, reader, id) != storedCanary {
		t.Fatal("failed writes affected the live secret or grants")
	}

	resume()
	approvals := dbBytes(t, c.db, "SELECT payload FROM approvals")
	if n, err := m.DeleteStoredSecrets(t.Context(), owner.ID(), "", concApprover, nil); n != 1 || err != nil {
		t.Fatal("retry failed")
	}
	// Even stale, authenticated approvals cannot bring back a deleted value.
	dbExec(t, c.db, "UPDATE approvals SET payload=?", approvals)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	restored := reopenStore(t, cfg)
	if len(listStored(t, restored, peer)) != 0 || len(storedGrantTerms(t, restored, reader)) != 0 {
		t.Fatal("deleted secret or its grant returned")
	}
	redeemStoredProblem(t, restored, reader, id, http.StatusForbidden)
}
