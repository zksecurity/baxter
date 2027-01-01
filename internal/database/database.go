// Package database stores Baxter's durable state. The enrollment writer lock
// must be held for the lifetime of a Store. No audit log is read or written here.
package database

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	_ "modernc.org/sqlite"
)

const Filename = "baxter.db"

type Store struct {
	mu     sync.Mutex
	db     *sql.DB
	file   os.FileInfo
	path   string
	keys   keys
	fenced func() bool // Reads an atomic latch. Never calls back into a lock.
}

type Tx struct {
	*sql.Tx
	keys *keys
}

// Do serializes transactions and closing. A callback must never call back
// into the manager or the enrollment service (both can already hold locks).
func (s *Store) Do(fn func(*Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.doLocked(fn)
}

func (s *Store) doLocked(fn func(*Tx) error) error {
	if s.db == nil {
		return errors.New("database: closed")
	}
	if s.fenced != nil && s.fenced() {
		return errors.New("database: namespace fenced")
	}
	if fi, err := privateFile(s.path); err != nil || !os.SameFile(fi, s.file) {
		return errors.New("database: state file was moved or replaced")
	}
	if err := checkFiles(s.path, false); err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(&Tx{tx, &s.keys}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	s.keys = keys{}
	return err
}

func privateFile(path string) (os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 || !ok || int(st.Uid) != os.Geteuid() || st.Nlink != 1 {
		return nil, fmt.Errorf("database: %s must be a private regular file (0600)", filepath.Base(path))
	}
	return fi, nil
}

// A writer can recover a hot rollback journal while it holds the enrollment
// lock. Offline inspection must not recover or remove it. WAL is never used.
func checkFiles(path string, readOnly bool) error {
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return err
	}
	st, ok := dir.Sys().(*syscall.Stat_t)
	if !dir.IsDir() || dir.Mode().Perm() != 0700 || !ok || int(st.Uid) != os.Geteuid() {
		return errors.New("database: expected an owned private state directory (0700)")
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		_, err := privateFile(path + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if suffix != "-journal" {
			return errors.New("database: unexpected WAL or shared memory file")
		}
		if readOnly {
			return errors.New("database: rollback journal present, writer recovery required")
		}
	}
	return nil
}

func connect(path string, k keys, readOnly bool) (*Store, error) {
	if err := checkFiles(path, readOnly); err != nil {
		return nil, err
	}
	fi, err := privateFile(path)
	if err != nil {
		return nil, err
	}
	// SQLite can create WAL sidecars just by opening an existing WAL-mode
	// file. Reject that header before asking SQLite to inspect the schema.
	if fi.Size() > 0 {
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		var header [20]byte
		_, err = io.ReadFull(f, header[:])
		f.Close()
		if err != nil || header[18] != 1 || header[19] != 1 {
			return nil, errors.New("database: invalid or unsupported rollback journal format")
		}
	}
	q := url.Values{"mode": {"rw"}, "_txlock": {"immediate"}, "_pragma": {
		"trusted_schema(OFF)", "foreign_keys(ON)", "synchronous(EXTRA)", "temp_store(MEMORY)", "secure_delete(ON)", "busy_timeout(3000)",
	}}
	if readOnly {
		q.Set("mode", "ro")
		q.Del("_txlock")
		q.Add("_pragma", "query_only(ON)")
	} else {
		q.Add("_pragma", "journal_mode(DELETE)")
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	for pragma, want := range map[string]string{
		"trusted_schema": "0", "foreign_keys": "1", "synchronous": "3", "temp_store": "2", "secure_delete": "1", "journal_mode": "delete",
	} {
		var got string
		if err := db.QueryRow("PRAGMA " + pragma).Scan(&got); err != nil || got != want {
			db.Close()
			return nil, fmt.Errorf("database: failed to verify %s", pragma)
		}
	}
	return &Store{db: db, file: fi, path: path, keys: k}, nil
}

// Namespace reads the same public enrollment metadata as verify-namespace
// did before SQLite. The operator verifies it against an independent digest.
// Unlock additionally authenticates it before accepting a single request.
func Namespace(dir string, maxBytes int) ([]byte, error) {
	return readNamespace(dir, maxBytes, true)
}

// RecoverNamespace may perform SQLite rollback. The caller must own the
// namespace writer lock, and still has to verify any independent checkpoint.
func RecoverNamespace(dir string, maxBytes int) ([]byte, error) {
	return readNamespace(dir, maxBytes, false)
}

func readNamespace(dir string, maxBytes int, readOnly bool) ([]byte, error) {
	db, err := connect(filepath.Join(dir, Filename), keys{}, readOnly)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var raw []byte
	err = db.Do(func(tx *Tx) error {
		steps, err := migrations(files)
		if err != nil {
			return err
		}
		if _, err = installed(tx, steps); err != nil {
			return err
		}
		return tx.QueryRow("SELECT snapshot FROM namespace WHERE id=1 AND length(snapshot)<=?", maxBytes).Scan(&raw)
	})
	if err != nil {
		return nil, fmt.Errorf("database: read namespace: %w", err)
	}
	return raw, nil
}

type witness struct {
	Snapshot [32]byte
	// Only present between the durable SQLite commit and retirement of the
	// original files. A crash can leave a subset of those files behind.
	Import map[string][32]byte `json:",omitempty"`
}

func (tx *Tx) setNamespace(raw []byte, legacy map[string][32]byte) error {
	b, err := tx.Encode("namespace", witness{sha256.Sum256(raw), legacy})
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO namespace VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET snapshot=excluded.snapshot, authenticator=excluded.authenticator", raw, b)
	return err
}

// WriteNamespace serializes the whole fence interval with *all* tables.
// Retiring an enrollment removes its timeline, including the T3 cursor.
func (s *Store) WriteNamespace(raw []byte, retired []string, fence func(commit func() error) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fence(func() error {
		return s.doLocked(func(tx *Tx) error {
			for _, name := range retired {
				if _, err := tx.Exec("DELETE FROM policy_agents WHERE name=?", name); err != nil {
					return err
				}
			}
			return tx.setNamespace(raw, nil)
		})
	})
}

func (tx *Tx) verify(raw []byte) (witness, error) {
	var b, snapshot []byte
	var w witness
	err := tx.QueryRow("SELECT snapshot,authenticator FROM namespace WHERE id=1 AND length(snapshot)=?", len(raw)).Scan(&snapshot, &b)
	if err != nil {
		return w, fmt.Errorf("database: read namespace identity: %w", err)
	}
	// Verify the namespace before applying migrations. A pre-v5 witness
	// was encrypted. Do not retry an invalid current record as an old one.
	var version int
	if err := tx.QueryRow("SELECT max(version) FROM schema_migrations").Scan(&version); err != nil {
		return w, err
	}
	decode := tx.Decode
	if version < 5 {
		decode = tx.DecodeSecret
	}
	if err := decode("namespace", b, &w); err != nil {
		return w, err
	}
	if w.Snapshot != sha256.Sum256(raw) || !bytes.Equal(raw, snapshot) {
		return w, errAuth
	}
	return w, nil
}
