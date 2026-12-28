package database

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Options is used only while the caller owns the namespace writer lock.
// Import is a one-time decoder for the files that predate SQLite.
type Options struct {
	Dir, Instance, Namespace string
	Key                      []byte
	Import                   func(tx *Tx, approvals, secrets []byte) error
	Fenced                   func() bool
}

// Open never creates a replacement for a broken or missing database. First
// use requires the original, independently initialized namespace snapshot.
func Open(o Options, snapshot []byte) (*Store, error) {
	k, err := derive(o.Key, o.Instance, o.Namespace)
	if err != nil {
		return nil, err
	}
	defer func() { k = keys{} }()
	steps, err := migrations(files)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(o.Dir, Filename)
	if o.Fenced != nil && o.Fenced() {
		return nil, errors.New("database: namespace fenced")
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		// In particular, never attach a new file to an old rollback journal.
		if err := checkFiles(path, true); err != nil {
			return nil, err
		}
		if err := create(o, snapshot, k, steps); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	s, err := connect(path, k, false)
	if err != nil {
		return nil, err
	}
	s.fenced = o.Fenced
	var w witness
	err = s.Do(func(tx *Tx) error {
		// Authenticate before executing any upgrade on an existing store.
		var err error
		w, err = tx.verify(snapshot)
		if err != nil {
			return err
		}
		return migrate(tx, steps, false)
	})
	if err == nil {
		err = retire(s, o.Dir, snapshot, w.Import)
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

var originals = []string{"snapshot.json", "approvals.v1", "tokenized.v1"}

func original(dir, name string) ([]byte, error) {
	path := filepath.Join(dir, name)
	fi, err := privateFile(path)
	if err != nil {
		return nil, err
	}
	// The old enrollment and secret stores were capped at 16 and 128 MiB.
	if fi.Size() == 0 || fi.Size() > 256<<20 {
		return nil, fmt.Errorf("database: invalid size for %s", name)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if actual, err := f.Stat(); err != nil || !os.SameFile(actual, fi) {
		return nil, errors.New("database: source file replaced")
	}
	b, err := io.ReadAll(io.LimitReader(f, fi.Size()+1))
	if err != nil || int64(len(b)) != fi.Size() {
		return nil, fmt.Errorf("database: cannot read %s", name)
	}
	return b, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Build the complete database in a private file on the same filesystem.
// Before rename only rc.3 files are authoritative. After rename SQLite is
// authoritative even if the machine stops in the middle of retiring files.
func create(o Options, snapshot []byte, k keys, steps []migration) error {
	src := make(map[string][]byte)
	digests := make(map[string][32]byte)
	for _, name := range originals {
		b, err := original(o.Dir, name)
		if errors.Is(err, os.ErrNotExist) && name != "snapshot.json" {
			continue
		}
		if err != nil {
			return err
		}
		src[name] = b
		digests[name] = sha256.Sum256(b)
	}
	if !bytes.Equal(src["snapshot.json"], snapshot) {
		return errors.New("database: original namespace changed")
	}
	f, err := os.CreateTemp(o.Dir, ".baxter-import-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Close(); err != nil {
		return err
	}
	db, err := connect(tmp, k, false)
	if err != nil {
		return err
	}
	err = db.Do(func(tx *Tx) error {
		if err := migrate(tx, steps, true); err != nil {
			return err
		}
		if err := tx.setNamespace(snapshot, digests); err != nil {
			return err
		}
		if o.Import != nil {
			return o.Import(tx, src["approvals.v1"], src["tokenized.v1"])
		}
		if len(src) > 1 {
			return errors.New("database: missing legacy importer")
		}
		return nil
	})
	if closeErr := db.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	f, err = os.OpenFile(tmp, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	err = f.Sync()
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	dst := filepath.Join(o.Dir, Filename)
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		return errors.New("database: destination appeared during import")
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	return syncDir(o.Dir)
}

// Verify every remaining input before removing any. Never re-import an old
// snapshot after a crash or after an accidental downgrade. Remove the old
// namespace first so the previous binary can no longer admit agents.
func retire(db *Store, dir string, snapshot []byte, digests map[string][32]byte) error {
	var remove []string
	for _, name := range originals {
		b, err := original(dir, name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if sum, ok := digests[name]; !ok || sum != sha256.Sum256(b) {
			return fmt.Errorf("database: %s conflicts with migrated state", name)
		}
		remove = append(remove, filepath.Join(dir, name))
	}
	if len(digests) == 0 {
		return nil
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	for _, path := range remove {
		if err := os.Remove(path); err != nil {
			return err
		}
		if err := syncDir(dir); err != nil {
			return err
		}
	}
	return db.Do(func(tx *Tx) error { return tx.setNamespace(snapshot, nil) })
}
