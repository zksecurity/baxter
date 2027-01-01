package database

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
)

var initial = []byte(`{"revision":7}`)

func fixture(t *testing.T) Options {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state ?with #percent%")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	o := Options{Dir: dir, Instance: "fixture", Namespace: "names", Key: bytes.Repeat([]byte{7}, 32)}
	writeFile(t, o, "snapshot.json", initial)
	return o
}

func writeFile(t *testing.T, o Options, name string, b []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(o.Dir, name), b, 0600); err != nil {
		t.Fatal(err)
	}
}

func openStore(t *testing.T, o Options) *Store {
	t.Helper()
	db, err := Open(o, initial)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}

func failOpen(t *testing.T, o Options) error {
	t.Helper()
	db, err := Open(o, initial)
	if err == nil {
		db.Close()
		t.Fatal("unexpected successful open")
	}
	return err
}

func run(t *testing.T, s *Store, fn func(*Tx) error) {
	t.Helper()
	if err := s.Do(fn); err != nil {
		t.Fatal(err)
	}
}

func TestKeyIdentityAndRowBinding(t *testing.T) {
	o := fixture(t)
	db := openStore(t, o)
	path := filepath.Join(o.Dir, Filename)
	marker := []byte("this private payload should never appear in SQLite")
	run(t, db, func(tx *Tx) error {
		const label = "secrets/example"
		body := tx.Seal(label, marker)
		if bytes.Equal(body, tx.Seal(label, marker)) {
			t.Fatal("nonce reused")
		}
		if plain, err := tx.Open(label, body); err != nil || !bytes.Equal(plain, marker) {
			t.Fatal("sealed value failed to round trip")
		}
		if _, err := tx.Open("namespace", body); !errors.Is(err, errAuth) {
			t.Fatal("wrong record accepted")
		}
		if bytes.Equal(tx.Index("a", "key"), tx.Index("b", "key")) {
			t.Fatal("shared index domains")
		}
		body[len(body)-1] ^= 1
		if _, err := tx.Open(label, body); !errors.Is(err, errAuth) {
			t.Fatal("modified row accepted")
		}
		_, err := tx.Exec("INSERT INTO secrets VALUES(?,?)", []byte("example"), tx.Seal(label, marker))
		return err
	})
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if db.keys != (keys{}) || db.Do(func(*Tx) error { return nil }) == nil {
		t.Fatal("closed store still usable")
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, marker) {
		t.Fatalf("plaintext or unavailable database: %v", err)
	}
	for _, change := range []func(*Options){
		func(o *Options) { o.Key = nil }, func(o *Options) { o.Key = make([]byte, 32) },
		func(o *Options) { o.Namespace += "conflict" }, func(o *Options) { o.Instance += "conflict" },
	} {
		other := o
		change(&other)
		failOpen(t, other)
		again, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(data, again) {
			t.Fatal("modified database on failed unlock")
		}
	}
	db = openStore(t, o)
	run(t, db, func(tx *Tx) error {
		_, err := tx.Exec("UPDATE namespace SET authenticator=zeroblob(length(authenticator))")
		return err
	})
	db.Close()
	failOpen(t, o)
}

func TestPrivateFilesAndNoFallback(t *testing.T) {
	for _, mode := range []string{"permissions", "link", "hardlink", "directory", "dir link", "database moved", "wal", "shm", "journal link", "wal format", "missing after migration"} {
		t.Run(mode, func(t *testing.T) {
			o := fixture(t)
			s := openStore(t, o)
			path := filepath.Join(o.Dir, Filename)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			if mode != "database moved" {
				must(s.Close())
			}
			switch mode {
			case "permissions":
				must(os.Chmod(path, 0644))
			case "link":
				must(os.Rename(path, path+".real"))
				must(os.Symlink(path+".real", path))
			case "hardlink":
				must(os.Link(path, path+".other"))
			case "directory":
				must(os.Chmod(o.Dir, 0755))
			case "dir link":
				must(os.Rename(o.Dir, o.Dir+".real"))
				must(os.Symlink(o.Dir+".real", o.Dir))
			case "database moved":
				must(os.Rename(path, path+".real"))
				writeFile(t, o, Filename, nil)
				if s.Do(func(*Tx) error { t.Fatal("used replaced file"); return nil }) == nil {
					t.Fatal("replacement ignored")
				}
				must(s.Close())
				writeFile(t, o, "snapshot.json", initial)
			case "wal", "shm":
				writeFile(t, o, Filename+"-"+mode, nil)
			case "journal link":
				must(os.Symlink(path, path+"-journal"))
			case "wal format":
				b, err := os.ReadFile(path)
				must(err)
				b[18], b[19] = 2, 2
				writeFile(t, o, Filename, b)
			case "missing after migration":
				must(os.Remove(path))
			}
			if _, err := Namespace(o.Dir, 1024); err == nil {
				t.Fatal("inspection accepted invalid storage")
			}
			failOpen(t, o)
		})
	}
}

func TestWriteFence(t *testing.T) {
	var fenced atomic.Bool
	o := fixture(t)
	o.Fenced = fenced.Load
	s := openStore(t, o)
	run(t, s, func(tx *Tx) error {
		_, err := tx.Exec(`INSERT INTO policy_agents VALUES('a','leaf',x'01');
   INSERT INTO policy_events VALUES('a',1,NULL,x'02'); INSERT INTO policy_cursors VALUES('a',x'03');`)
		return err
	})
	updated := []byte(`{"revision":8}`)
	done := make(chan error, 1)
	fenceFailure := errors.New("unlink failed")
	err := s.WriteNamespace(updated, []string{"leaf"}, func(commit func() error) error {
		if err := commit(); err != nil {
			return err
		}
		if s.mu.TryLock() {
			s.mu.Unlock()
			t.Fatal("lost serialization while fence was present")
		}
		go func() { done <- s.Do(func(*Tx) error { return nil }) }()
		fenced.Store(true)
		return fenceFailure
	})
	if !errors.Is(err, fenceFailure) {
		t.Fatal(err)
	}
	if <-done == nil {
		t.Fatal("transaction slipped through a dirty namespace")
	}
	fenced.Store(false)
	run(t, s, func(tx *Tx) error {
		if _, err := tx.verify(updated); err != nil {
			return err
		}
		for _, table := range []string{"policy_agents", "policy_events", "policy_cursors"} {
			var n int
			if err := tx.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
				return err
			}
			if n != 0 {
				return fmt.Errorf("%s still holds a retired enrollment", table)
			}
		}
		return nil
	})
}

func TestHotJournal(t *testing.T) {
	const name = "BAXTER_TEST_CRASH_STORE"
	if dir := os.Getenv(name); dir != "" {
		// Exit without closing a transaction that has spilled pages to disk.
		s, err := connect(filepath.Join(dir, Filename), keys{}, false)
		if err != nil {
			t.Fatal(err)
		}
		run(t, s, func(tx *Tx) error {
			if _, err := tx.Exec(`PRAGMA cache_size=2; UPDATE namespace SET snapshot=x'01';
    CREATE TABLE spill(data BLOB); INSERT INTO spill VALUES(zeroblob(1048576));`); err != nil {
				return err
			}
			os.Exit(72)
			return nil
		})
		return
	}
	o := fixture(t)
	s := openStore(t, o)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHotJournal$")
	cmd.Env = append(os.Environ(), name+"="+o.Dir)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 72 {
		t.Fatalf("crash fixture: %v %s", err, out)
	}
	path := filepath.Join(o.Dir, Filename)
	journal := path + "-journal"
	before, err := os.ReadFile(journal)
	if err != nil || len(before) == 0 {
		t.Fatalf("no hot journal: %v", err)
	}
	if _, err := Namespace(o.Dir, 1024); err == nil {
		t.Fatal("offline inspection should require writer recovery")
	}
	after, err := os.ReadFile(journal)
	if err != nil || !bytes.Equal(after, before) {
		t.Fatal("inspection modified rollback journal")
	}
	snapshot, err := RecoverNamespace(o.Dir, 1024)
	if err != nil || !bytes.Equal(snapshot, initial) {
		t.Fatalf("did not recover: %q, %v", snapshot, err)
	}
	if _, err := os.Stat(journal); !os.IsNotExist(err) {
		t.Fatal("journal not retired")
	}
	openStore(t, o)
}
