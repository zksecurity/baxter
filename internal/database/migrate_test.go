package database

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func TestMigrationLedger(t *testing.T) {
	steps, err := migrations(files)
	if err != nil {
		t.Fatal(err)
	}
	// Released migrations are append-only, including SQL comments and whitespace.
	pinned := map[string]string{
		"0001_initial.sql":          "7eba22ef880a86e97839b409a04fff0df454b75e32f6633965545f11905efa77",
		"0002_policy_history.sql":   "93d2d792de1ee0affb9139184e056fa269d894333d9081f22d1f0c6e003bc75e",
		"0003_credential_usage.sql": "7c0f337ee9a85757bce768289e67dbc7f939d7760ce48af9d0110610e8a0bb97",
		"0004_stored_names.sql":     "8490c6c2359e20b3a5f5fbd39993e4e4e2f29560184384933c989851032a419e",
		"0005_readable_state.sql":   "6740ea34404b6839c8d6d4af281ca650b0c9f4182a9a028c68a079533f2dbf30",
	}
	if len(pinned) != len(steps) {
		t.Fatal("pin each new migration's digest")
	}
	for _, s := range steps {
		if pinned[s.name] != fmt.Sprintf("%x", s.digest) {
			t.Fatalf("migration %s was renamed or edited", s.name)
		}
	}
	for name := range conversions {
		if pinned[name] == "" {
			t.Fatalf("orphan conversion %s", name)
		}
	}
	for _, name := range []string{"0000_zero.sql", "0001_.sql", "0002_gap.sql", "0001_wrong.SQl", "0001_empty.sql"} {
		body := []byte("SELECT 1;")
		if name == "0001_empty.sql" {
			body = []byte("  \n")
		}
		if _, err := migrations(fstest.MapFS{"migrations/" + name: &fstest.MapFile{Data: body}}); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	for name, query := range map[string]string{
		"gap":     "DELETE FROM schema_migrations WHERE version=1",
		"unknown": "INSERT INTO schema_migrations VALUES(999,'future',x'01')",
		"changed": "UPDATE schema_migrations SET digest=x'ff' WHERE version=1",
		"renamed": "UPDATE schema_migrations SET name='different' WHERE version=1",
		"empty":   "DELETE FROM schema_migrations",
	} {
		t.Run(name, func(t *testing.T) {
			o := fixture(t)
			s := openStore(t, o)
			run(t, s, func(tx *Tx) error { _, err := tx.Exec(query); return err })
			s.Close()
			if _, err := Namespace(o.Dir, 1024); err == nil {
				t.Fatal("offline reader accepted malformed schema")
			}
			if err := failOpen(t, o); name == "unknown" && !errors.Is(err, errNewer) {
				t.Fatal(err)
			}
		})
	}
}

func TestMigrationRollbackAndRetry(t *testing.T) {
	o := fixture(t)
	s := openStore(t, o)
	steps, err := migrations(files)
	if err != nil {
		t.Fatal(err)
	}
	next := migration{name: "0006_conversion.sql", sql: "CREATE TABLE copy_of_private (payload BLOB);"}
	next.digest = sha256.Sum256([]byte(next.sql))
	next.convert = func(tx *Tx) error {
		_, err := tx.Exec("INSERT INTO copy_of_private VALUES(?)", tx.Seal("copy", []byte("converted")))
		return err
	}
	broken := migration{name: "0007_bad.sql", sql: "INVALID SQL"}
	for _, fail := range []migration{
		broken,
		{name: "0007_convert.sql", sql: "SELECT 1", convert: func(*Tx) error { return errors.New("bad payload") }},
		{name: "0007_fk.sql", sql: "PRAGMA defer_foreign_keys=ON; INSERT INTO policy_cursors VALUES('absent',x'ff')"},
	} {
		if err := s.Do(func(tx *Tx) error { return migrate(tx, append(steps, next, fail), false) }); err == nil {
			t.Fatal("bad upgrade succeeded")
		}
		run(t, s, func(tx *Tx) error {
			if n, err := installed(tx, steps); err != nil || n != len(steps) {
				t.Fatal("advanced migration ledger on failure")
			}
			var count int
			if err := tx.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name='copy_of_private'").Scan(&count); err != nil || count != 0 {
				t.Fatal("partial upgrade")
			}
			return nil
		})
	}
	for range 2 {
		run(t, s, func(tx *Tx) error { return migrate(tx, append(steps, next), false) })
	}
	run(t, s, func(tx *Tx) error {
		var blob []byte
		if err := tx.QueryRow("SELECT payload FROM copy_of_private").Scan(&blob); err != nil {
			return err
		}
		value, err := tx.Open("copy", blob)
		if err != nil || string(value) != "converted" {
			t.Fatal("lost converted data")
		}
		return nil
	})
}

func TestInterruptedImport(t *testing.T) {
	for _, mode := range []string{"failed decoder", "previous schema", "after rename", "after first unlink", "changed original", "unexpected original", "wrong key", "already cleaned"} {
		t.Run(mode, func(t *testing.T) {
			o := fixture(t)
			old := []byte("sealed old record")
			writeFile(t, o, "approvals.v1", old)
			steps, err := migrations(files)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "previous schema" {
				steps = steps[:1]
			}
			k, err := derive(o.Key, o.Instance, o.Namespace)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			o.Import = func(tx *Tx, approvals, secrets []byte) error {
				calls++
				if !bytes.Equal(approvals, old) || len(secrets) != 0 {
					return errors.New("wrong input")
				}
				encode := tx.Encode
				if mode == "previous schema" {
					if err := legacyWitness(tx); err != nil {
						return err
					}
					encode = tx.EncodeSecret
				}
				body, err := encode("approvals", old)
				if err != nil {
					return err
				}
				_, err = tx.Exec("INSERT INTO approvals VALUES(1,?)", body)
				if mode == "failed decoder" {
					return errors.New("missing old key")
				}
				return err
			}
			if mode == "failed decoder" {
				failOpen(t, o)
				entries, err := os.ReadDir(o.Dir)
				if err != nil || len(entries) != 2 {
					t.Fatal("failed upgrade left partial database")
				}
				for _, entry := range entries {
					want := old
					if entry.Name() == "snapshot.json" {
						want = initial
					}
					got, err := os.ReadFile(filepath.Join(o.Dir, entry.Name()))
					if err != nil || !bytes.Equal(got, want) {
						t.Fatal("failed upgrade modified legacy inputs")
					}
				}
				return
			}
			if err := create(o, initial, k, steps); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "after first unlink":
				if err := os.Remove(filepath.Join(o.Dir, "snapshot.json")); err != nil {
					t.Fatal(err)
				}
			case "changed original", "unexpected original", "wrong key":
				switch mode {
				case "changed original":
					writeFile(t, o, "approvals.v1", []byte("mismatched"))
				case "unexpected original":
					writeFile(t, o, "tokenized.v1", old)
				case "wrong key":
					o.Key = make([]byte, 32)
				}
				failOpen(t, o)
				if _, err := os.Stat(filepath.Join(o.Dir, "snapshot.json")); err != nil {
					t.Fatal("removed an input before verifying all of them")
				}
				return
			}
			s := openStore(t, o)
			run(t, s, func(tx *Tx) error {
				var b []byte
				if err := tx.QueryRow("SELECT payload FROM approvals").Scan(&b); err != nil {
					return err
				}
				var result []byte
				if err := tx.Decode("approvals", b, &result); err != nil || !bytes.Equal(result, old) {
					t.Fatal("lost migrated data")
				}
				w, err := tx.verify(initial)
				if err != nil || len(w.Import) > 0 {
					t.Fatal("incomplete retirement")
				}
				_, err = tx.Exec("SELECT count(*) FROM policy_events")
				return err
			})
			s.Close()
			if calls != 1 {
				t.Fatal("import repeated after restart")
			}
			entries, err := os.ReadDir(o.Dir)
			if err != nil || len(entries) != 1 || entries[0].Name() != Filename {
				t.Fatal("expected only the database")
			}
			if mode == "already cleaned" {
				writeFile(t, o, "snapshot.json", initial)
				failOpen(t, o)
			}
		})
	}
}
