package database

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"strings"
)

//go:embed migrations/*.sql
var files embed.FS

type migration struct {
	name   string
	sql    string
	digest [32]byte
	// A data migration that needs to open sealed records can run after
	// the SQL, inside the same transaction. Keep released steps immutable.
	convert func(*Tx) error
}

// A migration that must transform sealed records can register its function
// here under the exact SQL filename. Keep the SQL and converter together,
// versioned and immutable. Pure SQL changes need only a new file.
var conversions = map[string]func(*Tx) error{
	"0004_stored_names.sql":   initStoredNamesV4,
	"0005_readable_state.sql": readableStateV5,
}

func migrations(src fs.FS) ([]migration, error) {
	entries, err := fs.ReadDir(src, "migrations")
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, errors.New("database: no migrations")
	}
	steps := make([]migration, 0, len(entries))
	for i, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, fmt.Sprintf("%04d_", i+1)) || !strings.HasSuffix(name, ".sql") || len(name) <= len("0000_.sql") || entry.IsDir() {
			return nil, fmt.Errorf("database: expected migration %04d, got %q", i+1, name)
		}
		b, err := fs.ReadFile(src, "migrations/"+name)
		if err != nil {
			return nil, err
		}
		if len(bytes.TrimSpace(b)) == 0 {
			return nil, fmt.Errorf("database: empty migration %s", name)
		}
		steps = append(steps, migration{name: name, sql: string(b), digest: sha256.Sum256(b), convert: conversions[name]})
	}
	return steps, nil
}

var errNewer = errors.New("database: schema is newer than this Baxter version")

// No upgrade is run until the complete installed prefix has been verified.
// The migration ledger is part of the same transaction as the schema.
func installed(tx *Tx, steps []migration) (int, error) {
	rows, err := tx.Query("SELECT version, name, digest FROM schema_migrations ORDER BY version")
	if err != nil {
		return 0, fmt.Errorf("database: cannot read migration state: %w", err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var v int
		var name string
		var digest []byte
		if err := rows.Scan(&v, &name, &digest); err != nil {
			return 0, err
		}
		if v > len(steps) {
			return 0, errNewer
		}
		if v != n+1 || steps[n].name != name || !bytes.Equal(steps[n].digest[:], digest) {
			return 0, fmt.Errorf("database: migration %d missing or changed", n+1)
		}
		n++
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, errors.New("database: empty migration state")
	}
	return n, nil
}

func migrate(tx *Tx, steps []migration, fresh bool) error {
	var n int
	var err error
	if fresh {
		_, err = tx.Exec("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, digest BLOB NOT NULL) STRICT")
	} else {
		n, err = installed(tx, steps)
	}
	if err != nil {
		return err
	}
	if n == len(steps) {
		return nil
	}
	for _, step := range steps[n:] {
		n++
		if _, err := tx.Exec(step.sql); err != nil {
			return fmt.Errorf("database: apply %s: %w", step.name, err)
		}
		if step.convert != nil {
			if err := step.convert(tx); err != nil {
				return fmt.Errorf("database: convert %s: %w", step.name, err)
			}
		}
		if _, err := tx.Exec("INSERT INTO schema_migrations(version, name, digest) VALUES(?,?,?)", n, step.name, step.digest[:]); err != nil {
			return err
		}
	}
	rows, err := tx.Query("PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		return errors.New("database: migration broke foreign keys")
	}
	return rows.Err()
}
