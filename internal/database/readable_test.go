package database

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// create uses today's namespace writer even in fixtures pinned to an old
// schema. Restore the v1-v4 format before the fixture is published.
func legacyWitness(tx *Tx) error {
	var data []byte
	if err := tx.QueryRow("SELECT authenticator FROM namespace").Scan(&data); err != nil {
		return err
	}
	var w witness
	if err := tx.Decode("namespace", data, &w); err != nil {
		return err
	}
	b, err := tx.EncodeSecret("namespace", w)
	if err != nil {
		return err
	}
	_, err = tx.Exec("UPDATE namespace SET authenticator=?", b)
	return err
}

func TestReadableRecordsAuthenticateBeforeUse(t *testing.T) {
	run(t, openStore(t, fixture(t)), func(tx *Tx) error {
		data, err := tx.Encode("approvals", "approved")
		if err != nil || !bytes.Contains(data, []byte("approved")) {
			t.Fatal("expected readable approval", err)
		}
		var got string
		if err := tx.Decode("approvals", data, &got); err != nil || got != "approved" {
			t.Fatal("cannot read approval", err)
		}
		got = ""
		if err := tx.Decode("policy_events/a/1/1", data, &got); !errors.Is(err, errAuth) || got != "" {
			t.Fatal("accepted a moved record")
		}
		edit := bytes.ReplaceAll(data, []byte("approved"), []byte("changed"))
		if err := tx.Decode("approvals", edit, &got); !errors.Is(err, errAuth) || got != "" {
			t.Fatal("accepted an edited approval")
		}
		return nil
	})
}

func TestReadableStateUpgrade(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(fmt.Sprintf("damaged=%t", corrupt), func(t *testing.T) {
			o := fixture(t)
			steps, err := migrations(files)
			if err != nil {
				t.Fatal(err)
			}
			k, err := derive(o.Key, o.Instance, o.Namespace)
			if err != nil {
				t.Fatal(err)
			}
			const secret = "sample-tokenized-value"
			var encrypted []byte
			o.Import = func(tx *Tx, _, _ []byte) error {
				if err := legacyWitness(tx); err != nil {
					return err
				}
				for _, table := range []string{"approvals", "credential_usage", "secret_counters"} {
					if _, err := tx.Exec("INSERT INTO "+table+" VALUES(1,?)", tx.Seal(table, []byte(`{"marker":"present"}`))); err != nil {
						return err
					}
				}
				for _, id := range []string{"a", "b"} {
					if _, err := tx.Exec("INSERT INTO policy_agents VALUES(?,?,?)", id, id,
						tx.Seal("policy_agents/"+id, []byte(`{"CursorVersion":42,"other":"survives"}`))); err != nil {
						return err
					}
					if _, err := tx.Exec("INSERT INTO policy_cursors VALUES(?,?)", id,
						tx.Seal("policy_cursors/"+id+"/42", []byte(`"cursor"`))); err != nil {
						return err
					}
					if _, err := tx.Exec("INSERT INTO policy_events VALUES(?,1,NULL,?)", id,
						tx.Seal("policy_events/"+id+"/1/0", []byte(`"message"`))); err != nil {
						return err
					}
					policy := tx.Seal("policy_events/"+id+"/2/1", []byte(`"policy"`))
					if corrupt && id == "b" {
						policy[0] ^= 1
					}
					if _, err := tx.Exec("INSERT INTO policy_events VALUES(?,2,1,?)", id, policy); err != nil {
						return err
					}
				}
				encrypted = tx.Seal("secrets/test", []byte(secret))
				_, err := tx.Exec("INSERT INTO secrets VALUES(?,?)", []byte("test"), encrypted)
				return err
			}
			if err := create(o, initial, k, steps[:4]); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(o.Dir, Filename)
			if corrupt {
				before, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := failOpen(t, o); !errors.Is(err, errAuth) {
					t.Fatal("damaged event did not abort migration", err)
				}
				if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
					t.Fatal("failed upgrade modified the old store", err)
				}
				return
			}
			for range 2 {
				s := openStore(t, o)
				run(t, s, func(tx *Tx) error {
					if err := tx.VerifyStoredNames(); err != nil {
						return err
					}
					var data []byte
					for label, spec := range map[string][2]string{
						"approvals":           {"SELECT payload FROM approvals", "present"},
						"credential_usage":    {"SELECT payload FROM credential_usage", "present"},
						"secret_counters":     {"SELECT payload FROM secret_counters", "present"},
						"policy_agents/a":     {"SELECT state FROM policy_agents WHERE agent='a'", "survives"},
						"policy_cursors/b/42": {"SELECT payload FROM policy_cursors WHERE agent='b'", "cursor"},
						"policy_events/a/1/0": {"SELECT payload FROM policy_events WHERE agent='a' AND seq=1", "message"},
						"policy_events/b/2/1": {"SELECT payload FROM policy_events WHERE agent='b' AND seq=2", "policy"},
					} {
						var value any
						if err := tx.QueryRow(spec[0]).Scan(&data); err != nil || !bytes.Contains(data, []byte(spec[1])) || tx.Decode(label, data, &value) != nil {
							t.Fatalf("lost %s during upgrade: %v", label, err)
						}
					}
					if err := tx.QueryRow("SELECT payload FROM secrets").Scan(&data); err != nil || !bytes.Equal(data, encrypted) || bytes.Contains(data, []byte(secret)) {
						t.Fatal("migration changed a secret", err)
					}
					if got, err := tx.Open("secrets/test", data); err != nil || string(got) != secret {
						t.Fatal("lost access to secret", err)
					}
					return nil
				})
				s.Close()
			}
		})
	}
}
