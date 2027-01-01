package database

import (
	"bytes"
	"crypto/sha256"
	"errors"
)

// Migration 0004 runs before either a legacy import or the first named
// credential. An empty set also requires an authenticated digest.
func initStoredNamesV4(tx *Tx) error {
	_, err := tx.Exec("INSERT INTO stored_name_head VALUES(1,?)", tx.Seal("stored_name_head", make([]byte, sha256.Size)))
	return err
}

func (tx *Tx) storedNameHead() ([]byte, error) {
	var blob []byte
	if err := tx.QueryRow("SELECT digest FROM stored_name_head WHERE id=1").Scan(&blob); err != nil {
		return nil, err
	}
	var head []byte
	if tx.Decode("stored_name_head", blob, &head) != nil || len(head) != sha256.Size {
		return nil, errAuth
	}
	return head, nil
}

func nextStoredNameHead(head, ref []byte) [sha256.Size]byte {
	var pair [2 * sha256.Size]byte
	copy(pair[:], head)
	copy(pair[sha256.Size:], ref)
	return sha256.Sum256(pair[:])
}

// ReserveStoredName records a keyed reference once, in the same transaction
// as its value. No plaintext names or deleted values are needed to check
// for reuse. Return false on conflict without changing the digest.
func (tx *Tx) ReserveStoredName(ref []byte) (bool, error) {
	res, err := tx.Exec("INSERT INTO stored_names(ref) VALUES(?) ON CONFLICT(ref) DO NOTHING", ref)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	head, err := tx.storedNameHead()
	if err != nil {
		return false, err
	}
	next := nextStoredNameHead(head, ref)
	encoded, err := tx.Encode("stored_name_head", next[:])
	if err != nil {
		return false, err
	}
	_, err = tx.Exec("UPDATE stored_name_head SET digest=? WHERE id=1", encoded)
	return err == nil, err
}

// VerifyStoredNames checks the append-only set once at unlock, in constant
// memory. Checking active secrets alone misses lost reservations after a
// deletion, when there is no longer an encrypted value to check against.
func (tx *Tx) VerifyStoredNames() error {
	want, err := tx.storedNameHead()
	if err != nil {
		return err
	}
	rows, err := tx.Query("SELECT ref FROM stored_names ORDER BY seq")
	if err != nil {
		return err
	}
	defer rows.Close()
	var head [sha256.Size]byte
	for rows.Next() {
		var ref []byte
		if err := rows.Scan(&ref); err != nil {
			return err
		}
		if len(ref) != sha256.Size {
			return errAuth
		}
		head = nextStoredNameHead(head[:], ref)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !bytes.Equal(head[:], want) {
		return errors.New("database: stored credential name reservations changed")
	}
	return nil
}
