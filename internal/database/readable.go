package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// readableStateV5 runs under the same transaction as the migration ledger.
// Authenticate every old row with its original label. Preserve its JSON
// without relying on the current service structs. No secret row is read.
func readableStateV5(tx *Tx) error {
	for _, row := range []struct{ table, column string }{
		{"namespace", "authenticator"},
		{"approvals", "payload"},
		{"secret_counters", "payload"},
		{"credential_usage", "payload"},
		{"stored_name_head", "digest"},
	} {
		var blob []byte
		err := tx.QueryRow("SELECT " + row.column + " FROM " + row.table + " WHERE id=1").Scan(&blob)
		if errors.Is(err, sql.ErrNoRows) {
			continue // fresh database, or an optional snapshot not yet written
		}
		if err != nil {
			return err
		}
		raw, err := tx.Open(row.table, blob)
		if err != nil {
			return err
		}
		var data any = json.RawMessage(raw)
		if row.table == "stored_name_head" {
			data = raw // v4 sealed this digest directly, without JSON
		}
		value, err := tx.Encode(row.table, data)
		if err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE "+row.table+" SET "+row.column+"=? WHERE id=1", value); err != nil {
			return err
		}
	}
	// Keyset iteration keeps memory proportional to one enrollment and
	// finishes each SELECT before updating the underlying table.
	var agent string
	for {
		var state, cursor []byte
		err := tx.QueryRow(`SELECT a.agent, a.state, c.payload FROM policy_agents a
			LEFT JOIN policy_cursors c ON c.agent=a.agent WHERE a.agent>? ORDER BY a.agent LIMIT 1`, agent).Scan(&agent, &state, &cursor)
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		if err != nil {
			return err
		}
		label := "policy_agents/" + agent
		raw, err := tx.Open(label, state)
		if err != nil {
			return err
		}
		value, err := tx.Encode(label, json.RawMessage(raw))
		if err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE policy_agents SET state=? WHERE agent=?", value, agent); err != nil {
			return err
		}
		if cursor != nil {
			var meta struct{ CursorVersion uint64 }
			if json.Unmarshal(raw, &meta) != nil {
				return errAuth
			}
			label = fmt.Sprintf("policy_cursors/%s/%d", agent, meta.CursorVersion)
			if err := tx.convertJSONV5(label, cursor, "UPDATE policy_cursors SET payload=? WHERE agent=?", agent); err != nil {
				return err
			}
		}
	}
	agent = ""
	var seq int64
	for {
		var revision int64
		var blob []byte
		err := tx.QueryRow(`SELECT agent,seq,coalesce(revision,0),payload FROM policy_events
			WHERE (agent,seq)>(?,?) ORDER BY agent,seq LIMIT 1`, agent, seq).Scan(&agent, &seq, &revision, &blob)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		label := fmt.Sprintf("policy_events/%s/%d/%d", agent, seq, revision)
		if err := tx.convertJSONV5(label, blob, "UPDATE policy_events SET payload=? WHERE agent=? AND seq=?", agent, seq); err != nil {
			return err
		}
	}
}

func (tx *Tx) convertJSONV5(label string, blob []byte, update string, keys ...any) error {
	data, err := tx.Open(label, blob)
	if err != nil {
		return err
	}
	value, err := tx.Encode(label, json.RawMessage(data))
	if err != nil {
		return err
	}
	_, err = tx.Exec(update, append([]any{value}, keys...)...)
	return err
}
