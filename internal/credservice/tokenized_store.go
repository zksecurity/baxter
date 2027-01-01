package credservice

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"golang.org/x/crypto/nacl/secretbox"

	"github.com/zksecurity/baxter/internal/database"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

type savedSecret struct {
	ID, CreatorID, CreatorName, Client, Description string
	CreatedAt                                       time.Time
	Value                                           []byte
	Disabled                                        bool      `json:",omitempty"`
	LastUsedAt                                      time.Time `json:",omitzero"`
}

func (s *storedSecret) saved() savedSecret {
	return savedSecret{ID: s.id, CreatorID: s.creatorID, CreatorName: s.creatorName, Client: s.client,
		Description: s.description, CreatedAt: s.createdAt, Value: s.value, Disabled: s.disabled, LastUsedAt: s.lastUsedAt}
}

// The pre-SQLite snapshot. The oldest format had only the list of secrets.
type savedStore struct {
	Secrets []savedSecret
	Numbers map[string]uint32
}

var (
	errTokenizedRead  = errors.New("cannot read encrypted stored secrets")
	errTokenizedWrite = errors.New("could not save encrypted tokenized secrets")
	errStoredNameUsed = errors.New("stored credential name already reserved")
)

func (c *memoryCore) importSecrets(tx *database.Tx, data []byte) error {
	saved := savedStore{Numbers: map[string]uint32{}}
	if len(data) != 0 {
		configured := c.cfg.Tokenize.StorageKey()
		if configured.IsEmpty() {
			return errors.New("tokenize.encryption-key is required to import tokenized.v1")
		}
		raw := []byte(configured.Reveal())
		defer clear(raw)
		info := "baxter/tokenized/v1\x00" + c.cfg.Instance + "\x00" + c.cfg.AgentIdentity.NamespaceID
		key, err := hkdf.Key(sha256.New, raw, nil, info, 32)
		if err != nil {
			return err
		}
		defer clear(key)
		if len(data) < 24+secretbox.Overhead || len(data) > 2*maxStoredTotalBytes {
			return errTokenizedRead
		}
		plain, ok := secretbox.Open(nil, data[24:], (*[24]byte)(data), (*[32]byte)(key))
		if !ok {
			return errors.New("cannot authenticate tokenized.v1, check tokenize.encryption-key and the instance namespace")
		}
		defer clear(plain)
		if bytes.HasPrefix(plain, []byte("[")) {
			err = json.Unmarshal(plain, &saved.Secrets)
		} else {
			err = json.Unmarshal(plain, &saved)
		}
		if err != nil {
			return errTokenizedRead
		}
		for _, row := range saved.Secrets {
			if err := insertSecret(tx, row); err != nil {
				return err
			}
			clear(row.Value)
		}
	}
	if saved.Numbers == nil {
		saved.Numbers = map[string]uint32{}
	}
	if err := writeCounters(tx, saved.Numbers); err != nil {
		return err
	}
	// Validate the imported records and quotas before the database can be
	// published. No live grant is restored by importing a secret.
	return c.loadSecrets(tx)
}

// Retain the authenticated high-water marks to validate legacy numbered IDs.
// New credentials use names and never allocate a number.
func writeCounters(tx *database.Tx, numbers map[string]uint32) error {
	blob, err := tx.Encode("secret_counters", numbers)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO secret_counters VALUES(1,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload", blob)
	return err
}

func insertSecret(tx *database.Tx, row savedSecret) error {
	ref := tx.Index("secrets", row.ID)
	blob, err := tx.EncodeSecret("secrets/"+hex.EncodeToString(ref), row)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO secrets(ref,payload) VALUES(?,?)", ref, blob)
	return err
}

func (c *memoryCore) loadSecrets(tx *database.Tx) error {
	if err := tx.VerifyStoredNames(); err != nil {
		return errTokenizedRead
	}
	var blob []byte
	if err := tx.QueryRow("SELECT payload FROM secret_counters WHERE id=1").Scan(&blob); err != nil {
		return errTokenizedRead
	}
	var numbers map[string]uint32
	if err := tx.Decode("secret_counters", blob, &numbers); err != nil || numbers == nil {
		return errTokenizedRead
	}
	for agent, number := range numbers {
		if secretpolicy.ValidateStoredID(secretpolicy.StoredID(agent, number)) != nil {
			return errTokenizedRead
		}
	}
	rows, err := tx.Query(`SELECT s.ref, s.payload, n.ref IS NOT NULL
		FROM secrets s LEFT JOIN stored_names n ON s.ref = n.ref`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var row savedSecret
		var ref []byte
		var reserved bool
		if err := rows.Scan(&ref, &blob, &reserved); err != nil {
			return err
		}
		if err := tx.DecodeSecret("secrets/"+hex.EncodeToString(ref), blob, &row); err != nil ||
			!bytes.Equal(ref, tx.Index("secrets", row.ID)) {
			return errTokenizedRead
		}
		usage := c.storedByCreator[row.CreatorID]
		agent, number, err := secretpolicy.ParseStoredID(row.ID)
		named := agent != "" && number == 0
		if err != nil || c.stored[row.ID] != nil || number > numbers[agent] || agent != "" && agent != row.CreatorName ||
			reserved != named ||
			row.CreatorID == "" || row.CreatorName == "" || row.Client == "" || row.CreatedAt.IsZero() ||
			secretpolicy.ValidateDescription(row.Description) != nil ||
			len(row.Value) == 0 || len(row.Value) > secretpolicy.MaxStoredValueBytes ||
			usage.count >= maxStoredPerIdentity || usage.bytes+len(row.Value) > maxStoredBytesPerIdentity ||
			c.storedBytes+len(row.Value) > c.maxStoredBytes {
			clear(row.Value)
			return errTokenizedRead
		}
		c.addStoredLocked(&storedSecret{id: row.ID, creatorID: row.CreatorID, creatorName: row.CreatorName, client: row.Client,
			description: row.Description, createdAt: row.CreatedAt, value: row.Value, disabled: row.Disabled, lastUsedAt: row.LastUsedAt})
	}
	return rows.Err()
}

func (c *memoryCore) addStoredLocked(sec *storedSecret) {
	c.stored[sec.id] = sec
	c.storedBytes += len(sec.value)
	c.storedBytesByClient[sec.client] += len(sec.value)
	usage := c.storedByCreator[sec.creatorID]
	c.storedByCreator[sec.creatorID] = storedUsage{count: usage.count + 1, bytes: usage.bytes + len(sec.value)}
}

// Reserve the authenticated agent's name and store the secret atomically.
// Deletion removes the value but leaves the keyed reservation in place.
func (c *memoryCore) updateStoredLocked(add *storedSecret, remove []*storedSecret, now time.Time) error {
	if c.db == nil {
		return errTokenizedWrite
	}
	err := c.db.Do(func(tx *database.Tx) error {
		if add != nil {
			agent, n, err := secretpolicy.ParseStoredID(add.id)
			if err != nil || agent == "" || agent != add.creatorName || n != 0 {
				return errTokenizedWrite
			}
			fresh, err := tx.ReserveStoredName(tx.Index("secrets", add.id))
			if err != nil {
				return err
			}
			if !fresh {
				return errStoredNameUsed
			}
			if err := insertSecret(tx, add.saved()); err != nil {
				return err
			}
		}
		for _, sec := range remove {
			res, err := tx.Exec("DELETE FROM secrets WHERE ref=?", tx.Index("secrets", sec.id))
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return errTokenizedWrite
			}
		}
		return nil
	})
	if errors.Is(err, errStoredNameUsed) {
		return errStoredNameUsed
	}
	if err != nil {
		c.queueWarnLocked("tokenized_snapshot_write_failed", "changed", false)
		return errTokenizedWrite
	}
	if add != nil {
		c.addStoredLocked(add)
	}
	for _, sec := range remove {
		c.removeStoredLocked(sec, now)
	}
	return nil
}

// saveStoredLocked updates an existing encrypted row. Never insert an absent
// reference, even if a stale form is submitted after a deletion.
func (c *memoryCore) saveStoredLocked(sec *storedSecret) error {
	if c.db == nil {
		return errTokenizedWrite
	}
	err := c.db.Do(func(tx *database.Tx) error {
		ref := tx.Index("secrets", sec.id)
		blob, err := tx.EncodeSecret("secrets/"+hex.EncodeToString(ref), sec.saved())
		if err != nil {
			return err
		}
		res, err := tx.Exec("UPDATE secrets SET payload=? WHERE ref=?", blob, ref)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return errTokenizedWrite
		}
		return nil
	})
	if err != nil {
		return errTokenizedWrite
	}
	return nil
}
