package credservice

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/zksecurity/baxter/internal/database"
	"github.com/zksecurity/baxter/internal/namestore"
)

// Before enrollment publishes the new issuer, verify all durable authority
// and restore the secret values. A failed unlock never serves a partial set.
func (c *memoryCore) openState(ns *namestore.Store) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	key, err := c.cfg.Database.Key()
	if err != nil {
		return err
	}
	defer clear(key)

	imported := false
	db, err := ns.OpenDatabase(database.Options{Instance: c.cfg.Instance, Key: key, Import: func(tx *database.Tx, approvals, secrets []byte) error {
		if err := c.importSecrets(tx, secrets); err != nil {
			return err
		}
		imported = true
		return c.importApprovals(tx, approvals)
	}})
	if err != nil {
		return err
	}
	c.db = db
	sum := sha256.Sum256(key)
	c.dbKeyID = hex.EncodeToString(sum[:8])
	c.names = ns
	c.pendingHistory = make(map[string]*policyTimeline)
	return db.Do(func(tx *database.Tx) error {
		if err := c.usage.load(tx, db); err != nil {
			return err
		}
		if !imported {
			if err := c.loadSecrets(tx); err != nil {
				return err
			}
		}
		return c.loadApprovals(tx)
	})
}

var errSaveState = errors.New("could not save the policy state")

// Called while still holding c.mu. The database is the last lock in the
// chain. Record approval and timeline changes in one transaction, batching
// the complete set of turns observed during a policy decision.
func (c *memoryCore) flushStateLocked() error {
	if c.closed || c.db == nil {
		return nil
	}
	dirty := c.approvalsDirty.Swap(false)
	if !dirty && len(c.pendingHistory) == 0 {
		return nil
	}
	if err := c.writeStateLocked(dirty); err != nil {
		if dirty {
			c.approvalsDirty.Store(true)
			// A revocation has already taken effect in memory. If the
			// combined write fails, discard any saved authority independently.
			if discard := c.db.Do(func(tx *database.Tx) error { return c.writeApprovals(tx, nil) }); discard != nil {
				c.queueWarnLocked("approval_snapshot_removal_failed")
			}
		}
		return err
	}
	return nil
}

func (c *memoryCore) writeStateLocked(dirty bool) error {
	err := c.db.Do(func(tx *database.Tx) error {
		if dirty {
			if err := c.writeApprovals(tx, c.snapshotLocked()); err != nil {
				return err
			}
		}
		for _, h := range c.pendingHistory {
			// A concurrent retirement atomically removed this enrollment's
			// timeline. Check the immutable snapshot under the same DB lock.
			if _, ok := c.names.LookupEnrollment(h.Agent); !ok {
				continue
			}
			if err := h.save(tx, c.cfg.SourceDigest()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		c.queueWarnLocked("policy_state_write_failed")
		return errSaveState
	}
	for _, h := range c.pendingHistory {
		h.committed()
	}
	clear(c.pendingHistory)
	return nil
}
