package credservice

import (
	"database/sql"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zksecurity/baxter/internal/config/cfgval"
	"github.com/zksecurity/baxter/internal/database"
)

// credentialUsage is observational only. Backend work can finish outside the
// authority lock, so it has its own lock and only accepts configured names.
type credentialUsage struct {
	mu     sync.Mutex
	last   map[string]time.Time
	db     *database.Store
	dirty  bool
	failed atomic.Bool
}

func (u *credentialUsage) configure(rows []cfgval.CredentialSummary) {
	u.mu.Lock()
	defer u.mu.Unlock()
	next := make(map[string]time.Time, len(rows))
	for _, row := range rows {
		next[row.Name] = u.last[row.Name]
	}
	for name, at := range u.last {
		if _, ok := next[name]; !ok && !at.IsZero() {
			u.dirty = true
		}
	}
	u.last = next
	u.saveLocked()
}

// load runs before this core is published. Only restore dates for credentials
// still configured. A removed name must not acquire its old date on re-add.
func (u *credentialUsage) load(tx *database.Tx, db *database.Store) error {
	var data []byte
	err := tx.QueryRow("SELECT payload FROM credential_usage WHERE id = 1").Scan(&data)
	var saved map[string]time.Time
	if err == nil {
		if err := tx.Decode("credential_usage", data, &saved); err != nil {
			return err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	u.db = db
	for name, at := range saved {
		if _, ok := u.last[name]; ok {
			u.last[name] = at
		} else {
			u.dirty = true
		}
	}
	if u.dirty {
		if err := u.write(tx); err != nil {
			return err
		}
		u.dirty = false
	}
	return nil
}

func (u *credentialUsage) write(tx *database.Tx) error {
	present := make(map[string]time.Time)
	for name, at := range u.last {
		if !at.IsZero() {
			present[name] = at
		}
	}
	data, err := tx.Encode("credential_usage", present)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT OR REPLACE INTO credential_usage(id, payload) VALUES(1, ?)", data)
	return err
}

func (u *credentialUsage) saveLocked() {
	if !u.dirty || u.db == nil {
		return
	}
	if err := u.db.Do(u.write); err != nil {
		// Observations never change the result of a credential operation.
		u.failed.Store(true)
		return
	}
	u.dirty = false
}

func (u *credentialUsage) flush() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.saveLocked()
	u.db = nil // late observations cannot write to the closed store
}

func (u *credentialUsage) record(name string, at time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if prev, ok := u.last[name]; ok && at.After(prev) {
		u.last[name] = at.UTC()
		u.dirty = true
		// The page displays minutes. Persist a visible change immediately
		// without forcing a disk sync per API call in a busy minute.
		if prev.IsZero() || !prev.Truncate(time.Minute).Equal(at.Truncate(time.Minute)) {
			u.saveLocked()
		}
	}
}

func (u *credentialUsage) snapshot() map[string]time.Time {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make(map[string]time.Time, len(u.last))
	for k, v := range u.last {
		out[k] = v
	}
	return out
}

// RecordCredentialUse lets connection handlers report completed handshakes
// without exposing credential material or tying usage to any particular grant.
func (m *Manager) RecordCredentialUse(name string) {
	if c, err := m.getCore(); err == nil {
		c.usage.record(name, c.now())
	}
}
