package credservice

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/database"
)

// Baxter never reuses an allocated name in a namespace. Display names,
// certificates and live session IDs can all change. This ID locates the
// owner's history only and must never be accepted as a session credential.
func historyID(namespace, name string) string {
	digest := sha256.Sum256([]byte("baxter/history/v1\x00" + namespace + "\x00" + name))
	return hex.EncodeToString(digest[:])
}

// Never persist an active policy, a pending write, or a cached verdict as
// authority. Events are immutable. Only the small index and newly appended
// or evicted events need to change when another message arrives.
type savedTimeline struct {
	Agent, Client string
	Sequence      uint64
	Revision      int
	Truncated     bool
	Keys          []uint64
	Seen          [][32]byte
	Configuration [32]byte
	Summary       convscope.SummaryCheckpoint
	Activity      policyActivity
	CursorVersion uint64
	HasCursor     bool
}

func (h *policyTimeline) cursorLabel() string {
	return fmt.Sprintf("policy_cursors/%s/%d", h.id, h.cursorVersion)
}

func eventLabel(id string, key uint64, revision int) string {
	return fmt.Sprintf("policy_events/%s/%d/%d", id, key, revision)
}

func (h *policyTimeline) save(tx *database.Tx, config [32]byte) error {
	state := savedTimeline{Agent: h.Agent, Client: h.Client, Sequence: h.Sequence, Revision: h.revision, Truncated: h.Truncated,
		Seen: slices.Collect(maps.Keys(h.seen)), Summary: h.summary, Activity: h.activity, Configuration: config,
		CursorVersion: h.cursorVersion, HasCursor: h.cursor.ThreadID != ""}
	for _, e := range h.Events {
		state.Keys = append(state.Keys, e.Key)
	}
	meta, err := tx.Encode("policy_agents/"+h.id, state)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO policy_agents(agent,name,state) VALUES(?,?,?)
        ON CONFLICT(agent) DO UPDATE SET state=excluded.state`, h.id, h.Agent, meta); err != nil {
		return err
	}
	if h.cursorDirty {
		if state.HasCursor {
			blob, err := tx.Encode(h.cursorLabel(), h.cursor)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO policy_cursors(agent,payload) VALUES(?,?)
				ON CONFLICT(agent) DO UPDATE SET payload=excluded.payload`, h.id, blob); err != nil {
				return err
			}
		} else if _, err := tx.Exec("DELETE FROM policy_cursors WHERE agent=?", h.id); err != nil {
			return err
		}
	}
	for _, k := range h.evicted {
		if _, err := tx.Exec("DELETE FROM policy_events WHERE agent=? AND seq=?", h.id, k); err != nil {
			return err
		}
	}
	for _, e := range h.Events {
		if e.Key <= h.savedThrough {
			continue
		}
		data, err := tx.Encode(eventLabel(h.id, e.Key, e.Revision), e)
		if err != nil {
			return err
		}
		revision := sql.NullInt64{Int64: int64(e.Revision), Valid: e.Revision != 0}
		if _, err := tx.Exec("INSERT INTO policy_events(agent,seq,revision,payload) VALUES(?,?,?,?)", h.id, e.Key, revision, data); err != nil {
			return err
		}
	}
	return nil
}

func (h *policyTimeline) committed() {
	h.cursorDirty = false
	h.savedThrough = h.Sequence
	h.evicted = nil
}

var errHistory = errors.New("database: invalid policy history")

func (c *memoryCore) idleHistoryLocked(id string) (PolicyHistory, error) {
	if c.db == nil || len(id) != 64 {
		return PolicyHistory{}, ErrInvalidSession
	}
	if c.pendingHistory[id] != nil {
		if err := c.flushStateLocked(); err != nil {
			return PolicyHistory{}, err
		}
	}
	h, err := c.readTimelineLocked(id, false)
	if errors.Is(err, sql.ErrNoRows) {
		// bx caps may be the first call, before there is any history. A
		// read-only request must not allocate a session or touch a deadline.
		for name := range c.names.EnrollmentNames() {
			if id == historyID(c.cfg.AgentIdentity.NamespaceID, name) {
				if e, ok := c.names.LookupEnrollment(name); ok {
					return PolicyHistory{Agent: name, Client: e.Client}, nil
				}
			}
		}
		return PolicyHistory{}, ErrInvalidSession
	}
	if err != nil {
		return PolicyHistory{}, err
	}
	if e, ok := c.names.LookupEnrollment(h.Agent); !ok || e.Client != h.Client {
		return PolicyHistory{}, ErrInvalidSession
	}
	return h.PolicyHistory, nil
}

func (c *memoryCore) historyNames() ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.db == nil {
		return nil, nil
	}
	var names []string
	err := c.db.Do(func(tx *database.Tx) error {
		rows, err := tx.Query("SELECT name FROM policy_agents ORDER BY name")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return err
			}
			names = append(names, name)
		}
		return rows.Err()
	})
	return names, err
}

// Return sql.ErrNoRows for an enrollment that has no entries yet. The
// authenticated list of keys detects gaps, extra rows and reordering.
func (c *memoryCore) readTimelineLocked(id string, resume bool) (policyTimeline, error) {
	h := policyTimeline{id: id}
	err := c.db.Do(func(tx *database.Tx) error {
		var meta []byte
		var name string
		if err := tx.QueryRow("SELECT name,state FROM policy_agents WHERE agent=?", id).Scan(&name, &meta); err != nil {
			return err
		}
		var state savedTimeline
		if err := tx.Decode("policy_agents/"+id, meta, &state); err != nil {
			return err
		}
		if name != state.Agent || id != historyID(c.cfg.AgentIdentity.NamespaceID, name) || len(state.Keys) > maxHistoryEvents || len(state.Seen) > maxHistoryEvents {
			return errHistory
		}
		h.Agent, h.Client = name, state.Client
		h.Sequence, h.revision, h.Truncated = state.Sequence, state.Revision, state.Truncated
		h.seen = make(map[[32]byte]struct{}, len(state.Seen))
		for _, digest := range state.Seen {
			h.seen[digest] = struct{}{}
		}
		h.cursorVersion = state.CursorVersion
		h.activity = state.Activity
		sameConfig := state.Configuration == c.cfg.PolicyDigest() || state.Configuration == c.cfg.SourceDigest()
		if sameConfig {
			h.summary = state.Summary
			if resume && state.HasCursor {
				var blob []byte
				if err := tx.QueryRow("SELECT payload FROM policy_cursors WHERE agent=?", id).Scan(&blob); err != nil {
					return errHistory
				}
				if err := tx.Decode(h.cursorLabel(), blob, &h.cursor); err != nil {
					return errHistory
				}
			}
		}
		rows, err := tx.Query("SELECT seq,revision,payload FROM policy_events WHERE agent=? ORDER BY seq", id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var key uint64
			var revision sql.NullInt64
			var b []byte
			if err := rows.Scan(&key, &revision, &b); err != nil {
				return err
			}
			if len(h.Events) >= len(state.Keys) || key != state.Keys[len(h.Events)] || key > state.Sequence || revision.Valid && revision.Int64 <= 0 {
				return errHistory
			}
			var e PolicyEvent
			if err := tx.Decode(eventLabel(id, key, int(revision.Int64)), b, &e); err != nil {
				return err
			}
			h.bytes += len(e.Text) + len(e.Policy) + len(e.Request)
			if e.Key != key || e.Revision != int(revision.Int64) || e.Revision > h.revision || e.Pending || h.bytes > maxHistoryBytes {
				return errHistory
			}
			h.Events = append(h.Events, e)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(h.Events) != len(state.Keys) {
			return errHistory
		}
		h.committed()
		if resume && !sameConfig && state.HasCursor {
			// A configuration change may have replaced the T3 source.
			// Drop the old payload even if the next request is intent-only.
			h.cursorDirty = true
		}
		return nil
	})
	return h, err
}

func (c *memoryCore) loadTimelineLocked(s *sessionState) error {
	if c.db == nil {
		return nil
	}
	id := historyID(c.cfg.AgentIdentity.NamespaceID, s.principal.Name())
	// An earlier slot may have ended in this critical section.
	if c.pendingHistory[id] != nil {
		if err := c.flushStateLocked(); err != nil {
			return err
		}
	}
	h, err := c.readTimelineLocked(id, true)
	if errors.Is(err, sql.ErrNoRows) {
		h.Agent, h.Client = s.principal.Name(), s.client
	} else if err != nil || h.Client != s.client {
		return errHistory
	}
	h.pending = c.pendingHistory
	s.history = h
	if h.cursorDirty {
		s.history.changed()
	}
	return nil
}
