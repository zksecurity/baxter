package credservice

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/zksecurity/baxter/internal/database"
	"github.com/zksecurity/baxter/internal/enroll"
)

// Only live, authenticated human approvals can carry authority across a
// restart. Historical policies are independent of this record.
type savedApprovals struct {
	Configuration [32]byte
	Sessions      []savedSession
}

type savedSession struct {
	Leaf     []byte
	Deadline time.Time
	Intents  []savedIntent
}
type savedApproval struct {
	ID, Actor, Issuer, Subject, Lifetime string
	Groups                               []string
	Approved, Used                       time.Time
	Duration, Maximum                    time.Duration
	Refresh                              bool
}
type savedIntent struct {
	savedApproval
	Request, Text string
	Policy        string
	PolicyVersion int
	Recorded      bool
	Created       time.Time
	Deadline      time.Time
}

func (c *memoryCore) snapshotLocked() []savedSession {
	var out []savedSession
	for _, s := range c.active {
		row := savedSession{Deadline: s.deadline}
		for _, id := range s.intentOrder {
			it := s.intents[id]
			if it.revoked || it.approvedBy == "" || it.approvedCfg == nil || it.approvedCfg.SourceDigest() != c.cfg.SourceDigest() {
				continue
			}
			row.Intents = append(row.Intents, savedIntent{savedApproval{it.id, it.approvedBy, it.approverIssuer, it.approverSub, it.lifetimeLabel, it.approverGroups, it.approvedAt, it.lastUsedAt.at(), it.accessDuration, it.maxLifetime, it.refreshable}, it.requestID, it.text, it.policy, it.policyVersion, true, it.createdAt, it.sessionDeadline})
		}
		if len(row.Intents) > 0 {
			row.Leaf = s.principal.LeafDER()
			if obs, ok := c.observedLeaves[s.principal.ID()]; ok && obs.maxExpiry.Equal(s.maxLeafExpiry) {
				row.Leaf = obs.principal.LeafDER()
			}
			out = append(out, row)
		}
	}
	return out
}

// Include the effective signer and identity even when the configuration
// was constructed directly without a YAML source.
func (c *memoryCore) approvalDigestLocked(source [32]byte) [32]byte {
	policies := map[string]string{}
	for name, client := range c.cfg.Clients {
		policies[name] = client.Policy
	}
	data, _ := json.Marshal(struct {
		Source                         [32]byte
		SigningKey, Name, Email, Owner string
		Policies                       map[string]string
	}{source, c.signingPubKey, c.cfg.GitHub.Identity.Name, c.cfg.GitHub.Identity.Email, c.cfg.Owner, policies})
	return sha256.Sum256(data)
}

func (c *memoryCore) importApprovals(tx *database.Tx, data []byte) error {
	var rows []savedSession
	if len(data) > 0 {
		cfg := c.cfg
		a := cfg.AgentIdentity
		key := sha256.Sum256([]byte("baxter/approvals/v1\x00" + cfg.Instance + "\x00" + a.NamespaceID + "\x00" + a.CAKey))
		defer clear(key[:])
		block, _ := aes.NewCipher(key[:])
		seal, _ := cipher.NewGCMWithRandomNonce(block)
		digest := c.approvalDigestLocked(cfg.LegacySourceDigest())
		plain, err := seal.Open(nil, nil, data, digest[:])
		defer clear(plain)
		if err != nil || json.Unmarshal(plain, &rows) != nil {
			// As in rc.3, a configuration edit can invalidate all approvals.
			// Never install a partial set (it might omit an explicit deny).
			c.queueWarnLocked("approval_snapshot_rejected")
			rows = nil
		}
	}
	return c.writeApprovals(tx, rows)
}

func (c *memoryCore) writeApprovals(tx *database.Tx, rows []savedSession) error {
	data, err := tx.Encode("approvals", savedApprovals{c.approvalDigestLocked(c.cfg.SourceDigest()), rows})
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO approvals VALUES(1,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload", data)
	return err
}

func (c *memoryCore) loadApprovals(tx *database.Tx) error {
	var data []byte
	if err := tx.QueryRow("SELECT payload FROM approvals WHERE id=1").Scan(&data); err != nil {
		return errors.New("database: missing approval record")
	}
	var saved savedApprovals
	if err := tx.Decode("approvals", data, &saved); err != nil {
		return errors.New("database: cannot authenticate approvals")
	}
	if saved.Configuration != c.approvalDigestLocked(c.cfg.SourceDigest()) {
		if len(saved.Sessions) > 0 {
			c.queueWarnLocked("approval_snapshot_rejected")
			// Clear incompatible approvals only after activation succeeds.
			c.restored = []savedSession{}
		}
		return nil
	}
	c.restored = saved.Sessions
	return nil
}

func (c *memoryCore) restoreApprovals(service *enroll.Service) error {
	// RestorePeer takes the enrollment lock. Do this before taking the
	// core lock and after checking client cutoffs and certificate rotation.
	c.mu.Lock()
	rows := c.restored
	c.restored = nil
	c.mu.Unlock()
	if rows == nil {
		return nil
	}
	peers := make(map[int]enroll.Peer)
	for i, row := range rows {
		if peer, ok := service.RestorePeer(row.Leaf); ok {
			peers[i] = peer
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.db == nil || c.isClosedLocked() {
		return ErrClosed
	}
	now := c.now().UTC()
	for i, peer := range peers {
		row := rows[i]
		if !now.Before(row.Deadline) {
			continue
		}
		s, err := c.startSlotLocked(Identity{core: c, peer: peer}, now, slotForGrant)
		if err != nil {
			return err
		}
		s.deadline = earliestDeadline(s.deadline, row.Deadline)
		c.scheduleSlotExpiryLocked(s, now)
		for _, v := range row.Intents {
			c.restoreIntentLocked(s, v, now)
		}
		if len(s.grants)+len(s.intents) == 0 {
			c.endSlotLocked(s, reasonIdentityRetired, now)
		}
	}
	// Prune expired records and persist any imported timeline entries. Do
	// not replace the original set with a partial restore on failure.
	return c.writeStateLocked(true)
}

func (c *memoryCore) restoreIntentLocked(s *sessionState, v savedIntent, now time.Time) {
	ceiling := ceilingOf(c.cfg, v.Text, v.Policy, s.client, v.Actor, v.Groups)
	if len(ceiling) == 0 {
		return
	}
	it := &intentState{id: v.ID, requestID: v.Request, sessionID: s.id, principalID: s.principal.ID(), client: s.client, text: v.Text, policy: v.Policy,
		lifetimeLabel: v.Lifetime, accessDuration: v.Duration, maxLifetime: v.Maximum, refreshable: v.Refresh, createdAt: v.Created, approvedAt: v.Approved, sessionDeadline: earliestDeadline(v.Deadline, c.identityDeadlineLocked(s.principal, now)),
		approvedBy: v.Actor, approverGroups: v.Groups, approverIssuer: v.Issuer, approverSub: v.Subject, approvedCfg: c.cfg, approvedCeiling: ceiling, ceiling: ceiling}
	if !v.Used.IsZero() {
		it.lastUsedAt.record(v.Used)
	}
	it.ctx, it.cancel = newGrantContext(s.ctx)
	if !it.isLive(now) {
		it.cancel()
		return
	}
	if s.intents == nil {
		s.intents = map[string]*intentState{}
	}
	s.intents[it.id] = it
	if v.Recorded {
		it.policyVersion = v.PolicyVersion
		if it.policyVersion > 0 {
			s.history.keepManual(it.policyVersion)
		}
	} else {
		// Only the rc.3 import lacks a corresponding timeline event.
		s.history.approved(it)
	}
	s.intentOrder = append(s.intentOrder, it.id)
	c.scheduleIntentExpiryLocked(s, it, now)
}
