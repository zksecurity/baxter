package namestore

import (
	"errors"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/zksecurity/baxter/internal/agentpki"
	"github.com/zksecurity/baxter/internal/termtext"
)

var ErrInvalidLabel = errors.New("invalid agent display name")
var ErrUnknownRecord = errors.New("unknown enrollment or client")

func validLabel(label string) bool {
	if termtext.ContainsDisallowedIntentRune(label) || utf8.RuneCountInString(label) > 64 {
		return false
	}
	return strings.IndexFunc(label, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

// OperatorInfo reads only presentation metadata from one immutable snapshot.
func (s *Store) OperatorInfo(agent, client string) (string, ClientRecord) {
	snap := s.readSnapshot.Load()
	if snap == nil || s.fenced.Load() {
		return "", ClientRecord{}
	}
	return snap.Enrollments[agent].DisplayName, snap.Clients[client]
}

func (s *Store) updateOperator(change func(*Snapshot) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if s.fenced.Load() {
		return ErrFenced
	}
	if s.snap.Revision == math.MaxUint64 {
		return ErrSnapshotTooLarge
	}
	next := s.snap.clone()
	next.Revision++
	if err := change(next); err != nil {
		return err
	}
	return s.persistNextLocked(next, s.maxSnapshotBytes)
}

func (s *Store) SetDisplayName(agent, label string) error {
	if !validLabel(label) {
		return ErrInvalidLabel
	}
	return s.updateOperator(func(next *Snapshot) error {
		rec, ok := next.Enrollments[agent]
		if !ok {
			return ErrUnknownRecord
		}
		if slug, seq, err := agentpki.ValidateName(label); err == nil && seq < next.Slugs[slug] {
			return ErrInvalidLabel
		}
		rec.DisplayName = label
		next.Enrollments[agent] = rec
		if label != "" {
			return s.checkEnrollmentCapacityLocked(next, rec.Client)
		}
		return nil
	})
}

// SetBlocked retires the bindings themselves so unblocking can never
// resurrect an old certificate, even after clock rollback or a reload.
func (s *Store) SetBlocked(client string, blocked bool) error {
	return s.updateOperator(func(next *Snapshot) error {
		rec, ok := next.Clients[client]
		if !ok || rec.Removed {
			return ErrUnknownRecord
		}
		rec.Blocked = blocked
		next.Clients[client] = rec
		if blocked {
			for name, enr := range next.Enrollments {
				if enr.Client == client {
					delete(next.Enrollments, name)
					next.CompactedEnrollments++
				}
			}
		}
		return nil
	})
}

// Parent returns the immutable enrollment link, never an operator label.
func (s *Store) Parent(name string) string {
	snap := s.readSnapshot.Load()
	if snap == nil || s.fenced.Load() {
		return ""
	}
	return snap.Enrollments[name].Parent
}

// maxAncestors bounds how deep sub-identities can be nested.
const maxAncestors = 8

// Ancestors returns the records above name, its parent first. ok is false when
// one of them is gone, which ends the authority of everything below it.
func (s *Store) Ancestors(name string) (above []agentpki.IdentityClaims, ok bool) {
	snap := s.readSnapshot.Load()
	if snap == nil || s.fenced.Load() {
		return nil, false
	}
	rec, ok := snap.Enrollments[name]
	if !ok {
		return nil, false
	}
	for rec.Parent != "" {
		claims, ok := s.LookupEnrollment(rec.Parent)
		if !ok || claims.Client != rec.Client || claims.IssuerSPKIDigest != rec.IssuerSPKI || len(above) == maxAncestors {
			return nil, false
		}
		above = append(above, claims)
		if rec, ok = snap.Enrollments[rec.Parent]; !ok {
			return nil, false
		}
	}
	return above, true
}

// Lease returns how long certificates of a sub-identity last, or 0 when it has
// the ordinary lifetime.
func (s *Store) Lease(name string) time.Duration {
	snap := s.readSnapshot.Load()
	if snap == nil {
		return 0
	}
	return time.Duration(snap.Enrollments[name].LeaseSeconds) * time.Second
}

// Descendants returns the identities below name.
func (s *Store) Descendants(name string) []string {
	snap := s.readSnapshot.Load()
	if snap == nil || s.fenced.Load() {
		return nil
	}
	children := make(map[string][]string)
	for id, rec := range snap.Enrollments {
		if rec.Parent != "" {
			children[rec.Parent] = append(children[rec.Parent], id)
		}
	}
	var out []string
	for queue := children[name]; len(queue) > 0; queue = queue[1:] {
		out = append(out, queue[0])
		queue = append(queue, children[queue[0]]...)
	}
	return out
}

// DeleteTree retires an enrollment and its descendants in one snapshot.
// Allocated names are never reused, including after compaction.
func (s *Store) DeleteTree(name string) (map[string]bool, error) {
	removed := map[string]bool{}
	err := s.updateOperator(func(next *Snapshot) error {
		root, ok := next.Enrollments[name]
		if !ok {
			return ErrUnknownRecord
		}
		children := make(map[string][]string)
		for id, rec := range next.Enrollments {
			if rec.Client == root.Client && rec.Parent != "" {
				children[rec.Parent] = append(children[rec.Parent], id)
			}
		}
		queue := []string{name}
		for len(queue) > 0 {
			id := queue[0]
			queue = append(queue[1:], children[id]...)
			delete(next.Enrollments, id)
			next.CompactedEnrollments++
			removed[id] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return removed, nil
}
