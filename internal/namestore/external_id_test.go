package namestore

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/agentpki"
)

func TestAtomicExternalID(t *testing.T) {
	dir, report := initTestDir(t)
	open := func() *Store {
		s, e := Open(dir, report.NamespaceID)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	s := open()
	defer func() { s.Close() }()
	const scope = "local-t3"
	const id = "example-thread-a"
	var tick atomic.Int64
	tick.Store(time.Now().UTC().UnixNano())
	params := func(client, source, thread string) ReserveParams {
		p := testReserveParams(client)
		p.ExternalID = thread
		if thread != "" {
			p.LeafPublicKey = []byte("fixture public key")
			p.LeafSPKI = agentpki.SPKIDigest(p.LeafPublicKey)
		}
		p.ExternalSource = source
		p.MaxIdentityAge = 24 * time.Hour
		return p
	}
	now := func() time.Time { return time.Unix(0, tick.Add(1000)).UTC() }
	t.Run("reject partially specified or malformed bindings", func(t *testing.T) {
		for _, p := range []ReserveParams{params("one", "", id), params("one", scope, ""), params("one", scope, "bad\nvalue"), params("one", scope, strings.Repeat("x", 129))} {
			if _, e := s.Reserve(p, now); !errors.Is(e, ErrBadBinding) {
				t.Fatalf("expected invalid binding, got %v", e)
			}
		}
	})
	var winner string
	t.Run("32 simultaneous claims from two clients for one source", func(t *testing.T) {
		type result struct {
			r Reservation
			e error
		}
		ch := make(chan result, 32)
		before := s.Inspect()
		for i := range 32 {
			go func() {
				p := params([]string{"one", "two"}[i%2], scope, id)
				r, e := s.Reserve(p, now)
				ch <- result{r, e}
			}()
		}
		conflicts := 0
		for range 32 {
			res := <-ch
			switch {
			case res.e == nil:
				winner = res.r.Name
			case errors.Is(res.e, ErrBound):
				conflicts++
			default:
				t.Fatal(res.e)
			}
		}
		after := s.Inspect()
		if conflicts != 31 || winner == "" || after.Revision != before.Revision+1 || after.EnrollmentCount != 1 {
			t.Fatalf("conflicts=%d count=%d", conflicts, after.EnrollmentCount)
		}
	})
	t.Run("durable through restart and relabel", func(t *testing.T) {
		if e := s.SetDisplayName(winner, "Edited"); e != nil {
			t.Fatal(e)
		}
		if e := s.Close(); e != nil {
			t.Fatal(e)
		}
		s = open()
		r, ok := s.LookupEnrollment(winner)
		if !ok || r.ExternalSource != scope || r.ExternalID != id {
			t.Fatal("lost association")
		}
		if _, e := s.Reserve(params("one", scope, id), now); !errors.Is(e, ErrBound) {
			t.Fatalf("duplicate accepted: %v", e)
		}
	})
	t.Run("distinct IDs and unbound legacy clients", func(t *testing.T) {
		for _, p := range []ReserveParams{params("two", scope, "another"), params("one", "", ""), params("one", "", "")} {
			if _, e := s.Reserve(p, now); e != nil {
				t.Fatal(e)
			}
		}
	})
	t.Run("refuse duplicate snapshot", func(t *testing.T) {
		cp := s.snap.clone()
		for k, v := range cp.Enrollments {
			if v.ExternalID == "another" {
				v.ExternalID = id
				cp.Enrollments[k] = v
			}
		}
		raw, _, err := encodeSnapshot(cp, s.maxSnapshotBytes)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, e := parseAndValidateSnapshot(raw, s.maxGlobalSlugs, s.maxSnapshotBytes); !errors.Is(e, ErrBound) {
			t.Fatalf("accepted corrupted mapping: %v", e)
		}
	})
	t.Run("a different source cannot reclaim an existing ID", func(t *testing.T) {
		if _, err := s.Reserve(params("one", "other-t3", id), now); !errors.Is(err, ErrBound) {
			t.Fatalf("expected conflict: %v", err)
		}
	})
	t.Run("permanent after expiry and restart", func(t *testing.T) {
		old, ok := s.LookupEnrollment(winner)
		if !ok || old.PrincipalID == "" {
			t.Fatal("missing durable principal")
		}
		tick.Add(int64(25 * time.Hour))
		if err := s.RetireExpired(24*time.Hour, now); err != nil {
			t.Fatal(err)
		}
		if _, ok := s.LookupEnrollment(winner); ok {
			t.Fatal("expired identity still active")
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s = open()
		b := s.snap.RetiredBindings[id]
		if b.Name != winner || b.LeafSPKI != old.LeafSPKIDigest || b.PrincipalID != old.PrincipalID {
			t.Fatal("lost the original binding")
		}
		if _, ok := s.LookupBinding(id); ok {
			t.Fatal("retired record offered for recovery")
		}
		for _, bad := range []RetiredBinding{
			{Name: b.Name, Client: b.Client, LeafSPKI: b.LeafSPKI},
			{Name: b.Name, Client: b.Client, PrincipalID: b.PrincipalID, LeafSPKI: "broken"},
			{Name: b.Name, Client: "unknown", PrincipalID: b.PrincipalID, LeafSPKI: b.LeafSPKI},
		} {
			cp := s.snap.clone()
			cp.RetiredBindings[id] = bad
			data, _, err := encodeSnapshot(cp, s.maxSnapshotBytes)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := parseAndValidateSnapshot(data, s.maxGlobalSlugs, s.maxSnapshotBytes); !errors.Is(err, ErrBadBinding) {
				t.Fatal("corrupt retired binding accepted", err)
			}
		}
		if _, err := s.Reserve(params("one", scope, id), now); !errors.Is(err, ErrBound) {
			t.Fatalf("expired ID reissued: %v", err)
		}
	})
	t.Run("revocation never frees a thread", func(t *testing.T) {
		for _, what := range []string{"delete", "block", "cutoff", "removal"} {
			p := params("one", scope, "thread-"+what)
			r, err := s.Reserve(p, now)
			if err != nil {
				t.Fatal(err)
			}
			switch what {
			case "delete":
				_, err = s.DeleteTree(r.Name)
			case "block":
				if err = s.SetBlocked("one", true); err == nil {
					err = s.SetBlocked("one", false)
				}
			case "cutoff":
				err = s.CommitConfigState(map[string]ClientCutoffSpec{"one": {HasCutoff: true, CutoffUnixNano: now().UnixNano()}, "two": {}})
			case "removal":
				err = s.CommitConfigState(map[string]ClientCutoffSpec{"two": {}})
			}
			if err != nil {
				t.Fatal(what, err)
			}
			if _, err := s.Reserve(params("two", scope, p.ExternalID), now); !errors.Is(err, ErrBound) {
				t.Fatal(what, err)
			}
			// Persist any pending cutoff compaction.
			if _, err := s.Reserve(params("two", "", ""), now); err != nil {
				t.Fatal(what, err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = open()
			if _, err := s.Reserve(params("two", scope, p.ExternalID), now); !errors.Is(err, ErrBound) {
				t.Fatal(what, err)
			}
		}
	})
}
