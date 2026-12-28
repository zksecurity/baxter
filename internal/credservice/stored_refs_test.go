package credservice

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

// The number in a reference counts up for each agent and never comes back:
// an old grant, rule or message would mean another secret.
func TestStoredNumbersAreNotReused(t *testing.T) {
	cfg := storedConfig()
	m, c := reloadTestCore(t, cfg)
	pA, idA := enrollTestPeer(t, m)
	pB, idB := enrollTestPeer(t, m)
	store := func(p *http.Request, owner Identity, number uint32) string {
		t.Helper()
		id, out := storeSecret(t, m, p, storedCanary, "")
		if want := fmt.Sprintf("%s/%d", owner.principal().Name(), number); id != want || out.Ref != "bxref:stored/"+want {
			t.Fatalf("stored as %q, want %q", id, want)
		}
		return id
	}
	remove := func(id string) {
		t.Helper()
		approveStored(t, m, pA, "delete", id)
		if rec := deleteStored(m, t.Context(), pA, id); rec.Code != http.StatusNoContent {
			t.Fatalf("delete %s = %d %s", id, rec.Code, rec.Body)
		}
	}
	restart := func() {
		t.Helper()
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		m = reopenStore(t, cfg)
		c = m.core
	}

	first := store(pA, idA, 1)
	store(pA, idA, 2)
	store(pB, idB, 1)
	remove(first)
	last := store(pA, idA, 3)
	remove(last)
	restart()
	store(pA, idA, 4)

	// Without any secret left, the numbers are still on disk.
	for _, owner := range []Identity{idA, idB} {
		if _, err := m.DeleteStoredSecrets(t.Context(), owner.ID(), "", concApprover, nil); err != nil {
			t.Fatal(err)
		}
	}
	restart()
	if views, err := m.StoredSecrets(t.Context()); err != nil || len(views) != 0 {
		t.Fatalf("StoredSecrets = %+v, %v", views, err)
	}
	store(pA, idA, 5)

	// A failed write takes no number.
	c.mu.Lock()
	path := c.tokenized.path
	c.tokenized.path = filepath.Join(t.TempDir(), "missing", "tokenized.v1")
	c.mu.Unlock()
	tokenizePost(t, m, pA, `{"value":"x"}`, http.StatusServiceUnavailable)
	c.mu.Lock()
	c.tokenized.path = path
	c.mu.Unlock()
	store(pA, idA, 6)
	store(pB, idB, 2)

	c.mu.Lock()
	c.storedNumbers[idA.principal().Name()] = secretpolicy.MaxStoredNumber
	c.mu.Unlock()
	tokenizePost(t, m, pA, `{"value":"x"}`, http.StatusTooManyRequests)
}

// A snapshot from before v0.9.0 is a list of secrets with random ids. They
// keep working, next to new ones.
func TestOldTokenizedSnapshot(t *testing.T) {
	cfg := storedConfig()
	m, c := reloadTestCore(t, cfg)
	peer, owner := enrollTestPeer(t, m)
	store := *c.tokenized // its key is cleared on Close
	const old = "0123456789abcdef0123456789abcdef"
	write := func(content any) {
		t.Helper()
		plain, err := json.Marshal(content)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := replaceSnapshot(store.path, store.seal(plain)); err != nil {
			t.Fatal(err)
		}
	}
	row := savedSecret{ID: old, CreatorID: owner.ID(), CreatorName: owner.principal().Name(), Client: enrolled.Client,
		CreatedAt: time.Now().UTC(), Value: []byte(storedCanary)}
	restart := func() {
		t.Helper()
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		m = reopenStore(t, cfg)
	}
	write([]savedSecret{row})
	restart()
	if list := listStored(t, m, peer); len(list) != 1 || list[0].Ref != "bxref:stored/"+old {
		t.Fatalf("list = %+v", list)
	}
	approveStored(t, m, peer, "redeem", old)
	approveStored(t, m, peer, "delete", old)
	id, _ := storeSecret(t, m, peer, "new", "")
	if id != owner.principal().Name()+"/1" {
		t.Fatalf("id = %q", id)
	}
	// Both, and the human's grant, survive a restart.
	restart()
	if redeemStored(t, m, peer, old) != storedCanary || len(listStored(t, m, peer)) != 2 {
		t.Fatal("lost a secret")
	}
	if rec := deleteStored(m, t.Context(), peer, old); rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d", rec.Code)
	}

	// Content that would give out a number twice is refused.
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	name := owner.principal().Name()
	row.ID = name + "/2"
	for reason, content := range map[string]savedStore{
		"a number that was not given out": {Secrets: []savedSecret{row}, Numbers: map[string]uint32{name: 1}},
		"no numbers":                      {Secrets: []savedSecret{row}},
		"a bad number":                    {Numbers: map[string]uint32{name: 0}},
		"a bad name":                      {Numbers: map[string]uint32{"Not a name": 1}},
	} {
		write(content)
		if opened, err := NewUnlocked(cfg, nil); err == nil {
			_ = opened.Close()
			t.Errorf("opened with %s", reason)
		}
	}
}

// References can be guessed, so an agent gets the same answer for a secret
// that it may not use and for one that does not exist.
func TestStoredSecretsCannotBeProbed(t *testing.T) {
	m, _ := reloadTestCore(t, enrolled.Config(t, storedConfig(), time.Now()))
	pA, idA := enrollTestPeer(t, m)
	exists, _ := storeSecret(t, m, pA, storedCanary, "")
	gone, _ := storeSecret(t, m, pA, "gone", "")
	approveStored(t, m, pA, "delete", gone)
	if rec := deleteStored(m, t.Context(), pA, gone); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}
	never := idA.principal().Name() + "/3"
	for name, ask := range map[string]func(p *http.Request, id string) *httptest.ResponseRecorder{
		"redeem": func(p *http.Request, id string) *httptest.ResponseRecorder {
			return control(m, t.Context(), p, http.MethodPost, routeRawRedeem, fmt.Sprintf(`{"items":[%s],"available_value_bytes":65536}`, storedItem(id)))
		},
		"redeem, allow missing": func(p *http.Request, id string) *httptest.ResponseRecorder {
			return control(m, t.Context(), p, http.MethodPost, routeRawRedeem, fmt.Sprintf(`{"items":[%s],"allow_missing":true,"available_value_bytes":65536}`, storedItem(id)))
		},
		"delete": func(p *http.Request, id string) *httptest.ResponseRecorder {
			return deleteStored(m, t.Context(), p, id)
		},
	} {
		answer := func(id string) string {
			p, _ := enrollTestPeer(t, m) // each with its first request
			rec := ask(p, id)
			body := strings.ReplaceAll(rec.Body.String(), id, "ID")
			return fmt.Sprint(rec.Code, " ", body)
		}
		want := answer(exists)
		for _, id := range []string{gone, never, strings.Repeat("0", 32)} {
			if got := answer(id); got != want {
				t.Errorf("%s: a missing secret answers\n%s\nand one without access\n%s", name, got, want)
			}
		}
		if !strings.Contains(want, errcode.GrantMissing.String()) || !strings.Contains(want, "no stored secret has it") {
			t.Errorf("%s: %s", name, want)
		}
	}
}

func TestPolicyForMissingStoredSecretDoesNotInstallGrant(t *testing.T) {
	m := newConcManager(t, storedConfig())
	pA, idA := enrollTestPeer(t, m)
	pB, _ := enrollTestPeer(t, m)
	future := idA.principal().Name() + "/1"
	approveStored(t, m, pB, "redeem", future)
	redeemStoredProblem(t, m, pB, future, http.StatusForbidden)
	if len(storedGrantTerms(t, m, pB)) != 0 || len(listStored(t, m, pB)) != 0 {
		t.Fatal("missing secret created metadata or a grant")
	}
	id, _ := storeSecret(t, m, pA, storedCanary, "")
	if id != future || redeemStored(t, m, pB, id) != storedCanary {
		t.Fatal("an exact rule should apply when the reference exists")
	}
	approveStored(t, m, pA, "delete", id)
	if rec := deleteStored(m, t.Context(), pA, id); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}
	redeemStoredProblem(t, m, pB, id, http.StatusForbidden)
}

// What Baxter says about a request works with the rules for an agent's own
// secrets.
func TestStoredRequestForPolicy(t *testing.T) {
	const own = `allow() :- request("secret.redeem", Ref), matches(Ref, "bxref:stored/{agent}/.*").
		allow() :- request("secret.delete", Ref), matches(Ref, "bxref:stored/{agent}/.*").`
	m, c := reloadTestCore(t, enrolled.Config(t, storedConfig(), time.Now()))
	pA, idA := enrollTestPeer(t, m)
	_, idB := enrollTestPeer(t, m)
	id, _ := storeSecret(t, m, pA, storedCanary, "")
	for _, permission := range []string{secretpolicy.PermTokenRedeem, secretpolicy.PermTokenDelete} {
		for _, agent := range []Identity{idA, idB} {
			name := agent.principal().Name()
			c.mu.Lock()
			req := c.buildDeciderInputLocked(&intentState{}, pairWithSpec{pair: secretpolicy.StoredPair(permission, id)}, name).Request
			c.mu.Unlock()
			if req.Target != grantval.StoredRefPrefix+id {
				t.Fatalf("target = %q", req.Target)
			}
			run := convscope.Evaluate(t.Context(), own, convscope.Facts{Agent: name}, req)
			if run.Error != "" || run.Allow != (agent.ID() == idA.ID()) {
				t.Errorf("%s by %s: %+v", permission, name, run)
			}
		}
	}
}
