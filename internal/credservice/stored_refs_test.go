package credservice

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/convscope"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/grants/grantval"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

// A reference always denotes the same value. Only a failed transaction
// releases its reservation. An unrelated agent has a separate namespace.
func TestStoredNamesAreNotReused(t *testing.T) {
	cfg := storedConfig()
	m, c := reloadTestCore(t, cfg)
	pA, idA := enrollTestPeer(t, m)
	pB, idB := enrollTestPeer(t, m)
	store := func(p *http.Request, owner Identity, name string) string {
		t.Helper()
		id, out := storeNamedSecret(t, m, p, name, storedCanary, "")
		if want := owner.principal().Name() + "/" + name; id != want || out.Ref != "bxref:stored/"+want {
			t.Fatalf("stored as %q, want %q", id, want)
		}
		return id
	}
	conflict := func() {
		t.Helper()
		r := control(m, t.Context(), pA, http.MethodPost, routeTokenize, `{"name":"pg-username","value":"replacement"}`)
		if problem := controlProblem(t, r, http.StatusConflict); problem.Code != errcode.TokenizeNameUsed || strings.Contains(r.Body.String(), "replacement") {
			t.Fatalf("unexpected conflict: %s", r.Body)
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

	first := store(pA, idA, "pg-username")
	conflict()
	store(pB, idB, "pg-username")
	if err := m.SetStoredEnabled(t.Context(), idA.ID(), first, false, concApprover, nil); err != nil {
		t.Fatal(err)
	}
	restart()
	conflict()
	if len(listStored(t, m, pA)) != 0 {
		t.Fatal("duplicate store made a disabled credential visible")
	}
	if err := m.SetStoredEnabled(t.Context(), idA.ID(), first, true, concApprover, nil); err != nil {
		t.Fatal(err)
	}
	approveStored(t, m, pA, "redeem", first)
	if redeemStored(t, m, pA, first) != storedCanary {
		t.Fatal("duplicate store changed the value")
	}
	approveStored(t, m, pA, "delete", first)
	if rec := deleteStored(m, t.Context(), pA, first); rec.Code != http.StatusNoContent {
		t.Fatalf("delete %s = %d %s", first, rec.Code, rec.Body)
	}
	conflict()
	if _, err := m.DeleteStoredSecrets(t.Context(), idB.ID(), "", concApprover, nil); err != nil {
		t.Fatal(err)
	}
	restart()
	if views, err := m.StoredSecrets(t.Context()); err != nil || len(views) != 0 {
		t.Fatalf("StoredSecrets = %+v, %v", views, err)
	}
	conflict()
	redeemStoredProblem(t, m, pA, first, http.StatusForbidden)
	resume := blockSecretWrites(t, c)
	tokenizePost(t, m, pA, `{"name":"pg-password","value":"x"}`, http.StatusServiceUnavailable)
	resume()
	store(pA, idA, "pg-password")
}

func TestStoredNameConcurrentCreation(t *testing.T) {
	m := newConcManager(t, storedConfig())
	p, owner := enrollTestPeer(t, m)
	const attempts = 4
	var responses [attempts]*httptest.ResponseRecorder
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range attempts {
		wg.Go(func() {
			<-start
			body := fmt.Sprintf(`{"name":"shared","value":"value-%d"}`, i)
			responses[i] = control(m, t.Context(), p, http.MethodPost, routeTokenize, body)
		})
	}
	close(start)
	wg.Wait()
	winner := -1
	for i, r := range responses {
		if r.Code == http.StatusOK {
			if winner != -1 {
				t.Fatal("two stores succeeded for the same name")
			}
			winner = i
			continue
		}
		if got := controlProblem(t, r, http.StatusConflict); got.Code != errcode.TokenizeNameUsed {
			t.Fatalf("unexpected conflict: %s", got.Code)
		}
	}
	if winner == -1 || len(listStored(t, m, p)) != 1 {
		t.Fatal("expected exactly one stored credential")
	}
	id := owner.principal().Name() + "/shared"
	approveStored(t, m, p, "redeem", id)
	if redeemStored(t, m, p, id) != fmt.Sprintf("value-%d", winner) {
		t.Fatal("a rejected write changed the winning value")
	}
}

// A snapshot from before v0.9.0 is a list of secrets with random ids. They
// keep working, next to new ones.
func TestOldTokenizedSnapshot(t *testing.T) {
	cfg := storedConfig()
	m, _ := reloadTestCore(t, cfg)
	peer, owner := enrollTestPeer(t, m)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	cfg = legacyFixture(t, cfg)
	const old = "0123456789abcdef0123456789abcdef"
	row := savedSecret{ID: old, CreatorID: owner.ID(), CreatorName: owner.principal().Name(), Client: enrolled.Client,
		CreatedAt: time.Now().UTC(), Value: []byte(storedCanary)}
	restart := func() {
		t.Helper()
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		m = reopenStore(t, cfg)
	}
	legacySecrets(t, cfg, []savedSecret{row})
	m = reopenStore(t, cfg)
	if list := listStored(t, m, peer); len(list) != 1 || list[0].Ref != "bxref:stored/"+old {
		t.Fatalf("list = %+v", list)
	}
	approveStored(t, m, peer, "redeem", old)
	approveStored(t, m, peer, "delete", old)
	id, _ := storeNamedSecret(t, m, peer, "backup", "new", "")
	if id != owner.principal().Name()+"/backup" {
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
		invalid := legacyFixture(t, cfg)
		legacySecrets(t, invalid, content)
		if opened, err := NewUnlocked(invalid, nil); err == nil {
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
	future := idA.principal().Name() + "/staging"
	approveStored(t, m, pB, "redeem", future)
	redeemStoredProblem(t, m, pB, future, http.StatusForbidden)
	if len(storedGrantTerms(t, m, pB)) != 0 || len(listStored(t, m, pB)) != 0 {
		t.Fatal("missing secret created metadata or a grant")
	}
	id, _ := storeNamedSecret(t, m, pA, "staging", storedCanary, "")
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
