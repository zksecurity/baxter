package credservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zksecurity/baxter/internal/grants/grantval"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/config"
	"github.com/zksecurity/baxter/internal/database"
	"github.com/zksecurity/baxter/internal/errcode"
	"github.com/zksecurity/baxter/internal/gwcompat"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

const storedCanary = "StoredSecretCanary-98765\nline2 'quotes' λ\n"

const storageRules = `allow() :- request("secret.store").
allow() :- request("secret.list").`

const ownStored = `allow() :- request("secret.redeem", Ref), matches(Ref, "bxref:stored/{agent}/.*").
allow() :- request("secret.delete", Ref), matches(Ref, "bxref:stored/{agent}/.*").`

func storedConfig() *config.Config {
	cfg := rawConfig()
	cfg.Tokenize.EncryptionKey = enrolled.TokenizeKey
	testPolicy(cfg, storageRules+"\napproval() :- request(_).")
	return cfg
}

func approveStored(t *testing.T, m *Manager, p *http.Request, op, id string) string {
	t.Helper()
	return approveRules(t, m, admitTestPeer(t, m, p), fmt.Sprintf(`allow() :- request("secret.%s","bxref:stored/%s").`, op, id))
}
func tokenizePost(t *testing.T, m *Manager, p *http.Request, body string, status int) tokenizeOutput {
	t.Helper()
	r := control(m, t.Context(), p, http.MethodPost, routeTokenize, body)
	if status != http.StatusOK {
		controlProblem(t, r, status)
		return tokenizeOutput{}
	}
	return controlResult[tokenizeOutput](t, r, status)
}

var testSecretID atomic.Uint64

// storeSecret stores value with description and returns its id.
func storeSecret(t *testing.T, m *Manager, p *http.Request, value, description string) (string, tokenizeOutput) {
	t.Helper()
	return storeNamedSecret(t, m, p, fmt.Sprintf("item-%d", testSecretID.Add(1)), value, description)
}

func storeNamedSecret(t *testing.T, m *Manager, p *http.Request, name, value, description string) (string, tokenizeOutput) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"name": name, "value": value, "description": description})
	out := tokenizePost(t, m, p, string(body), http.StatusOK)
	id, err := secretpolicy.ParseStoredRef(out.Ref)
	if err != nil {
		t.Fatalf("unexpected ref %q", out.Ref)
	}
	return id, out
}

func storedItem(id string) string {
	return fmt.Sprintf(`{"stored":%q,"max_value_bytes":65536}`, id)
}

func redeemStored(t *testing.T, m *Manager, p *http.Request, id string) string {
	t.Helper()
	res := redeemItems(t, m, p, storedItem(id), false, 65536, http.StatusOK)
	if len(res) != 1 || res[0].Value == nil || res[0].Error != nil {
		t.Fatalf("unexpected redeem result: %+v", res)
	}
	return *res[0].Value
}

func redeemStoredProblem(t *testing.T, m *Manager, p *http.Request, id string, status int) apiProblem {
	t.Helper()
	r := control(m, t.Context(), p, http.MethodPost, routeRawRedeem, fmt.Sprintf(`{"items":[%s],"available_value_bytes":65536}`, storedItem(id)))
	if strings.Contains(r.Body.String(), "StoredSecretCanary") {
		t.Fatal("refusal disclosed the stored value")
	}
	return controlProblem(t, r, status)
}

func deleteStored(m *Manager, ctx context.Context, p *http.Request, id string) *httptest.ResponseRecorder {
	return control(m, ctx, p, http.MethodDelete, routeTokenize+"/"+id, "")
}

// storedGrantTerms returns p's live grants on stored secrets, by
// permission and target.
func storedGrantTerms(t *testing.T, m *Manager, p *http.Request) map[string]RequestPairResult {
	t.Helper()
	caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), p, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	out := make(map[string]RequestPairResult)
	for _, g := range caps.LiveGrantTerms {
		if secretpolicy.IsStoredPermission(g.Permission) {
			out[g.Permission+" "+g.Target] = g
		}
	}
	return out
}

func listStored(t *testing.T, m *Manager, p *http.Request) []StoredSecretView {
	t.Helper()
	return controlResult[storedListOutput](t, control(m, t.Context(), p, http.MethodGet, routeTokenize, ""), http.StatusOK).Secrets
}

func requireStoredNeed(t *testing.T, prob apiProblem, permission, id string) {
	t.Helper()
	if prob.Code != errcode.GrantMissing || len(prob.Need) != 1 || prob.Need[0].Permission != permission ||
		prob.Need[0].Target != "bxref:stored/"+id || prob.Need[0].Ask != grantval.AskPolicy {
		t.Fatalf("problem = %+v, want grant_missing naming %s=bxref:stored/%s", prob, permission, id)
	}
}

// Storing a secret gives the creator a token:redeem and a token:delete
// grant at once; another identity holds neither and is told which pair to
// ask for; deleting needs token:delete and ends every grant.
func TestTokenizeRoundTripCrossIdentityAndDelete(t *testing.T) {
	m := newConcManager(t, storedConfig())
	pA, _ := enrollTestPeer(t, m)
	pB, _ := enrollTestPeer(t, m)

	// Unauthenticated requests are rejected.
	tokenizePost(t, m, nil, `{"name":"example","value":"abc"}`, http.StatusUnauthorized)

	defID, _ := storeSecret(t, m, pA, "first-secret", "")
	id, _ := storeSecret(t, m, pA, storedCanary, "")
	if len(storedGrantTerms(t, m, pA)) != 0 {
		t.Fatal("storing a secret granted access to it")
	}
	requireStoredNeed(t, redeemStoredProblem(t, m, pA, id, http.StatusForbidden), secretpolicy.PermTokenRedeem, id)
	requireStoredNeed(t, controlProblem(t, deleteStored(m, t.Context(), pA, id), http.StatusForbidden), secretpolicy.PermTokenDelete, id)
	approveRules(t, m, admitTestPeer(t, m, pA), ownStored)
	// The creator redeems repeatedly under its grant; no budget.
	for range 3 {
		if got := redeemStored(t, m, pA, id); got != storedCanary {
			t.Fatalf("redeemed %q", got)
		}
	}

	// Another identity is told to ask for token:redeem, and for
	// token:delete when it tries to delete.
	requireStoredNeed(t, redeemStoredProblem(t, m, pB, id, http.StatusForbidden), secretpolicy.PermTokenRedeem, id)
	resBAllow := redeemItems(t, m, pB, storedItem(id), true, 65536, http.StatusOK)
	if len(resBAllow) != 1 || resBAllow[0].Value != nil || resBAllow[0].Error == nil || resBAllow[0].Error.Code != errcode.GrantMissing {
		t.Fatalf("other identity allow_missing = %+v", resBAllow)
	}
	requireStoredNeed(t, controlProblem(t, deleteStored(m, t.Context(), pB, id), http.StatusForbidden), secretpolicy.PermTokenDelete, id)
	if got := redeemStored(t, m, pA, id); got != storedCanary {
		t.Fatal("B's attempts damaged the secret")
	}

	// The creator deletes it: both of its grants on it end, and the
	// reference names nothing any more.
	if del := deleteStored(m, t.Context(), pA, id); del.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d %s", del.Code, del.Body)
	}
	if terms := storedGrantTerms(t, m, pA); len(terms) != 0 || terms["token:redeem bxref:stored/"+id].GrantID != "" {
		t.Fatalf("grants after delete = %+v", terms)
	}
	requireStoredNeed(t, controlProblem(t, deleteStored(m, t.Context(), pA, id), http.StatusForbidden), secretpolicy.PermTokenDelete, id)
	requireStoredNeed(t, redeemStoredProblem(t, m, pA, id, http.StatusForbidden), secretpolicy.PermTokenRedeem, id)

	// DELETE /gw/v1/tokenize removes what the caller may delete.
	redeemStored(t, m, pA, defID)
	if delAll := control(m, t.Context(), pA, http.MethodDelete, routeTokenize, ""); delAll.Code != http.StatusNoContent {
		t.Fatalf("delete all status = %d", delAll.Code)
	}
	redeemStoredProblem(t, m, pA, defID, http.StatusForbidden)

	// Method checks advertise allowed methods.
	put := control(m, t.Context(), pA, http.MethodPut, routeTokenize, "")
	if put.Code != http.StatusMethodNotAllowed || put.Header().Get("Allow") != "GET, POST, DELETE" {
		t.Fatalf("PUT /tokenize = %d Allow=%q", put.Code, put.Header().Get("Allow"))
	}
	getItem := control(m, t.Context(), pA, http.MethodGet, routeTokenize+"/"+id, "")
	if getItem.Code != http.StatusMethodNotAllowed || getItem.Header().Get("Allow") != "DELETE" {
		t.Fatalf("GET /tokenize/{ref} = %d Allow=%q", getItem.Code, getItem.Header().Get("Allow"))
	}
}

// Holding token:redeem never allows deleting, and holding token:delete
// never allows redeeming.
func TestStoredRedeemAndDeleteGrantsStaySeparate(t *testing.T) {
	m := newConcManager(t, storedConfig())
	p, _ := enrollTestPeer(t, m)
	keep, _ := storeSecret(t, m, p, "redeem-only", "")
	approveStored(t, m, p, "redeem", keep)
	if redeemStored(t, m, p, keep) != "redeem-only" {
		t.Fatal("redeem under token:redeem failed")
	}
	requireStoredNeed(t, controlProblem(t, deleteStored(m, t.Context(), p, keep), http.StatusForbidden), secretpolicy.PermTokenDelete, keep)
	if delAll := control(m, t.Context(), p, http.MethodDelete, routeTokenize, ""); delAll.Code != http.StatusForbidden {
		t.Fatalf("delete all = %d", delAll.Code)
	}
	if redeemStored(t, m, p, keep) != "redeem-only" {
		t.Fatal("delete --all deleted a secret without a token:delete grant")
	}

	// Only token:delete left: redeeming is refused, deleting works.
	gone, _ := storeSecret(t, m, p, "delete-only", "")
	approveStored(t, m, p, "delete", gone)
	requireStoredNeed(t, redeemStoredProblem(t, m, p, gone, http.StatusForbidden), secretpolicy.PermTokenRedeem, gone)
	if del := deleteStored(m, t.Context(), p, gone); del.Code != http.StatusNoContent {
		t.Fatalf("delete under token:delete = %d %s", del.Code, del.Body)
	}
	redeemStoredProblem(t, m, p, gone, http.StatusForbidden)
}

func TestTokenizeDescription(t *testing.T) {
	var logs bytes.Buffer
	log := auditlog.New(&logs, 64)
	m, err := NewUnlocked(enrolled.Config(t, storedConfig(), time.Now()), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	p, _ := enrollTestPeer(t, m)

	const description = `DescriptionCanary "prod" λ-db`
	id, _ := storeSecret(t, m, p, "described", description)
	list := listStored(t, m, p)
	if len(list) != 1 || list[0].Ref != "bxref:stored/"+id || list[0].Description != description {
		t.Fatalf("list = %+v", list)
	}
	for _, bad := range []string{
		strings.Repeat("a", secretpolicy.MaxStoredDescriptionBytes+1),
		"line\nCanaryBreak",
		"bidi \u202e CanaryBidi",
		"escape \x1b[31mCanaryEsc",
	} {
		body, _ := json.Marshal(map[string]string{"name": "example", "value": "x", "description": bad})
		r := control(m, t.Context(), p, http.MethodPost, routeTokenize, string(body))
		prob := controlProblem(t, r, http.StatusBadRequest)
		if prob.Code != errcode.InvalidRequest || strings.Contains(r.Body.String(), "Canary") {
			t.Fatalf("description %q: %+v", bad, prob)
		}
	}
	if len(listStored(t, m, p)) != 1 {
		t.Fatal("a refused description stored a secret")
	}
	for _, entry := range log.Tail() {
		raw, _ := json.Marshal(entry)
		if bytes.Contains(raw, []byte("DescriptionCanary")) || bytes.Contains(raw, []byte("described")) {
			t.Fatalf("audit tail holds the description or value: %s", raw)
		}
	}
	if strings.Contains(logs.String(), "DescriptionCanary") {
		t.Fatal("audit log holds the description")
	}
}

func TestTokenizeSizeLimitsValidationAndMixedRawBatch(t *testing.T) {
	m := newConcManager(t, storedConfig())
	p, _ := enrollTestPeer(t, m)

	// Exact 64 KiB succeeds, including worst-case JSON-escaped control bytes.
	exact64K := strings.Repeat("\x01", secretpolicy.MaxStoredValueBytes)
	id, _ := storeSecret(t, m, p, exact64K, "")
	approveStored(t, m, p, "redeem", id)
	if redeemStored(t, m, p, id) != exact64K {
		t.Fatal("64 KiB escaped secret did not round trip")
	}

	// 64 KiB + 1 byte is rejected with 413.
	over64K, _ := json.Marshal(map[string]string{"name": "example", "value": strings.Repeat("a", secretpolicy.MaxStoredValueBytes+1)})
	tokenizePost(t, m, p, string(over64K), http.StatusRequestEntityTooLarge)
	tokenizePost(t, m, p, strings.Repeat(" ", maxTokenizeRequestBytes+1), http.StatusRequestEntityTooLarge)

	// Bad values, malformed names and supplied owner IDs are refused.
	for _, bad := range []string{
		`{}`,
		`{"name":"example","value":""}`,
		`{"name":"example","value":null}`,
		`{"name":"example","value":123}`,
		`{"value":"no name"}`,
		`{"name":"","value":"x"}`,
		`{"name":"1","value":"x"}`,
		`{"name":"db-pass","name":"alias","value":"x"}`,
		`{"name":"other-agent/db-pass","value":"x"}`,
		`{"name":"db-pass","agent":"other-agent","value":"x"}`,
		`{"name":"example","value":"x","description":7}`,
		`{"name":"example","value":"has\u0000nul"}`,
		`{"name":"example","value":"ok","extra":"nope"}`,
	} {
		tokenizePost(t, m, p, bad, http.StatusBadRequest)
	}

	// Redeem selector validation: no secret plus stored, no stored plus
	// grant, no full reference or old "own" field.
	for _, bad := range []string{
		`{"items":[{"max_value_bytes":16}],"available_value_bytes":16}`,
		fmt.Sprintf(`{"items":[{"secret":"deploy","stored":%q,"max_value_bytes":16}],"available_value_bytes":16}`, id),
		fmt.Sprintf(`{"items":[{"stored":%q,"grant":"gr_%s","max_value_bytes":16}],"available_value_bytes":16}`, id, strings.Repeat("a", 64)),
		`{"items":[{"stored":"not-a-valid-ref","max_value_bytes":16}],"available_value_bytes":16}`,
		fmt.Sprintf(`{"items":[{"stored":"bxref:stored/%s","max_value_bytes":16}],"available_value_bytes":16}`, id),
	} {
		controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem, bad), http.StatusBadRequest)
	}
	controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem,
		fmt.Sprintf(`{"items":[{"own":%q,"max_value_bytes":16}],"available_value_bytes":16}`, id)), http.StatusBadRequest)
	controlProblem(t, deleteStored(m, t.Context(), p, "secret-"+id+"/x"), http.StatusBadRequest)

	rawGrant := allowRaw(t, m, p, "deploy")
	rawItem := fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":1024}`, rawGrant.GrantID)
	missing := storedItem(strings.Repeat("0", 32))
	controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem,
		fmt.Sprintf(`{"items":[%s,%s],"available_value_bytes":2048}`, rawItem, missing)), http.StatusForbidden)
	// With allow_missing=true, raw succeeds and the missing stored item returns stored_missing.
	mixed := redeemItems(t, m, p, rawItem+","+missing, true, 66000, http.StatusOK)
	if len(mixed) != 2 || mixed[0].Value == nil || *mixed[0].Value != rawTestValue ||
		mixed[1].Value != nil || mixed[1].Error == nil || mixed[1].Error.Code != errcode.GrantMissing {
		t.Fatalf("mixed allow_missing = %+v", mixed)
	}
}

func TestTokenizeRetainedAllocationExactSize(t *testing.T) {
	m, c := reloadTestCore(t, storedConfig())
	p, _ := enrollTestPeer(t, m)

	escapedVal := strings.Repeat("\x01", secretpolicy.MaxStoredValueBytes)
	encEscaped, _ := json.Marshal(map[string]string{"name": "example", "value": escapedVal})
	if len(encEscaped) < 5*len(escapedVal) {
		t.Fatalf("expected multi-x JSON expansion for escaped value, got %d bytes", len(encEscaped))
	}
	idEsc, _ := storeSecret(t, m, p, escapedVal, "")
	idPlain, _ := storeSecret(t, m, p, strings.Repeat("a", secretpolicy.MaxStoredValueBytes), "")

	c.mu.Lock()
	escSlice, plainSlice, charged := c.stored[idEsc].value, c.stored[idPlain].value, c.storedBytes
	c.mu.Unlock()
	for name, sl := range map[string][]byte{"escaped": escSlice, "plain": plainSlice} {
		if len(sl) != secretpolicy.MaxStoredValueBytes || cap(sl) != secretpolicy.MaxStoredValueBytes {
			t.Fatalf("%s slice len=%d cap=%d, want exact %d", name, len(sl), cap(sl), secretpolicy.MaxStoredValueBytes)
		}
	}
	if charged != 2*secretpolicy.MaxStoredValueBytes {
		t.Fatalf("storedBytes = %d, want %d", charged, 2*secretpolicy.MaxStoredValueBytes)
	}
}

func TestTokenizeGlobalByteBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, c := reloadTestCore(t, enrolled.Config(t, storedConfig(), time.Now()))
		c.mu.Lock()
		c.maxStoredBytes = 100
		c.mu.Unlock()

		pA, ownerA := enrollTestPeer(t, m)
		pB, _ := enrollTestPeer(t, m)

		approveRules(t, m, ownerA, ownStored)
		approveRules(t, m, admitTestPeer(t, m, pB), ownStored)
		id1, _ := storeSecret(t, m, pA, strings.Repeat("a", 60), "")
		id2, _ := storeSecret(t, m, pA, strings.Repeat("b", 40), "")

		// Budget full: another identity is refused without evicting A's values.
		if prob := controlProblem(t, control(m, t.Context(), pB, http.MethodPost, routeTokenize, `{"name":"example","value":"x"}`), http.StatusTooManyRequests); prob.Code != errcode.TokenizeCapacity {
			t.Fatalf("global budget problem = %+v", prob)
		}
		if redeemStored(t, m, pA, id1) != strings.Repeat("a", 60) {
			t.Fatal("global budget rejection evicted a stored secret")
		}

		// Deleting A's 40-byte secret frees capacity for B.
		if del := deleteStored(m, t.Context(), pA, id2); del.Code != http.StatusNoContent {
			t.Fatalf("delete status = %d", del.Code)
		}
		storeSecret(t, m, pB, strings.Repeat("c", 40), "")

		// Revoking A keeps A's secret, so the budget stays full; the owner
		// deleting it frees the 60 bytes.
		if err := m.RevokeIdentity(t.Context(), ownerA.ID(), concApprover, nil); err != nil {
			t.Fatal(err)
		}
		controlProblem(t, control(m, t.Context(), pB, http.MethodPost, routeTokenize, `{"name":"example","value":"x"}`), http.StatusTooManyRequests)
		if n, err := m.DeleteStoredSecrets(t.Context(), ownerA.ID(), "", concApprover, nil); err != nil || n != 1 {
			t.Fatalf("DeleteStoredSecrets = %d, %v", n, err)
		}
		storeSecret(t, m, pB, strings.Repeat("d", 60), "")

		if del := control(m, t.Context(), pB, http.MethodDelete, routeTokenize, ""); del.Code != http.StatusNoContent {
			t.Fatalf("delete all status = %d", del.Code)
		}
		c.mu.Lock()
		remaining, clients, creators := c.storedBytes, len(c.storedBytesByClient), len(c.storedByCreator)
		c.mu.Unlock()
		if remaining != 0 || clients != 0 || creators != 0 {
			t.Fatalf("after full cleanup: bytes=%d clients=%d creators=%d", remaining, clients, creators)
		}
	})
}

func TestStorageOperationsNeedIndependentRules(t *testing.T) {
	cfg := storedConfig()
	testPolicy(cfg, `approval() :- request(_).`)
	m := newConcManager(t, cfg)
	p, id := enrollTestPeer(t, m)
	tokenizePost(t, m, p, `{"name":"example","value":"blocked"}`, http.StatusForbidden)
	controlProblem(t, control(m, t.Context(), p, http.MethodGet, routeTokenize, ""), http.StatusForbidden)
	approveRules(t, m, id, `allow() :- request("secret.store").`)
	ref, _ := storeSecret(t, m, p, storedCanary, "")
	controlProblem(t, control(m, t.Context(), p, http.MethodGet, routeTokenize, ""), http.StatusForbidden)
	approveRules(t, m, id, `allow() :- request("secret.list").`)
	if got := listStored(t, m, p); len(got) != 1 || got[0].Ref != "bxref:stored/"+ref {
		t.Fatalf("metadata: %+v", got)
	}
	redeemStoredProblem(t, m, p, ref, http.StatusForbidden)
	controlProblem(t, deleteStored(m, t.Context(), p, ref), http.StatusForbidden)
}

func TestStoredRequestApproveRedeemRevoke(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs lockedBuffer
		log := auditlog.New(&logs, 200)
		cfg := storedConfig()
		cfg.Lifetimes.Idle = new(config.Lifetime(10 * time.Minute))
		m, err := newTestManager(t, cfg, log)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		pA, ownerA := enrollTestPeer(t, m)
		pB, ownerB := enrollTestPeer(t, m)
		id, _ := storeSecret(t, m, pA, storedCanary, "ShareDescription for the db")
		candidate := propose(t, m, ownerB, fmt.Sprintf(`allow() :- request("secret.redeem","bxref:stored/%s").`, id))
		redeemStoredProblem(t, m, pB, id, http.StatusForbidden)
		view, err := m.ApprovePageView(t.Context(), candidate.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		approved := approveRequest(t, m, candidate.RequestID)
		if redeemStored(t, m, pB, id) != storedCanary {
			t.Fatal("wrong value")
		}
		if len(storedGrantTerms(t, m, pB)) != 1 {
			t.Fatal("a read should not grant delete")
		}
		time.Sleep(8 * time.Minute)
		redeemStored(t, m, pB, id)
		time.Sleep(3 * time.Minute)
		redeemStored(t, m, pB, id)
		if err := m.RevokeIntent(t.Context(), view.SessionID, approved.IntentID, concApprover, nil); err != nil {
			t.Fatal(err)
		}
		redeemStoredProblem(t, m, pB, id, http.StatusForbidden)
		approveStored(t, m, pB, "redeem", id)
		redeemStored(t, m, pB, id)
		approveStored(t, m, pA, "delete", id)
		if rec := deleteStored(m, t.Context(), pA, id); rec.Code != http.StatusNoContent {
			t.Fatalf("delete: %d", rec.Code)
		}
		redeemStoredProblem(t, m, pB, id, http.StatusForbidden)
		if len(storedGrantTerms(t, m, pB)) != 0 {
			t.Fatal("grant survived deletion")
		}
		synctest.Wait()
		var redeemed, deleted bool
		for _, e := range log.Tail() {
			attrs := map[string]string{}
			for _, a := range e.Attrs {
				attrs[a.Key] = a.Value
			}
			raw, _ := json.Marshal(e)
			if bytes.Contains(raw, []byte("ShareDescription")) || bytes.Contains(raw, []byte("StoredSecretCanary")) {
				t.Fatal("stored content in audit log")
			}
			if attrs["ref"] == id && attrs["owner"] == ownerA.ID() && strings.HasPrefix(attrs["grant"], "gr_") {
				if e.Message == "stored_secret_redeemed" && attrs["principal_id"] == ownerB.ID() {
					redeemed = true
				}
				if e.Message == "stored_secret_deleted" && attrs["principal_id"] == ownerA.ID() {
					deleted = true
				}
			}
		}
		if !redeemed || !deleted {
			t.Fatalf("audit missing use or deletion: %t %t", redeemed, deleted)
		}
	})
}

// Revoking an agent or Revoke All ends grants, including grants on stored
// secrets, but keeps the secrets; the creator needs a human's approval to
// use them again. A secret also outlives its creator's enrollment.
func TestStoredSecretsSurviveRevokeAndEnrollmentEnd(t *testing.T) {
	for _, mode := range []string{"revoke identity", "revoke all", "release all", "leaf expiry"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, c := reloadTestCore(t, enrolled.Config(t, storedConfig(), time.Now()))
				pA, ownerA := enrollTestPeer(t, m)
				id, _ := storeSecret(t, m, pA, "survivor", "")
				// Another agent holds an approved grant on it.
				pB, _ := enrollTestPeer(t, m)
				approveStored(t, m, pB, "redeem", id)

				switch mode {
				case "revoke identity":
					if err := m.RevokeIdentity(t.Context(), ownerA.ID(), concApprover, nil); err != nil {
						t.Fatal(err)
					}
				case "revoke all":
					if _, err := m.RevokeAll(t.Context(), concApprover, nil); err != nil {
						t.Fatal(err)
					}
				case "release all":
					controlResult[releaseResult](t, control(m, t.Context(), pA, http.MethodPost, routeRelease, `{"all":true}`), http.StatusOK)
				case "leaf expiry":
					time.Sleep(time.Until(ownerA.principal().NotAfter()) + time.Second)
					synctest.Wait()
				}

				views, err := m.StoredSecrets(t.Context())
				if err != nil || len(views) != 1 || views[0].Ref != "bxref:stored/"+id {
					t.Fatalf("StoredSecrets after %s = %+v, %v", mode, views, err)
				}
				c.mu.Lock()
				value := string(c.stored[id].value)
				c.mu.Unlock()
				if value != "survivor" {
					t.Fatalf("value after %s = %q", mode, value)
				}
				if mode == "leaf expiry" {
					// Every certificate of that time has expired; an agent
					// enrolled now can still be granted the secret.
					pC, _ := enrollTestPeer(t, m)
					approveStored(t, m, pC, "redeem", id)
					if redeemStored(t, m, pC, id) != "survivor" {
						t.Fatal("a secret that outlived its creator's enrollment did not redeem")
					}
					return
				}
				requireStoredNeed(t, redeemStoredProblem(t, m, pA, id, http.StatusForbidden), secretpolicy.PermTokenRedeem, id)
				requireStoredNeed(t, controlProblem(t, deleteStored(m, t.Context(), pA, id), http.StatusForbidden), secretpolicy.PermTokenDelete, id)
				if sub := propose(t, m, admitTestPeer(t, m, pA), fmt.Sprintf(`allow() :- request("secret.delete","bxref:stored/%s").`, id)); sub.Status != RequestPending {
					t.Fatalf("creator re-request after %s = %+v, want pending", mode, sub)
				}
				if mode == "revoke all" {
					requireStoredNeed(t, redeemStoredProblem(t, m, pB, id, http.StatusForbidden), secretpolicy.PermTokenRedeem, id)
				} else {
					redeemStored(t, m, pB, id)
				}
			})
		})
	}
}

func TestStoredSecretsRestoredWithoutAutomaticGrants(t *testing.T) {
	for _, mode := range []string{"lock", "restart", "expired", "revoked"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := storedConfig()
				cfg.Lifetimes.Idle = new(config.Lifetime(10 * time.Minute))
				m, c := reloadTestCore(t, cfg)
				creator, owner := enrollTestPeer(t, m)
				reader, _ := enrollTestPeer(t, m)
				id, ref := storeSecret(t, m, creator, storedCanary, "fixture description")
				approveStored(t, m, reader, "redeem", id)
				c.mu.Lock()
				raw, db := c.stored[id].value, c.db
				c.mu.Unlock()

				if mode == "revoked" {
					if _, err := m.RevokeAll(t.Context(), concApprover, nil); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "lock" {
					m.enrollment.Lock()
					redeemStoredProblem(t, m, creator, id, http.StatusServiceUnavailable)
				}
				if err := m.Close(); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(raw, make([]byte, len(raw))) || db.Do(func(*database.Tx) error { return nil }) == nil || c.storedBytes != 0 || len(c.stored) != 0 {
					t.Fatal("retained decrypted values or working key")
				}
				if mode == "expired" {
					time.Sleep(11 * time.Minute)
				}
				restarted, err := NewUnlocked(cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer restarted.Close()
				view := listStored(t, restarted, creator)
				if len(view) != 1 || view[0].Ref != ref.Ref || view[0].Description != "fixture description" || view[0].StoredBy != owner.principal().Name() {
					t.Fatal("lost the stored reference or its metadata")
				}
				rc := restarted.core
				rc.mu.Lock()
				usage, total, client := rc.storedByCreator[owner.ID()], rc.storedBytes, rc.storedBytesByClient[enrolled.Client]
				rc.mu.Unlock()
				if usage != (storedUsage{1, len(storedCanary)}) || total != usage.bytes || client != total {
					t.Fatal("did not rebuild the per-identity, client and total budgets")
				}
				requireStoredNeed(t, redeemStoredProblem(t, restarted, creator, id, http.StatusForbidden), secretpolicy.PermTokenRedeem, id)
				requireStoredNeed(t, controlProblem(t, deleteStored(restarted, t.Context(), creator, id), http.StatusForbidden), secretpolicy.PermTokenDelete, id)
				if mode == "revoked" || mode == "expired" {
					redeemStoredProblem(t, restarted, reader, id, http.StatusForbidden)
					return
				}
				if len(storedGrantTerms(t, restarted, reader)) != 0 || redeemStored(t, restarted, reader, id) != storedCanary || len(storedGrantTerms(t, restarted, reader)) != 1 {
					t.Fatal("did not restore exactly the live human approval")
				}
			})
		})
	}
}

func TestStoredGrantsOnReload(t *testing.T) {
	m, c := reloadTestCore(t, enrolled.Config(t, storedConfig(), time.Now()))
	pA, _ := enrollTestPeer(t, m)
	pB, _ := enrollTestPeer(t, m)
	id, _ := storeSecret(t, m, pA, "reload-survivor", "")
	approveStored(t, m, pB, "redeem", id)
	redeemStored(t, m, pB, id)
	next := *m.Config()
	next.Clients = maps.Clone(next.Clients)
	testPolicy(&next, storageRules+"\n"+ownStored)
	if err := m.applyConfig(c, &next, nil); err != nil {
		t.Fatal(err)
	}
	redeemStored(t, m, pA, id)
	redeemStoredProblem(t, m, pB, id, http.StatusForbidden)
}

// GET /gw/v1/tokenize lists what the caller stored or holds a grant on,
// with every live grant and when it ends, never values; other agents'
// grant IDs are left out.
func TestTokenizeList(t *testing.T) {
	m := newConcManager(t, storedConfig())
	pA, ownerA := enrollTestPeer(t, m)
	pB, ownerB := enrollTestPeer(t, m)
	pC, _ := enrollTestPeer(t, m)
	idA, _ := storeSecret(t, m, pA, "list-a", "Shared one")
	idOther, _ := storeSecret(t, m, pC, "list-c", "not shared")
	approveStored(t, m, pA, "redeem", idA)
	redeemStored(t, m, pA, idA)
	aGrant := storedGrantTerms(t, m, pA)["token:redeem bxref:stored/"+idA].GrantID
	approveStored(t, m, pB, "redeem", idA)
	redeemStored(t, m, pB, idA)

	listA := listStored(t, m, pA)
	if len(listA) != 1 || listA[0].Ref != "bxref:stored/"+idA || listA[0].StoredBy != ownerA.principal().Name() ||
		listA[0].Description != "Shared one" || listA[0].Size != len("list-a") || listA[0].LastUsedAt.IsZero() || len(listA[0].Grants) != 2 {
		t.Fatalf("A's list = %+v", listA)
	}
	for _, g := range listA[0].Grants {
		mine := g.Agent == ownerA.principal().Name()
		if mine != g.Creator || mine != (g.GrantID != "") || g.ExpiresAt.IsZero() || !g.Refresh ||
			(!mine && (g.Agent != ownerB.principal().Name() || g.Permission != secretpolicy.PermTokenRedeem)) {
			t.Fatalf("A's view of grant %+v", g)
		}
		if mine && g.GrantID != aGrant {
			t.Fatal("wrong grant id")
		}
	}
	listB := listStored(t, m, pB)
	if len(listB) != 1 || listB[0].Ref != "bxref:stored/"+idA || len(listB[0].Grants) != 2 {
		t.Fatalf("B's list = %+v", listB)
	}
	raw := control(m, t.Context(), pB, http.MethodGet, routeTokenize, "").Body.String()
	for _, forbidden := range []string{"list-a", "list-c", idOther, aGrant} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("B's list holds %q: %s", forbidden, raw)
		}
	}
	if controlProblem(t, control(m, t.Context(), pA, http.MethodGet, routeTokenize+"?all=1", ""), http.StatusBadRequest).Code != errcode.InvalidQuery {
		t.Fatal("list accepted a query")
	}
}

// The owner UI lists every stored secret with its grants and deletes one
// or all of an agent's secrets with gateway:revoke; values never leave.
func TestStoredSecretsOwnerView(t *testing.T) {
	// Owner actions are logged asynchronously: the writer must be safe to
	// read while the drainer writes.
	logs := &lockedBuffer{}
	log := auditlog.New(logs, 100)
	m, err := newTestManager(t, enrolled.Config(t, storedConfig(), time.Now()), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	pA, ownerA := enrollTestPeer(t, m)
	pB, ownerB := enrollTestPeer(t, m)
	idA1, _ := storeSecret(t, m, pA, "OwnerViewValue-a1", "first")
	idA2, _ := storeSecret(t, m, pA, "OwnerViewValue-a2", "")
	idB, _ := storeSecret(t, m, pB, "OwnerViewValue-b", "")
	approveStored(t, m, pB, "redeem", idA1)
	redeemStored(t, m, pB, idA1)

	views, err := m.StoredSecrets(t.Context())
	if err != nil || len(views) != 3 {
		t.Fatalf("StoredSecrets = %+v, %v", views, err)
	}
	raw, _ := json.Marshal(views)
	if bytes.Contains(raw, []byte("OwnerViewValue")) {
		t.Fatal("the owner view holds a value")
	}
	first := views[slices.IndexFunc(views, func(v StoredSecretView) bool { return v.Ref == "bxref:stored/"+idA1 })]
	if first.CreatorID != ownerA.ID() || first.Description != "first" || len(first.Grants) != 1 ||
		!slices.ContainsFunc(first.Grants, func(g StoredGrantView) bool { return g.PrincipalID == ownerB.ID() && !g.Creator }) {
		t.Fatalf("owner view of the shared secret = %+v", first)
	}

	if _, err := m.DeleteStoredSecrets(t.Context(), ownerA.ID(), idA1, "mallory", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("delete without gateway:revoke: %v", err)
	}
	if n, err := m.DeleteStoredSecrets(t.Context(), ownerA.ID(), idA1, concApprover, nil); err != nil || n != 1 {
		t.Fatalf("delete one = %d, %v", n, err)
	}
	if terms := storedGrantTerms(t, m, pB); len(terms) != 0 {
		t.Fatalf("B's grants after the owner deleted A's secret = %+v", terms)
	}
	if n, err := m.DeleteStoredSecrets(t.Context(), ownerA.ID(), "", concApprover, nil); err != nil || n != 1 {
		t.Fatalf("delete all of A = %d, %v", n, err)
	}
	if n, err := m.DeleteStoredSecrets(t.Context(), ownerA.ID(), idA2, concApprover, nil); err != nil || n != 0 {
		t.Fatalf("deleting a deleted secret = %d, %v", n, err)
	}
	views, _ = m.StoredSecrets(t.Context())
	if len(views) != 1 || views[0].Ref != "bxref:stored/"+idB {
		t.Fatalf("after deletes = %+v", views)
	}
	// Owner actions are logged asynchronously.
	var byOwner int
	for deadline := time.Now().Add(5 * time.Second); byOwner != 2 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		byOwner = 0
		for _, e := range log.Tail() {
			if e.Message == "stored_secret_deleted_by_owner" {
				byOwner++
			}
		}
	}
	if byOwner != 2 || strings.Contains(logs.String(), "OwnerViewValue") || strings.Contains(logs.String(), `"first"`) {
		t.Fatalf("audit: %d owner deletes\n%s", byOwner, logs.String())
	}
}

func TestTokenizeCapPerIdentity(t *testing.T) {
	m := newConcManager(t, storedConfig())
	p, _ := enrollTestPeer(t, m)
	ids := make([]string, 0, maxStoredPerIdentity)
	for i := range maxStoredPerIdentity {
		id, _ := storeSecret(t, m, p, fmt.Sprintf("val-%d", i), "")
		ids = append(ids, id)
	}
	if prob := controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeTokenize, `{"name":"example","value":"overflow"}`), http.StatusTooManyRequests); prob.Code != errcode.TokenizeLimit {
		t.Fatalf("65th tokenize problem = %+v", prob)
	}
	approveStored(t, m, p, "delete", ids[0])
	if res := deleteStored(m, t.Context(), p, ids[0]); res.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d", res.Code)
	}
	storeSecret(t, m, p, "val-new", "")
}

type blockingBodyReader struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	r       *strings.Reader
}

func (b *blockingBodyReader) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return b.r.Read(p)
}

// A tokenize admitted before the owner revokes the identity is fenced: it
// stores nothing and gives no grant.
func TestTokenizeFencedByRevoke(t *testing.T) {
	m, c := reloadTestCore(t, enrolled.Config(t, storedConfig(), time.Now()))
	p, owner := enrollTestPeer(t, m)
	body := &blockingBodyReader{entered: make(chan struct{}), release: make(chan struct{}), r: strings.NewReader(`{"name":"example","value":"must-not-install"}`)}
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		req := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeTokenize, body)
		req.TLS = p.TLS
		m.AgentHandler().ServeHTTP(rec, req)
	}()
	<-body.entered
	storeSecret(t, m, p, "before-revoke", "")
	if err := m.RevokeIdentity(t.Context(), owner.ID(), concApprover, nil); err != nil {
		t.Fatal(err)
	}
	close(body.release)
	<-done
	if rec.Code != http.StatusConflict {
		t.Fatalf("pre-admitted tokenize = %d %s, want 409", rec.Code, rec.Body)
	}
	c.mu.Lock()
	n := len(c.stored)
	c.mu.Unlock()
	if n != 1 || len(storedGrantTerms(t, m, p)) != 0 {
		t.Fatalf("fenced tokenize installed something: %d secrets", n)
	}
}

func TestTokenizeGWVersionCheck(t *testing.T) {
	m, c := reloadTestCore(t, enrolled.Config(t, storedConfig(), time.Now()))
	p, _ := enrollTestPeer(t, m)
	h := m.AgentHandler()

	send := func(method, path, body string, authed bool, ua string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, enrolled.Origin+path, strings.NewReader(body))
		if authed {
			req.TLS = p.TLS
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	want426 := func(rec *httptest.ResponseRecorder, label string) {
		t.Helper()
		want := "Upgrade bx to " + gwcompat.Minimum + " or later.\n"
		if rec.Code != http.StatusUpgradeRequired || rec.Body.String() != want || rec.Header().Get(gwcompat.MinimumHeader) != gwcompat.Minimum {
			t.Fatalf("%s: got HTTP %d hdr=%v body=%q, want 426 %q", label, rec.Code, rec.Header(), rec.Body.String(), want)
		}
	}
	wantDenial := func(rec *httptest.ResponseRecorder, wantStatus int, label string) {
		t.Helper()
		if rec.Code != wantStatus || rec.Header().Get(gwcompat.MinimumHeader) != "" {
			t.Fatalf("%s: got HTTP %d hdr=%v body=%q, want %d without %s", label, rec.Code, rec.Header(), rec.Body.String(), wantStatus, gwcompat.MinimumHeader)
		}
	}

	// Unauthenticated and invalid requests keep their normal denials.
	wantDenial(send(http.MethodPost, routeTokenize, `{"name":"example","value":"x"}`, false, "gw/v0.1.0"), http.StatusUnauthorized, "unauth POST")
	wantDenial(send(http.MethodDelete, routeTokenize, "", false, "gw/v0.1.0"), http.StatusUnauthorized, "unauth DELETE all")
	wantDenial(send(http.MethodPost, routeTokenize, `{"name":"example","value":""}`, true, "gw/v0.1.0"), http.StatusBadRequest, "invalid POST")
	wantDenial(send(http.MethodDelete, routeTokenize+"/not-an-id", "", true, "gw/v0.1.0"), http.StatusBadRequest, "malformed DELETE ref")

	// Outdated authenticated POST /gw/v1/tokenize returns 426 and stores nothing.
	want426(send(http.MethodPost, routeTokenize, `{"name":"example","value":"must-not-store"}`, true, "gw/v0.1.0"), "outdated POST")
	c.mu.Lock()
	storedBytes := c.storedBytes
	c.mu.Unlock()
	if storedBytes != 0 {
		t.Fatalf("outdated POST stored %d bytes, want 0", storedBytes)
	}

	id, _ := storeSecret(t, m, p, "still-here", "")
	approveRules(t, m, admitTestPeer(t, m, p), ownStored)
	want426(send(http.MethodDelete, routeTokenize+"/"+id, "", true, "gw/v0.1.0"), "outdated DELETE ref")
	want426(send(http.MethodDelete, routeTokenize, "", true, "gw/v0.1.0"), "outdated DELETE all")
	want426(send(http.MethodGet, routeTokenize, "", true, "gw/v0.1.0"), "outdated list")
	want426(send(http.MethodPost, routeRawRedeem, fmt.Sprintf(`{"items":[%s],"available_value_bytes":65536}`, storedItem(id)), true, "gw/v0.1.0"), "outdated redeem")
	if redeemStored(t, m, p, id) != "still-here" {
		t.Fatal("secret damaged by rejected outdated client")
	}
}

func TestTokenizePerClientShareAndPerIdentityByteCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := enrolled.Config(t, storedConfig(), time.Now())
		tokB := "gwc_tokenize_client_b_000000000000000000000000A"
		cfg.Clients["client-b"] = config.ClientConfig{TokenHash: config.HashClientToken(tokB), Policy: storageRules + "\n" + ownStored}
		cfg.AgentIdentity.EnrollRateLimit = 100
		m, err := NewUnlocked(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		c := m.core
		// 4 MiB global across 2 clients -> 2 MiB fair share per client, 1 MiB max per identity.
		c.mu.Lock()
		c.maxStoredBytes = 4 << 20
		c.mu.Unlock()

		enrollFor := func(tok, slug string) (*http.Request, Identity) {
			t.Helper()
			time.Sleep(time.Second)
			req, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, tok)
			id, err := m.Admit(req)
			if err != nil {
				t.Fatalf("Admit(%s): %v", slug, err)
			}
			return req, id
		}
		maxValue := strings.Repeat("s", secretpolicy.MaxStoredValueBytes)
		perIdentity := maxStoredBytesPerIdentity / secretpolicy.MaxStoredValueBytes

		pA1, idA1 := enrollFor(enrolled.Token, "a1")
		for range perIdentity {
			storeSecret(t, m, pA1, maxValue, "")
		}
		if prob := controlProblem(t, control(m, t.Context(), pA1, http.MethodPost, routeTokenize, `{"name":"example","value":"x"}`), http.StatusTooManyRequests); prob.Code != errcode.TokenizeCapacity {
			t.Fatalf("per-identity byte cap problem = %+v", prob)
		}
		pA2, idA2 := enrollFor(enrolled.Token, "a2")
		for range perIdentity {
			storeSecret(t, m, pA2, maxValue, "")
		}
		pA3, _ := enrollFor(enrolled.Token, "a3")
		if prob := controlProblem(t, control(m, t.Context(), pA3, http.MethodPost, routeTokenize, `{"name":"example","value":"x"}`), http.StatusTooManyRequests); prob.Code != errcode.TokenizeCapacity {
			t.Fatalf("per-client share problem = %+v", prob)
		}

		// client-b still has its full share.
		pB1, _ := enrollFor(tokB, "b1")
		var lastB string
		for range perIdentity {
			lastB, _ = storeSecret(t, m, pB1, maxValue, "")
		}
		if len(redeemStored(t, m, pB1, lastB)) != secretpolicy.MaxStoredValueBytes {
			t.Fatal("client-b redeem failed under client-a exhaustion")
		}

		// Revoking A1 and A2 keeps their secrets; deleting them on the
		// owner page frees client-a's share.
		for _, id := range []Identity{idA1, idA2} {
			if err := m.RevokeIdentity(t.Context(), id.ID(), concApprover, nil); err != nil {
				t.Fatal(err)
			}
		}
		controlProblem(t, control(m, t.Context(), pA3, http.MethodPost, routeTokenize, `{"name":"example","value":"x"}`), http.StatusTooManyRequests)
		for _, id := range []Identity{idA1, idA2} {
			if _, err := m.DeleteStoredSecrets(t.Context(), id.ID(), "", concApprover, nil); err != nil {
				t.Fatal(err)
			}
		}
		c.mu.Lock()
		aBytes := c.storedBytesByClient[enrolled.Client]
		c.mu.Unlock()
		if aBytes != 0 {
			t.Fatalf("client-a tracked bytes after delete = %d, want 0", aBytes)
		}
		storeSecret(t, m, pA3, "recovered", "")
	})
}

// bx tokenize --list never shows the grants of a session past its
// deadline as live, even before that session's expiry timer has run.
func TestTokenizeListSkipsEndedSessions(t *testing.T) {
	m, c := reloadTestCore(t, enrolled.Config(t, storedConfig(), time.Now()))
	pA, ownerA := enrollTestPeer(t, m)
	pB, ownerB := enrollTestPeer(t, m)
	id, _ := storeSecret(t, m, pA, "list-liveness", "")
	approveStored(t, m, pA, "redeem", id)
	redeemStored(t, m, pA, id)
	approveStored(t, m, pB, "redeem", id)
	redeemStored(t, m, pB, id)

	// A's session has reached its deadline; its timer has not fired yet.
	c.mu.Lock()
	c.active[ownerA.ID()].deadline = c.now().UTC().Add(-time.Second)
	c.mu.Unlock()

	list := listStored(t, m, pB)
	if len(list) != 1 {
		t.Fatalf("B's list = %+v", list)
	}
	for _, g := range list[0].Grants {
		if g.Agent != ownerB.principal().Name() {
			t.Fatalf("B's list shows a grant of an ended session: %+v", g)
		}
	}
	if len(list[0].Grants) != 1 {
		t.Fatalf("B's list = %+v, want only B's grant", list[0].Grants)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestStoredToggleIsOwnerOnlyAndSurvivesRestart(t *testing.T) {
	cfg := storedConfig()
	m, _ := reloadTestCore(t, cfg)
	peer, owner := enrollTestPeer(t, m)
	other, _ := enrollTestPeer(t, m)
	id, saved := storeSecret(t, m, peer, storedCanary, "private switch test")
	_, keep := storeSecret(t, m, peer, "another", "neighbor")
	approveRules(t, m, owner, ownStored)
	approveStored(t, m, other, "redeem", id)
	for _, p := range []*http.Request{peer, other} {
		if got := redeemStored(t, m, p, id); got != storedCanary {
			t.Fatal("could not read shared secret")
		}
	}
	toggle := func(enabled bool) {
		t.Helper()
		if err := m.SetStoredEnabled(t.Context(), owner.ID(), id, enabled, concApprover, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.SetStoredEnabled(t.Context(), "wrong", id, false, concApprover, nil); !errors.Is(err, ErrStoredSecretGone) {
		t.Fatalf("wrong creator: %v", err)
	}
	toggle(false)
	toggle(false)
	hidden := func() {
		t.Helper()
		if err := m.SetStoredEnabled(t.Context(), owner.ID(), id, true, owner.principal().Name(), nil); !errors.Is(err, ErrNotAuthorized) {
			t.Fatalf("creator enabled its secret: %v", err)
		}
		if got := listStored(t, m, peer); len(got) != 1 || got[0].Ref != keep.Ref {
			t.Fatal("disabled entry did not vanish, or affected another row")
		}
		if got := listStored(t, m, other); len(got) != 0 {
			t.Fatal("shared entry did not vanish")
		}
		for _, p := range []*http.Request{peer, other} {
			prob := redeemStoredProblem(t, m, p, id, http.StatusForbidden)
			if prob.Code != errcode.GrantMissing {
				t.Fatalf("disabled reference disclosed its state: %s", prob.Code)
			}
			if got := deleteStored(m, t.Context(), p, id); got.Code != http.StatusForbidden {
				t.Fatalf("delete disabled: %d", got.Code)
			}
		}
		views, err := m.StoredSecrets(t.Context())
		if err != nil || len(views) != 2 {
			t.Fatalf("owner list lost a row: %v", err)
		}
		for _, v := range views {
			if v.Ref == saved.Ref && (!v.Disabled || v.LastUsedAt.IsZero() || len(v.Grants) > 0) {
				t.Fatal("disabled entry lost activity or retained grants")
			}
		}
	}
	hidden()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m = reopenStore(t, cfg)
	hidden()
	if got := control(m, t.Context(), peer, http.MethodDelete, routeTokenize, ""); got.Code != http.StatusNoContent {
		t.Fatalf("delete visible entries: %d", got.Code)
	}
	if len(listStored(t, m, peer)) != 0 {
		t.Fatal("hidden entry returned after agent bulk deletion")
	}
	toggle(true)
	toggle(true)
	if got := listStored(t, m, peer); len(got) != 1 || got[0].Ref != saved.Ref || len(got[0].Grants) > 0 {
		t.Fatal("reference changed or old grants were revived")
	}
	if redeemStored(t, m, peer, id) != storedCanary {
		t.Fatal("reenabled secret has a different value")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m = reopenStore(t, cfg)
	if redeemStored(t, m, other, id) != storedCanary {
		t.Fatal("re-enabled secret unavailable under existing policy after restart")
	}
}
