package credservice

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func TestConcurrentPolicyProposals(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	peer, id := enrollTestPeer(t, m)
	const n = maxSubmissionsPerIdentity
	var workers sync.WaitGroup
	success := make(chan *CreateIntentResult, n)
	for range n {
		workers.Go(func() {
			r, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Policy: readPolicy})
			if err != nil {
				t.Errorf("retry: %v", err)
				return
			}
			success <- r
		})
	}
	workers.Wait()
	close(success)
	var first *CreateIntentResult
	receipts := map[string]bool{}
	for r := range success {
		if first == nil {
			first = r
		}
		if r.Status != RequestPending || r.PendingID != first.PendingID || r.IntentID != first.IntentID || r.ApprovalURL != first.ApprovalURL || !r.ExpiresAt.Equal(first.ExpiresAt) || receipts[r.RequestID] {
			t.Fatalf("inconsistent receipt: %+v, first %+v", r, first)
		}
		receipts[r.RequestID] = true
	}
	if len(receipts) != n {
		t.Fatal("missing receipt")
	}
	v, err := m.ApprovePageView(t.Context(), first.PendingID)
	if err != nil || v.Intent == nil || v.Intent.Policy != readPolicy {
		t.Fatalf("proposal: %+v %v", v, err)
	}
	for _, change := range []CreateIntentInput{{Policy: signPolicy}, {Policy: readPolicy, Lifetime: "1h"}, {Policy: readPolicy, Refresh: new(false)}} {
		if _, err := m.CreateIntent(t.Context(), id, change); err == nil {
			t.Errorf("accepted changed submission: %+v", change)
		}
	}
	status := func(receipt string) requestView {
		return controlResult[requestView](t, control(m, t.Context(), peer, http.MethodGet, routeRequests+"/"+receipt, ""), http.StatusOK)
	}
	for receipt := range receipts {
		if v := status(receipt); v.Status != RequestPending || v.IntentID != first.IntentID {
			t.Fatalf("wrong pending status: %+v", v)
		}
	}
	approveRequest(t, m, first.PendingID)
	for receipt := range receipts {
		if v := status(receipt); v.Status != RequestApproved || v.IntentID != first.IntentID {
			t.Fatalf("wrong terminal status: %+v", v)
		}
	}
	if _, err := m.Authorize(t.Context(), id, timingPair(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Authorize(t.Context(), id, concPair(t, "sign:commit", "")); err == nil {
		t.Error("unreviewed signing policy became effective")
	}
}

func TestClearOnlyPendingPolicy(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	peer, id := enrollTestPeer(t, m)
	approveRules(t, m, id, readPolicy)
	pending := propose(t, m, id, signPolicy)
	view, err := m.ApprovePageView(t.Context(), pending.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	controlResult[clearPendingResult](t, control(m, t.Context(), peer, http.MethodDelete, routeRequests, ""), http.StatusOK)
	if _, err := m.ApproveRequest(viewApproveCtx(t.Context(), view), pending.RequestID, concApprover, nil); !errors.Is(err, ErrRequestNotPending) {
		t.Fatal(err)
	}
	if _, err := m.Authorize(t.Context(), id, timingPair(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Authorize(t.Context(), id, concPair(t, "sign:commit", "")); err == nil {
		t.Error("cleared proposal became effective")
	}
}

func TestReviewedPolicyLinksOnlyApprovedHelpers(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	id := newTestIdentity(t, m)
	proposal := propose(t, m, id, `gh_read_repo("example/test-repo").`)
	v, err := m.ApprovePageView(t.Context(), proposal.RequestID)
	if err != nil || !strings.Contains(v.Intent.Policy, `request("gh.read", Repo)`) {
		t.Fatal("review omitted the linked Datalog")
	}
	if _, err := m.Authorize(t.Context(), id, timingPair(t)); err == nil {
		t.Error("authority before approval")
	}
	approveRequest(t, m, proposal.RequestID)
	if _, err := m.Authorize(t.Context(), id, timingPair(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Authorize(t.Context(), id, concPair(t, "github:contents:read", "example/other")); err == nil {
		t.Fatal("helper gave unrelated repository")
	}
}
