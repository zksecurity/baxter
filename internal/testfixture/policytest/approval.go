// Package policytest drives the same owner review as the control API.
package policytest

import (
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/credservice"
)

// Review identifies the policy installed for the test enrollment.
// A grant for a particular operation exists only after the operation runs.
type Review struct {
	SessionID, IntentID string
	ExpiresAt           time.Time
}

func Approve(t testing.TB, m *credservice.Manager, identity credservice.Identity, program string) Review {
	t.Helper()
	return Submit(t, m, identity, credservice.CreateIntentInput{Policy: program})
}

func Submit(t testing.TB, m *credservice.Manager, identity credservice.Identity, in credservice.CreateIntentInput) Review {
	t.Helper()
	ctx := t.Context()
	req, err := m.CreateIntent(ctx, identity, in)
	if err != nil {
		t.Fatalf("submit policy: %v", err)
	}
	owner := m.Config().Owner
	view, err := m.ReviewRequest(ctx, req.PendingID, owner, nil)
	if err != nil {
		t.Fatalf("review policy: %v", err)
	}
	ctx = credservice.WithRequestNonce(credservice.WithApprovalTerms(ctx, view.Terms), view.RequestNonce)
	result, err := m.ApproveRequest(ctx, req.PendingID, owner, nil)
	if err != nil || result.Status != credservice.RequestApproved || result.IntentID == "" {
		t.Fatalf("approve policy: %+v %v", result, err)
	}
	return Review{SessionID: view.SessionID, IntentID: result.IntentID, ExpiresAt: result.ExpiresAt}
}
