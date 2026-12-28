package credservice

import (
	"context"
	"errors"
	"testing"
)

func TestApprovalRequiresTermsInCore(t *testing.T) {
	cfg := testConfig()
	cfg.Owner = "alice"
	cfg.AWS.RoleARN = "arn:aws:iam::123456789012:role/reader"
	mgr, _ := reloadTestCore(t, cfg)
	ctx := context.Background()

	const aws = `allow() :- request("aws","ec2","DescribeInstances","us-east-1").`
	for _, tc := range []struct{ name, policy string }{{"sign", signPolicy}, {"regional AWS", aws}, {"signing and AWS", signPolicy + "\n" + aws}} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := mgr.CreateIntent(ctx, newTestIdentity(t, mgr), CreateIntentInput{Policy: tc.policy})
			if err != nil || req.Status != RequestPending {
				t.Fatalf("RequestAccess: %+v, %v", req, err)
			}
			view, err := mgr.ApprovePageView(ctx, req.RequestID)
			if err != nil {
				t.Fatal(err)
			}
			nonceCtx := WithRequestNonce(ctx, view.RequestNonce)
			// Missing terms context must fail.
			if _, err := mgr.ApproveRequest(nonceCtx, req.RequestID, "alice", nil); !errors.Is(err, ErrApprovalTermsChanged) {
				t.Fatalf("ApproveRequest without terms = %v, want ErrApprovalTermsChanged", err)
			}
			// Empty terms string must fail.
			if _, err := mgr.ApproveRequest(WithApprovalTerms(nonceCtx, ""), req.RequestID, "alice", nil); !errors.Is(err, ErrApprovalTermsChanged) {
				t.Fatalf("ApproveRequest with empty terms = %v, want ErrApprovalTermsChanged", err)
			}
			// Matching reviewed terms must succeed.
			if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, view), req.RequestID, "alice", nil); err != nil {
				t.Fatalf("ApproveRequest with reviewed terms = %v", err)
			}
		})
	}
}
