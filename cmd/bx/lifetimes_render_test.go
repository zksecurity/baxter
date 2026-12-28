package main

import (
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/gwclient"
)

// A grant under a maximum lifetime shows its idle timeout, the maximum and,
// once approved, when it ends at the latest.
func TestGrantLineShowsMaximumLifetime(t *testing.T) {
	exp := time.Date(2026, 5, 1, 12, 30, 0, 0, time.UTC)
	deadline := exp.Add(30 * time.Minute)
	pending := gwclient.RequestPairResult{
		Permission: "aws:ec2:DescribeInstances", Target: "us-west-2",
		Lifetime: "default", AccessDuration: "30m", MaxLifetime: "1h", Refresh: true,
	}
	live := pending
	live.GrantID, live.ExpiresAt, live.Deadline = "gr_1", &exp, &deadline
	if got, want := formatLiveGrantLine(live),
		"gr_1 aws:ec2:DescribeInstances us-west-2 lifetime=default duration=30m refresh=true max_lifetime=1h expires_at=2026-05-01T12:30:00Z deadline=2026-05-01T13:00:00Z"; got != want {
		t.Fatalf("live line = %q, want %q", got, want)
	}
	// An explicit lifetime is not repeated as a duration; a deadline equal
	// to the expiry is not repeated either.
	live.Lifetime, live.AccessDuration, live.Deadline = "1h", "1h", &exp
	if got := formatLiveGrantLine(live); strings.Contains(got, "duration=") || strings.Contains(got, "deadline=") {
		t.Fatalf("live line repeats terms: %q", got)
	}
}
