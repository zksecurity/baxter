package main

import (
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/gwclient"
)

func TestCapabilitiesShowPolicyWithoutCredentials(t *testing.T) {
	for _, policy := range []string{"", `allow() :- request("sign.commit").`} {
		c := gwclient.CapabilitiesResponse{Name: "alice", Client: "cli", Policy: policy, Services: []string{"github"}, HasAutoRules: true}
		summary := summarizeCapabilities(c)
		if summary.Name != c.Name || summary.Policy != policy || !summary.Intents || summary.Client != "cli" {
			t.Fatalf("summary: %+v", summary)
		}
		var b strings.Builder
		printCapabilitySummary(&b, c)
		want := policy
		if want == "" {
			want = "policy: no access"
		}
		if !strings.Contains(b.String(), want) || !strings.Contains(b.String(), "intents: true") || strings.Contains(b.String(), "github") {
			t.Error(b.String())
		}
	}
}
