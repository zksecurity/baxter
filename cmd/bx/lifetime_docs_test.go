package main

import (
	"strings"
	"testing"

	"github.com/zksecurity/baxter/internal/docs"
)

func TestLifetimeDocsDescribePolicyExpiry(t *testing.T) {
	var help strings.Builder
	printRequestUsage(&help)
	if !strings.Contains(help.String(), "--policy") || !strings.Contains(help.String(), "--intent") {
		t.Error(help.String())
	}
	body, ok := docs.Topic("policy")
	if !ok || !strings.Contains(strings.ToLower(string(body)), "lifetime") {
		t.Error("policy help must explain policy lifetime")
	}
}
