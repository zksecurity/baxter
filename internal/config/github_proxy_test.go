package config

import (
	"testing"

	"github.com/zksecurity/baxter/internal/github/githubpolicy"
	"github.com/zksecurity/baxter/internal/grants"
)

func TestGitHubTokenRequiresAnExplicitRule(t *testing.T) {
	if _, err := ParseCredentialRule("github:token"); err == nil {
		t.Fatal("legacy GitHub rule accepted")
	}
	if _, err := grants.ParsePair("github:token", "", nil); err == nil {
		t.Fatal("legacy GitHub permission accepted")
	}
	token, err := grants.ParsePair(githubpolicy.PermAPI, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := grants.ParsePair(githubpolicy.PermAPI, "*", nil); err == nil {
		t.Fatal("token accepted a target")
	}
	rule, err := ParseCredentialRule(githubpolicy.PermAPI)
	if err != nil || !rule.MatchesPair(token) {
		t.Fatalf("explicit token rule did not match: %v", err)
	}
	if _, err := ParseCredentialRule("github:api *"); err == nil {
		t.Fatal("token rule accepted a target")
	}
	for _, spec := range []string{"github:* */*", "github:contents:read */*", "github:contents:write */*"} {
		rule, err := ParseCredentialRule(spec)
		if err != nil {
			t.Fatal(err)
		}
		if rule.MatchesPair(token) {
			t.Fatalf("%q implied blanket token access", spec)
		}
	}
	repo, err := grants.ParsePair(githubpolicy.PermContentsWrite, "acme/widgets", nil)
	if err != nil {
		t.Fatal(err)
	}
	if grants.Covers(repo, token) || grants.Covers(token, repo) {
		t.Fatal("token grant implied or was implied by a repository grant")
	}
}

func TestExplicitStandingGitHubToken(t *testing.T) {
	terms := ApprovalPair{Pair: mustPair(t, githubpolicy.PermAPI, ""), AgentName: "bot"}
	c := standingTestConfig(t, githubpolicy.PermAPI)
	standing, _ := c.StandingRules(terms.Client)
	if len(standing) != 1 || standing[0] != (RuleSummary{Permission: githubpolicy.PermAPI}) {
		t.Fatalf("standing catalog = %v", standing)
	}
	access, ok := c.StandingAccess(terms)
	if !ok || access.Pair != terms.Pair || !c.StandingStillAllowed(access, terms) {
		t.Fatalf("the advertised standing rule could not be used: %+v", access)
	}
	wildcard := standingTestConfig(t, "github:* */*")
	if _, ok := wildcard.StandingAccess(terms); ok {
		t.Fatal("repository wildcard granted blanket GitHub access")
	}
}
