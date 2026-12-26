package config

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/grants"
	"github.com/zksecurity/baxter/internal/tokenproxy/secretpolicy"
)

const storedTestID = "0123456789abcdef0123456789abcdef"

func storedTestConfig(t *testing.T, groups, access, extra string) string {
	t.Helper()
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))
	for _, r := range [][2]string{
		{"credential-groups:\n", "credential-groups:\n" + groups},
		{"access:\n", "access:\n" + access},
		{"lifetimes:\n  idle: 12h\n", "lifetimes:\n  idle: 12h\n" + extra},
	} {
		if !strings.Contains(base, r[0]) {
			t.Fatalf("sample config lacks %q", r[0])
		}
		base = strings.Replace(base, r[0], r[1], 1)
	}
	return base
}

// token:redeem and token:delete rules cover every stored secret, so a human
// or an intent has to approve each use: agents can guess the references.
func TestStoredSecretRules(t *testing.T) {
	cfg, err := ParseStrict([]byte(storedTestConfig(t,
		"  share: [\"token:redeem\", \"token:delete\"]\n", "  share: [\"user:alice\"]\n", "")))
	if err != nil {
		t.Fatal(err)
	}
	for _, perm := range []string{secretpolicy.PermTokenRedeem, secretpolicy.PermTokenDelete} {
		pair := secretpolicy.StoredPair(perm, storedTestID)
		terms := ApprovalPair{Pair: pair, AgentName: "bob"}
		if !cfg.CanApprove("alice", nil, terms) || cfg.CanApprove("mallory", nil, terms) {
			t.Fatalf("%s: alice must approve and mallory must not", perm)
		}
		if _, ok := cfg.StandingAccess(terms); ok || cfg.IsAutoApproved(terms) {
			t.Fatalf("%s is standing or approved without a human", perm)
		}
	}
	other, err := grants.ParsePair(secretpolicy.PermTokenRaw, "deploy", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CanApprovePair("alice", nil, other) {
		t.Fatal("a token:redeem rule covers token:raw")
	}

	const share = "  share: [\"token:redeem\"]\n"
	for _, tc := range []struct{ name, groups, access, extra string }{
		{"redeem", share, "  share: none\n", ""},
		{"delete", "  share: [\"token:delete\"]\n", "  share: none\n", ""},
		{"mixed group", "  share: [\"token:delete\", \"github:contents:read acme/*\"]\n", "  share: {approvers: none, lifetimes: {max: 1h}}\n", ""},
		{"one of two mappings", share, "  share:\n    - {clients: [claude], approvers: none}\n    - {approvers: [\"user:alice\"]}\n", ""},
		{"capability", "  share: [\"shared-key\"]\n", "  share: none\n",
			"capabilities:\n  shared-key: {description: x, pairs: [\"token:redeem=bxref:stored/brisk-otter/1\"]}\n"},
	} {
		_, err := ParseStrict([]byte(storedTestConfig(t, tc.groups, tc.access, tc.extra)))
		var acl *ACLError
		if !errors.As(err, &acl) || acl.Reason != ACLStoredWithoutApprover || acl.Group != "share" ||
			!strings.Contains(err.Error(), "token:redeem or token:delete") || !strings.Contains(err.Error(), "name approvers") {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	for _, rule := range []string{"token:redeem bxref:stored/" + storedTestID, "token:delete *"} {
		_, err := ParseCredentialRule(rule)
		var ce *CredentialRuleError
		if !errors.As(err, &ce) || ce.Reason != CredentialRuleUnexpectedTarget {
			t.Fatalf("ParseCredentialRule(%q) = %v, want unexpected_target", rule, err)
		}
	}
}

func TestStoredCreatorLifetime(t *testing.T) {
	day := 24 * time.Hour
	for _, tc := range []struct {
		name   string
		global string
		extra  string
		want   GrantLifetime
	}{
		{"defaults without a Baxter maximum", "", "", GrantLifetime{Idle: 30 * day}},
		{"max from Baxter-wide maximum", "  max: 60d\n", "", GrantLifetime{Idle: 30 * day, Max: 60 * day}},
		{"a shorter Baxter maximum makes it fixed", "  max: 7d\n", "", GrantLifetime{Max: 7 * day}},
		{"own idle", "  max: 7d\n", "tokenize:\n  lifetimes:\n    idle: 1d\n", GrantLifetime{Idle: day, Max: 7 * day}},
		{"own max overrides Baxter maximum", "  max: 7d\n", "tokenize:\n  lifetimes:\n    max: 90d\n", GrantLifetime{Idle: 30 * day, Max: 90 * day}},
		{"own idle and max", "", "tokenize:\n  lifetimes: {idle: 2h, max: 1d}\n", GrantLifetime{Idle: 2 * time.Hour, Max: day}},
	} {
		raw := storedTestConfig(t, "", "", tc.global+tc.extra)
		cfg, err := ParseStrict([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := cfg.StoredCreatorLifetime(); got != tc.want {
			t.Fatalf("%s: StoredCreatorLifetime = %+v, want %+v", tc.name, got, tc.want)
		}
	}

	_, err := ParseStrict([]byte(storedTestConfig(t, "", "", "tokenize:\n  lifetimes: {idle: 2d, max: 1d}\n")))
	var le *LifetimesError
	if !errors.As(err, &le) || le.Reason != LifetimesIdleExceedsMax || le.Path != "tokenize.lifetimes" {
		t.Fatalf("idle above max: err = %v", err)
	}
	for _, bad := range []string{"tokenize:\n  lifetimes: {derived-ttl: 1h}\n", "tokenize:\n  description: x\n"} {
		if _, err := ParseStrict([]byte(storedTestConfig(t, "", "", bad))); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}
