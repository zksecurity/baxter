package config

import (
	"testing"
)

func TestHetznerAgentLabelKeysValidation(t *testing.T) {
	baseYAML := `instance: gw-test
database:
  encryption-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
owner: alice
listen:
  addr: 127.0.0.1:8443
  cert: /tmp/a.crt
  key: /tmp/a.key
status-page:
  addr: 127.0.0.1:8444
  cert: /tmp/s.crt
  key: /tmp/s.key
idp:
  issuer: https://idp.example.com
  client-id: test-ui
lifetimes:
  idle: 12h
github:
  token: ghp_test
  ssh-key: |
    -----BEGIN OPENSSH PRIVATE KEY-----
    test
    -----END OPENSSH PRIVATE KEY-----
  host-keys: ["ssh-ed25519 AAAA"]
  identity: { name: Owner, email: owner@example.com }
`
	valid := baseYAML + `hetzner:
  projects:
    staging:
      token: hc-test-token
      agent-label-keys: ["agent/role", "agent/build"]
`
	cfg, err := ParseStrict([]byte(valid))
	if err != nil {
		t.Fatalf("valid agent-label-keys rejected: %v", err)
	}
	if len(cfg.Hetzner.Projects["staging"].AgentLabelKeys) != 2 {
		t.Fatalf("expected 2 agent-label-keys, got %v", cfg.Hetzner.Projects["staging"].AgentLabelKeys)
	}

	for name, bad := range map[string]string{
		"empty_key": baseYAML + `hetzner:
  projects:
    staging:
      token: hc-test-token
      agent-label-keys: [""]
`,
		"invalid_key": baseYAML + `hetzner:
  projects:
    staging:
      token: hc-test-token
      agent-label-keys: ["bad key with spaces"]
`,
		"duplicate_key": baseYAML + `hetzner:
  projects:
    staging:
      token: hc-test-token
      agent-label-keys: ["agent/role", "agent/role"]
`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseStrict([]byte(bad)); err == nil {
				t.Errorf("ParseStrict(%s) unexpectedly succeeded", name)
			}
		})
	}
}
