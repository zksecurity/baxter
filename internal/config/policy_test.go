package config

import (
	"strings"
	"testing"
	"time"
)

func TestPolicies(t *testing.T) {
	example := string(loadFilledExampleGatewayYAML(t))
	add := func(top, client string) error {
		text := strings.Replace(example, "\nclients:\n  claude:\n", "\n"+top+"clients:\n  claude:\n"+client, 1)
		_, err := ParseStrict([]byte(text))
		return err
	}
	const good = "    policy: |\n      # Never\n      deny() :- request(\"git.push\", \"github.com/acme/widgets\", \"main\").\n      allow() :- request(\"git.push\", _, B), matches(B, \"agent/{agent}/.*\").\n"
	if err := add("", good); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ client, want string }{
		{strings.Replace(good, "git.push", "git.pusj", 1), `config: clients.claude.policy: line 2: there is no operation "git.pusj"`},
		{"    policy: \"alow().\"\n", "config: clients.claude.policy: the policy has no allow()"},
		{"    policy: \"allow(\"\n", "config: clients.claude.policy: line 1:"},
	} {
		if err := add("", tc.client); err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("got %v, want %s", err, tc.want)
		}
	}
	// Rules that a model decides need one, and others do not.
	const model = "policy-agent:\n  intents: true\n  api-key: key\n"
	for rule, needs := range map[string]bool{"auto": true, "approval": false} {
		client := "    policy: |\n      " + rule + "() :- request(\"git.push\", \"github.com/acme/widgets\").\n"
		if err := add("", client); (err != nil) != needs || needs && !strings.Contains(err.Error(), "auto() needs a model") {
			t.Errorf("%s without a decider: %v", rule, err)
		}
		if err := add(model, client); err != nil {
			t.Errorf("%s with a decider: %v", rule, err)
		}
	}
	// v0.9.0-rc.1 had one for all clients. Left out silently, its denies would be gone.
	if err := add("policy: |\n  deny() :- request(\"git.push\", \"github.com/acme/widgets\", \"main\").\n", good); err == nil || !strings.Contains(err.Error(), "strict YAML decoding failed") {
		t.Errorf("a policy for all clients: %v", err)
	}
}

// The policies in examples/baxter.yaml are commented out, but have to work.
func TestExamplePolicies(t *testing.T) {
	text := string(loadFilledExampleGatewayYAML(t))
	_, client, ok := strings.Cut(text, "    # policy: |\n")
	if !ok {
		t.Fatal("the example has no policy for a client")
	}
	var policy strings.Builder
	for line := range strings.Lines(client) {
		line, ok := strings.CutPrefix(line, "    #   ")
		if !ok {
			break
		}
		policy.WriteString("      " + line)
	}
	if !strings.Contains(policy.String(), `request("secret.redeem", Ref)`) || !strings.Contains(policy.String(), `request("secret.delete", Ref)`) {
		t.Errorf("no rules for an agent's own secrets:\n%s", policy.String())
	}
	text = strings.Replace(text, "\nclients:\n  claude:\n", "\nclients:\n  claude:\n    policy: |\n"+policy.String(), 1)
	if _, err := ParseStrict([]byte(text + "\npolicy-agent:\n  intents: true\n  api-key: key\n")); err != nil {
		t.Error(err)
	}
}

func TestClientGuidance(t *testing.T) {
	example := string(loadFilledExampleGatewayYAML(t))
	parse := func(text string) (*Config, error) {
		yaml := strings.Replace(example, "\nclients:\n  claude:\n", "\nclients:\n  claude:\n    guidance: "+text+"\n", 1)
		return ParseStrict([]byte(yaml))
	}
	cfg, err := parse("|\n      Require signed commits.\n      Sign tags separately.")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Clients["claude"].Guidance != "Require signed commits.\nSign tags separately.\n" || cfg.Clients["codex"].Guidance != "" {
		t.Error("guidance must belong only to the client that specifies it")
	}
	if _, err := parse(strings.Repeat("x", maxDeciderPromptBytes)); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{`"text\u0000more"`, strings.Repeat("x", maxDeciderPromptBytes+1)} {
		if _, err := parse(invalid); err == nil || !strings.Contains(err.Error(), "clients.claude.guidance") {
			t.Errorf("bad client guidance: %v", err)
		}
	}
}

func TestPolicyAgentSources(t *testing.T) {
	example := string(loadFilledExampleGatewayYAML(t))
	text := strings.Replace(example, "\nclients:\n  claude:\n", "\nclients:\n  claude:\n    policy: |\n      auto() :- request(\"git.push\").\n", 1)
	for _, tc := range []struct {
		options       string
		intents, chat bool
		problem       string
	}{
		{"  intents: true\n", true, false, ""},
		{"  intents: true\n  idle: 2d\n", true, false, ""},
		{"  intents: true\n  idle: 0s\n", false, false, "positive duration"},
		{"  intents: true\n  idle: 366d\n", false, false, "positive duration"},
		{"  intents: true\n  guidance: Require signed commits.\n", false, false, "strict YAML decoding failed"},
		{"  t3: {socket: /run/t3.sock}\n", false, true, ""},
		{"  t3: {client: claude, endpoint: 'https://t3.internal/mcp', token: sample}\n", false, true, ""},
		{"  t3: {client: claude, endpoint: 'http://127.0.0.1:3737/mcp', token: sample}\n  intents: true\n", true, true, ""},
		{"  t3: {client: claude, endpoint: 'http://t3.internal/mcp', token: sample}\n", false, false, "t3.endpoint"},
		{"  t3: {client: unknown, endpoint: 'https://t3.internal/mcp', token: sample}\n", false, false, "t3.client"},
		{"  t3: {client: claude, endpoint: 'https://t3.internal/mcp'}\n", false, false, "t3.token"},
		{"  t3: {socket: /run/t3.sock, endpoint: 'https://t3.internal/mcp', token: sample}\n", false, false, "either"},
		{"  t3: {socket: /run/t3.sock}\n  intents: true\n", true, true, ""},
		{"", false, false, "enable intents"},
		{"  t3: {socket: relative}\n", false, false, "absolute path"},
		{"  cli: {client: claude, socket: /run/cli.sock}\n", false, true, ""},
		{"  cli: {client: claude, socket: /run/cli.sock}\n  t3: {socket: /run/t3.sock}\n", false, true, ""},
		{"  cli: {client: claude, socket: /run/cli.sock}\n  intents: true\n", true, true, ""},
		{"  cli: {client: unknown, socket: /run/cli.sock}\n", false, false, "cli.client"},
		{"  cli: {client: claude}\n", false, false, "cli.socket"},
		{"  cli: {client: claude, socket: cli.sock}\n", false, false, "cli.socket"},
		{"  cli: {client: claude, socket: /run/t3.sock}\n  t3: {socket: /run/t3.sock}\n", false, false, "different"},
		{"  cli: {client: claude, socket: /run/cli.sock}\n  t3: {client: claude, endpoint: 'https://t3.internal/mcp', token: sample}\n", false, false, "different"},
		{"  intents: true\n  max-calls-per-minute: 0\n", false, false, "max-calls-per-minute"},
		{"  intents: true\n  endpoint: http://example.org\n", false, false, "HTTPS"},
	} {
		cfg, err := ParseStrict([]byte(text + "\npolicy-agent:\n  api-key: sample\n" + tc.options))
		if tc.problem != "" {
			if err == nil || !strings.Contains(err.Error(), tc.problem) {
				t.Errorf("%s: %v, want %s", tc.options, err, tc.problem)
			}
		} else if err != nil || cfg.HasIntentApprover("claude") != tc.intents || cfg.HasConversation("claude") != tc.chat {
			t.Errorf("wrong sources for %s: %v", tc.options, err)
		} else if strings.Contains(tc.options, "idle: 2d") && cfg.PolicyAgent.EffectiveIdle() != 48*time.Hour {
			t.Fatal("policy-agent.idle was ignored")
		}
	}
}

func TestPolicyDigest(t *testing.T) {
	example := string(loadFilledExampleGatewayYAML(t))
	base := strings.Replace(example, "\nclients:\n  claude:\n", "\nclients:\n  claude:\n    policy: 'auto() :- request(\"git.push\").'\n", 1) +
		"\npolicy-agent:\n  api-key: sample\n  intents: true\n  idle: 1h\n"
	parse := func(text string) *Config {
		t.Helper()
		cfg, err := ParseStrict([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	first := parse(base)
	for _, idle := range []string{"", "  idle: 3d\n"} {
		other := parse(strings.Replace(base, "  idle: 1h\n", idle, 1))
		if first.SourceDigest() == other.SourceDigest() || first.PolicyDigest() != other.PolicyDigest() {
			t.Fatal("only the original source digest should depend on policy-agent.idle")
		}
	}
	for from, to := range map[string]string{
		"owner: alice":                    "owner: bob",
		"api-key: sample":                 "api-key: replacement",
		"auto() :- request(\"git.push\")": "auto() :- request(\"git.fetch\")",
		"  idle: 12h":                     "  idle: 10h",
		"  intents: true\n  idle: 1h":     "  intents: true\n  t3: {socket: /tmp/messages.sock}",
	} {
		if first.PolicyDigest() == parse(strings.Replace(base, from, to, 1)).PolicyDigest() {
			t.Errorf("configuration edit to %q did not invalidate approvals", from)
		}
	}
}

func TestT3SPKIPins(t *testing.T) {
	const profile = "\npolicy-agent:\n  api-key: sample\n  t3:\n"
	const remote = "    client: claude\n    endpoint: https://t3.internal/mcp\n    token: sample\n"
	const local = "    client: claude\n    endpoint: http://127.0.0.1/mcp\n    token: sample\n"
	const socket = "    socket: /run/t3.sock\n"
	first, next := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	base := string(loadFilledExampleGatewayYAML(t)) + profile
	for _, tc := range []struct {
		name, source, pins string
		valid              bool
	}{
		{"one", remote, "[" + first + "]", true},
		{"rotation", remote, "[" + first + ", " + next + "]", true},
		{"empty list", remote, "[]", false},
		{"null", remote, "null", false},
		{"bare key", remote, "", false},
		{"null element", remote, "[" + first + ", null]", false},
		{"missing prefix", remote, "[" + first[7:] + "]", false},
		{"noncanonical", remote, "[sha256:" + strings.Repeat("B", 64) + "]", false},
		{"bad backup", remote, "[" + first + ", sha256:short]", false},
		{"duplicate", remote, "[" + first + ", " + first + "]", false},
		{"too many", remote, "[" + first + ", " + next + ", sha256:" + strings.Repeat("c", 64) + "]", false},
		{"loopback HTTP", local, "[" + first + "]", false},
		{"socket", socket, "[" + first + "]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseStrict([]byte(base + tc.source + "    spki-pins: " + tc.pins + "\n"))
			if tc.valid && err != nil || !tc.valid && (err == nil || !strings.Contains(err.Error(), "spki-pins")) {
				t.Fatalf("valid=%t, got %v", tc.valid, err)
			}
		})
	}
}

func TestT3ClientBinding(t *testing.T) {
	text := strings.Replace(string(loadFilledExampleGatewayYAML(t)), "\nclients:\n  claude:\n",
		"\nclients:\n  claude:\n    policy: |\n      auto() :- request(\"git.push\").\n", 1)
	const source = "\npolicy-agent:\n  api-key: sample\n  t3: {client: codex, endpoint: 'https://t3.internal/mcp', token: example}\n"
	if _, err := ParseStrict([]byte(text + source)); err == nil || !strings.Contains(err.Error(), "clients.claude.policy") {
		t.Errorf("an unrelated client could rely on the T3 source: %v", err)
	}
	parse := func(t3 string) *Config {
		cfg, err := ParseStrict([]byte(text + t3 + "  intents: true\n"))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	cfg := parse(source)
	first := cfg.ExternalSource("codex")
	if first == "" || !cfg.HasConversation("codex") || cfg.HasConversation("claude") ||
		cfg.ExternalSource("claude") != "" || !cfg.HasIntentApprover("claude") {
		t.Fatal("incorrect source selection")
	}
	pinned := strings.Replace(source, "token: example", "token: example, spki-pins: [sha256:"+strings.Repeat("a", 64)+"]", 1)
	if parse(strings.Replace(source, "token: example", "token: rotated", 1)).ExternalSource("codex") != first ||
		parse(pinned).ExternalSource("codex") != first ||
		parse(strings.Replace(source, "t3.internal", "other.internal", 1)).ExternalSource("codex") == first {
		t.Fatal("expected endpoint changes alone to affect existing bindings")
	}
}

// Reject old configurations rather than silently ignoring a restriction.
func TestLegacyPermissionConfigRejected(t *testing.T) {
	gh, _ := testSSHPrivateKeyPEM(t)
	sign, _ := testSSHPrivateKeyPEM(t)
	valid := string(sampleConfigYAML(t, gh, sign))
	for _, line := range []string{"access: {}", "credential-groups: {}", "capabilities: {}", "intents: true", "decider: {}"} {
		if _, err := ParseStrict([]byte(valid + "\n" + line + "\n")); err == nil || !strings.Contains(err.Error(), "strict YAML decoding failed") {
			t.Errorf("accepted legacy option %q or returned the wrong error: %v", line, err)
		}
	}
}
